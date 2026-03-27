from datetime import timedelta
from collections import defaultdict


BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_MIN = 10
BUSINESS_HOURS_START = 8
BUSINESS_HOURS_END = 18
PRIV_ESC_WINDOW_SEC = 300
VOLUME_SPIKE_MULTIPLIER = 3
BASELINE_FRACTION = 0.20

FAILED_LOGIN_ID = 4625
SUCCESSFUL_LOGIN_ID = 4624
PRIV_USE_IDS = {4672, 4728, 4732}


def detect_brute_force(events):
    findings = []
    failed = [e for e in events if e['event_id'] == FAILED_LOGIN_ID]

    by_ip = defaultdict(list)
    by_user = defaultdict(list)
    for e in failed:
        key_ip = e['source_ip'].strip()
        key_user = e['username'].strip().lower()
        if key_ip:
            by_ip[key_ip].append(e)
        if key_user and key_user not in ('', '-', 'n/a'):
            by_user[key_user].append(e)

    def scan_group(group_dict, group_type):
        results = []
        for key, evts in group_dict.items():
            evts_sorted = sorted(evts, key=lambda x: x['timestamp'])
            i = 0
            while i < len(evts_sorted):
                start_evt = evts_sorted[i]
                window_end = start_evt['timestamp'] + timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)
                window_evts = [
                    ev for ev in evts_sorted[i:]
                    if ev['timestamp'] <= window_end
                ]
                if len(window_evts) >= BRUTE_FORCE_THRESHOLD:
                    results.append({
                        'rule': 'brute_force',
                        'group_type': group_type,
                        'group_value': key,
                        'count': len(window_evts),
                        'window_start': start_evt['timestamp'].isoformat(),
                        'window_end': window_end.isoformat(),
                        'events': window_evts,
                    })
                    i += len(window_evts)
                else:
                    i += 1
        return results

    findings.extend(scan_group(by_ip, 'source_ip'))
    findings.extend(scan_group(by_user, 'username'))
    return findings


def detect_off_hours(events):
    findings = []
    relevant_ids = {SUCCESSFUL_LOGIN_ID} | PRIV_USE_IDS

    for e in events:
        if e['event_id'] not in relevant_ids:
            continue
        ts = e['timestamp']
        hour = ts.hour
        weekday = ts.weekday()  # 0=Mon, 6=Sun
        is_weekend = weekday >= 5
        is_outside_hours = hour < BUSINESS_HOURS_START or hour >= BUSINESS_HOURS_END

        if is_weekend or is_outside_hours:
            reason = []
            if is_weekend:
                reason.append('weekend')
            if is_outside_hours:
                reason.append(f'outside business hours ({hour:02d}:00)')
            findings.append({
                'rule': 'off_hours',
                'reason': ', '.join(reason),
                'event_id': e['event_id'],
                'timestamp': ts.isoformat(),
                'username': e['username'],
                'source_ip': e['source_ip'],
                'events': [e],
            })
    return findings


def detect_privilege_escalation(events):
    findings = []
    priv_events = [e for e in events if e['event_id'] in PRIV_USE_IDS]

    by_user = defaultdict(list)
    for e in priv_events:
        key = e['username'].strip().lower() or e['source_ip']
        by_user[key].append(e)

    seen = set()
    for user, evts in by_user.items():
        evts_sorted = sorted(evts, key=lambda x: x['timestamp'])
        for i, start_evt in enumerate(evts_sorted):
            window_end = start_evt['timestamp'] + timedelta(seconds=PRIV_ESC_WINDOW_SEC)
            cluster = [
                ev for ev in evts_sorted[i:]
                if ev['timestamp'] <= window_end
            ]
            if len(cluster) >= 2:
                sig = (user, start_evt['timestamp'].isoformat())
                if sig not in seen:
                    seen.add(sig)
                    event_ids_seen = list({ev['event_id'] for ev in cluster})
                    findings.append({
                        'rule': 'privilege_escalation',
                        'username': user,
                        'count': len(cluster),
                        'event_ids': event_ids_seen,
                        'window_start': start_evt['timestamp'].isoformat(),
                        'window_end': window_end.isoformat(),
                        'events': cluster,
                    })
    return findings


def detect_volume_spikes(events):
    if not events:
        return []

    findings = []
    counts = defaultdict(int)
    for e in events:
        counts[e['event_id']] += 1

    total_types = len(counts)
    if total_types == 0:
        return []

    avg_count = sum(counts.values()) / total_types
    threshold = avg_count * VOLUME_SPIKE_MULTIPLIER

    for event_id, count in counts.items():
        if count > threshold:
            involved = [e for e in events if e['event_id'] == event_id]
            findings.append({
                'rule': 'volume_spike',
                'event_id': event_id,
                'count': count,
                'average': round(avg_count, 2),
                'threshold': round(threshold, 2),
                'ratio': round(count / avg_count, 2),
                'events': involved,
            })
    return findings


def detect_new_ips(events):
    if not events:
        return []

    findings = []
    events_sorted = sorted(events, key=lambda e: e['timestamp'])
    first_ts = events_sorted[0]['timestamp']
    last_ts = events_sorted[-1]['timestamp']
    total_span = (last_ts - first_ts).total_seconds()

    if total_span == 0:
        return []

    baseline_cutoff = first_ts + timedelta(seconds=total_span * BASELINE_FRACTION)

    baseline_ips = set()
    for e in events_sorted:
        if e['timestamp'] <= baseline_cutoff:
            ip = e['source_ip'].strip()
            if ip:
                baseline_ips.add(ip)

    new_ip_first_seen = {}
    for e in events_sorted:
        if e['timestamp'] <= baseline_cutoff:
            continue
        ip = e['source_ip'].strip()
        if ip and ip not in baseline_ips and ip not in new_ip_first_seen:
            new_ip_first_seen[ip] = e

    for ip, first_event in new_ip_first_seen.items():
        all_events_for_ip = [e for e in events if e['source_ip'].strip() == ip]
        findings.append({
            'rule': 'new_ip',
            'source_ip': ip,
            'first_seen': first_event['timestamp'].isoformat(),
            'baseline_cutoff': baseline_cutoff.isoformat(),
            'total_events_from_ip': len(all_events_for_ip),
            'events': all_events_for_ip,
        })
    return findings


def run_all_rules(events):
    all_findings = []
    all_findings.extend(detect_brute_force(events))
    all_findings.extend(detect_off_hours(events))
    all_findings.extend(detect_privilege_escalation(events))
    all_findings.extend(detect_volume_spikes(events))
    all_findings.extend(detect_new_ips(events))
    return all_findings
