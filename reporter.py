import json
import os
from datetime import datetime


SEVERITY_COLORS = {
    'High':   '\033[91m',
    'Medium': '\033[93m',
    'Low':    '\033[96m',
}
RESET = '\033[0m'
BOLD  = '\033[1m'


RULE_LABELS = {
    'brute_force':          'Brute Force',
    'off_hours':            'Off-Hours Activity',
    'privilege_escalation': 'Privilege Escalation',
    'volume_spike':         'Volume Spike',
    'new_ip':               'New IP Detected',
}


def _color(text, severity):
    color = SEVERITY_COLORS.get(severity, '')
    return f'{color}{text}{RESET}'


def _bold(text):
    return f'{BOLD}{text}{RESET}'


def print_summary(events, findings, source_file):
    total_events = len(events)
    total_findings = len(findings)

    by_category = {}
    for f in findings:
        rule = f.get('rule', 'unknown')
        by_category.setdefault(rule, []).append(f)

    print()
    print(_bold('=' * 60))
    print(_bold('  LOG ANOMALY DETECTOR -ANALYSIS REPORT'))
    print(_bold('=' * 60))
    print(f'  Source file : {source_file}')
    print(f'  Analyzed at : {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
    print(f'  Total events: {total_events}')
    print(f'  Anomalies   : {total_findings}')
    print(_bold('-' * 60))

    if not findings:
        print('  No anomalies detected.')
        print(_bold('=' * 60))
        print()
        return

    print(f'  {"CATEGORY":<28} {"COUNT":>5}  {"SEVERITIES"}')
    print(f'  {"-"*28} {"-----":>5}  {"-"*20}')
    for rule, rule_findings in by_category.items():
        label = RULE_LABELS.get(rule, rule)
        sev_counts = {}
        for f in rule_findings:
            s = f.get('severity', 'Low')
            sev_counts[s] = sev_counts.get(s, 0) + 1
        sev_str = ', '.join(
            f'{_color(s, s)}: {c}'
            for s, c in sorted(sev_counts.items(), key=lambda x: ['High','Medium','Low'].index(x[0]))
        )
        print(f'  {label:<28} {len(rule_findings):>5}  {sev_str}')

    print(_bold('-' * 60))
    print()

    for idx, f in enumerate(findings, 1):
        rule  = f.get('rule', 'unknown')
        sev   = f.get('severity', 'Low')
        label = RULE_LABELS.get(rule, rule)
        print(f'  [{idx}] {_color(_bold(sev), sev)} -{label}')
        print(f'       Reason : {f.get("severity_reason", "")}')

        if rule == 'brute_force':
            print(f'       {f["group_type"]}: {f["group_value"]}  |  {f["count"]} attempts')
            print(f'       Window : {f["window_start"]}  ->  {f["window_end"]}')

        elif rule == 'off_hours':
            print(f'       Time   : {f["timestamp"]}')
            print(f'       User   : {f["username"] or "N/A"}  |  IP: {f["source_ip"] or "N/A"}')
            print(f'       Detail : {f["reason"]}')

        elif rule == 'privilege_escalation':
            print(f'       User   : {f["username"]}  |  {f["count"]} events')
            print(f'       IDs    : {f["event_ids"]}')
            print(f'       Window : {f["window_start"]}  ->  {f["window_end"]}')

        elif rule == 'volume_spike':
            print(f'       Event ID {f["event_id"]}: {f["count"]} occurrences')
            print(f'       Average: {f["average"]}  |  Threshold: {f["threshold"]}  |  Ratio: {f["ratio"]}x')

        elif rule == 'new_ip':
            print(f'       IP     : {f["source_ip"]}')
            print(f'       First seen : {f["first_seen"]}  (baseline ends {f["baseline_cutoff"]})')
            print(f'       Total events from IP: {f["total_events_from_ip"]}')

        print()

    print(_bold('=' * 60))
    print()


def _serialize_finding(f):
    safe = {}
    for k, v in f.items():
        if k == 'events':
            safe['events'] = [
                {
                    'timestamp': ev['timestamp'].isoformat(),
                    'event_id': ev['event_id'],
                    'source_ip': ev['source_ip'],
                    'username': ev['username'],
                    'description': ev['description'][:120] if ev['description'] else '',
                }
                for ev in v
            ]
        elif isinstance(v, datetime):
            safe[k] = v.isoformat()
        else:
            safe[k] = v
    return safe


def save_report(events, findings, source_file, output_path='report.json'):
    report = {
        'meta': {
            'source_file': source_file,
            'analyzed_at': datetime.now().isoformat(),
            'total_events': len(events),
            'total_anomalies': len(findings),
        },
        'summary_by_category': {},
        'findings': [],
    }

    for f in findings:
        rule = f.get('rule', 'unknown')
        sev  = f.get('severity', 'Low')
        cat  = report['summary_by_category'].setdefault(rule, {'total': 0, 'High': 0, 'Medium': 0, 'Low': 0})
        cat['total'] += 1
        cat[sev] = cat.get(sev, 0) + 1

    report['findings'] = [_serialize_finding(f) for f in findings]

    with open(output_path, 'w', encoding='utf-8') as fh:
        json.dump(report, fh, indent=2, default=str)

    print(f'  Report saved -> {os.path.abspath(output_path)}')
    print()
