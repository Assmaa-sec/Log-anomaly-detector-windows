def score_finding(finding):
    rule = finding.get('rule', '')
    severity = 'Low'
    reason = ''

    if rule == 'brute_force':
        count = finding.get('count', 0)
        if count >= 20:
            severity = 'High'
            reason = f'{count} failed logins in 10-min window (>=20 threshold)'
        elif count >= 10:
            severity = 'Medium'
            reason = f'{count} failed logins in 10-min window (>=10 threshold)'
        else:
            severity = 'Low'
            reason = f'{count} failed logins in 10-min window (>=5 threshold)'

    elif rule == 'off_hours':
        event_id = finding.get('event_id', 0)
        reason_text = finding.get('reason', '')
        if event_id == 4624 and 'weekend' in reason_text:
            severity = 'High'
            reason = 'Successful login on weekend'
        elif event_id == 4624:
            severity = 'Medium'
            reason = 'Successful login outside business hours'
        elif event_id in (4672, 4728, 4732) and 'weekend' in reason_text:
            severity = 'High'
            reason = 'Privilege use on weekend'
        elif event_id in (4672, 4728, 4732):
            severity = 'Medium'
            reason = 'Privilege use outside business hours'
        else:
            severity = 'Low'
            reason = f'Off-hours activity: {reason_text}'

    elif rule == 'privilege_escalation':
        count = finding.get('count', 0)
        if count >= 5:
            severity = 'High'
            reason = f'{count} privilege events clustered in 5-min window'
        elif count >= 3:
            severity = 'Medium'
            reason = f'{count} privilege events clustered in 5-min window'
        else:
            severity = 'Low'
            reason = f'{count} privilege events clustered in 5-min window'

    elif rule == 'volume_spike':
        ratio = finding.get('ratio', 0)
        if ratio >= 10:
            severity = 'High'
            reason = f'Event count is {ratio}x the average (>=10x)'
        elif ratio >= 5:
            severity = 'Medium'
            reason = f'Event count is {ratio}x the average (>=5x)'
        else:
            severity = 'Low'
            reason = f'Event count is {ratio}x the average (>=3x)'

    elif rule == 'new_ip':
        total = finding.get('total_events_from_ip', 0)
        if total >= 20:
            severity = 'High'
            reason = f'New IP with {total} events after baseline period'
        elif total >= 5:
            severity = 'Medium'
            reason = f'New IP with {total} events after baseline period'
        else:
            severity = 'Low'
            reason = f'New IP with {total} events after baseline period'

    finding['severity'] = severity
    finding['severity_reason'] = reason
    return finding


def score_all(findings):
    order = {'High': 0, 'Medium': 1, 'Low': 2}
    scored = [score_finding(f) for f in findings]
    scored.sort(key=lambda f: order.get(f['severity'], 3))
    return scored
