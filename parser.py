import re
import json
from datetime import datetime


PLAIN_TEXT_PATTERN = re.compile(
    r'(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})'
    r'.*?EventID[:\s]+(?P<event_id>\d+)'
    r'(?:.*?(?:Source IP|SourceIP|Source Address|IpAddress)[:\s]+(?P<source_ip>[\d\.]+|[\w\:]+))?'
    r'(?:.*?(?:Username|Account Name|AccountName|TargetUserName)[:\s]+(?P<username>[\w\\\.\-@]+))?',
    re.IGNORECASE | re.DOTALL
)

LINE_PATTERN = re.compile(
    r'^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})'
    r'\s+(?P<event_id>\d+)'
    r'(?:\s+(?P<source_ip>[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}|[\w\:]+?))?'
    r'(?:\s+(?P<username>[\w\\\.\-@]+))?'
    r'(?:\s+(?P<description>.+))?$'
)


def parse_timestamp(ts_str):
    formats = [
        '%Y-%m-%d %H:%M:%S',
        '%Y/%m/%d %H:%M:%S',
        '%m/%d/%Y %H:%M:%S',
        '%Y-%m-%dT%H:%M:%S',
        '%Y-%m-%dT%H:%M:%SZ',
    ]
    for fmt in formats:
        try:
            return datetime.strptime(ts_str.strip(), fmt)
        except ValueError:
            continue
    return None


def parse_plain_text(filepath):
    events = []
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.readlines()

    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue

        m = LINE_PATTERN.match(line)
        if m:
            ts = parse_timestamp(m.group('timestamp'))
            if ts is None:
                continue
            event = {
                'timestamp': ts,
                'event_id': int(m.group('event_id')),
                'source_ip': m.group('source_ip') or '',
                'username': m.group('username') or '',
                'description': m.group('description') or '',
                'raw': line,
            }
            events.append(event)
            continue

        # fallback: look for timestamp + EventID on same line
        ts_match = re.search(r'(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})', line)
        eid_match = re.search(r'EventID[:\s]+(\d+)', line, re.IGNORECASE)
        if ts_match and eid_match:
            ts = parse_timestamp(ts_match.group(1))
            if ts is None:
                continue
            ip_match = re.search(
                r'(?:Source IP|SourceIP|IpAddress|Source Address)[:\s]+([\d\.]+)',
                line, re.IGNORECASE
            )
            user_match = re.search(
                r'(?:Username|Account Name|AccountName|TargetUserName)[:\s]+([\w\\\.\-@]+)',
                line, re.IGNORECASE
            )
            event = {
                'timestamp': ts,
                'event_id': int(eid_match.group(1)),
                'source_ip': ip_match.group(1) if ip_match else '',
                'username': user_match.group(1) if user_match else '',
                'description': line,
                'raw': line,
            }
            events.append(event)

    return events


def parse_json(filepath):
    with open(filepath, 'r', encoding='utf-8') as f:
        data = json.load(f)

    events = []

    if isinstance(data, list):
        records = data
    elif isinstance(data, dict) and 'events' in data:
        records = data['events']
    else:
        records = [data]

    for record in records:
        ts_raw = (
            record.get('timestamp') or
            record.get('TimeCreated') or
            record.get('time') or
            record.get('date') or ''
        )
        ts = parse_timestamp(ts_raw) if ts_raw else None
        if ts is None:
            continue

        event_id_raw = (
            record.get('event_id') or
            record.get('EventID') or
            record.get('Id') or
            record.get('id') or 0
        )
        try:
            event_id = int(event_id_raw)
        except (ValueError, TypeError):
            event_id = 0

        source_ip = (
            record.get('source_ip') or
            record.get('IpAddress') or
            record.get('SourceAddress') or
            record.get('ip') or ''
        )

        username = (
            record.get('username') or
            record.get('TargetUserName') or
            record.get('AccountName') or
            record.get('user') or ''
        )

        description = (
            record.get('description') or
            record.get('Message') or
            record.get('message') or ''
        )

        event = {
            'timestamp': ts,
            'event_id': event_id,
            'source_ip': str(source_ip),
            'username': str(username),
            'description': str(description),
            'raw': json.dumps(record),
        }
        events.append(event)

    events.sort(key=lambda e: e['timestamp'])
    return events
