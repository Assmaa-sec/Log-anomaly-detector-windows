import argparse
import sys
import os

from parser import parse_plain_text, parse_json
from rules import run_all_rules
from scorer import score_all
from reporter import print_summary, save_report


def parse_args():
    parser = argparse.ArgumentParser(
        prog='log_anomaly_detector',
        description='Detect security anomalies in Windows Event Log files.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python detector.py --file samples/sample_windows.log
  python detector.py --json samples/sample_windows.json
  python detector.py --file samples/sample_windows.log --output my_report.json
        """
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        '--file', metavar='PATH',
        help='Plain text Windows Event Log file (.log or .txt)'
    )
    group.add_argument(
        '--json', metavar='PATH',
        help='JSON structured log file'
    )
    parser.add_argument(
        '--output', metavar='PATH', default='report.json',
        help='Output path for the JSON report (default: report.json)'
    )
    return parser.parse_args()


def main():
    args = parse_args()

    if args.file:
        source = args.file
        if not os.path.isfile(source):
            print(f'Error: file not found: {source}', file=sys.stderr)
            sys.exit(1)
        print(f'\nParsing plain text log: {source}')
        events = parse_plain_text(source)

    else:
        source = args.json
        if not os.path.isfile(source):
            print(f'Error: file not found: {source}', file=sys.stderr)
            sys.exit(1)
        print(f'\nParsing JSON log: {source}')
        events = parse_json(source)

    if not events:
        print('No events could be parsed from the file. Check the format.')
        sys.exit(1)

    print(f'Parsed {len(events)} events. Running detection rules...')

    raw_findings = run_all_rules(events)
    findings = score_all(raw_findings)

    print_summary(events, findings, source)
    save_report(events, findings, source, output_path=args.output)


if __name__ == '__main__':
    main()
