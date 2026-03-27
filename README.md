# log_anomaly_detector

Analyzes Windows Event Log files (plain text or JSON) and flags security anomalies. Results are printed to the terminal and saved as a JSON report.

**Requirements:** Python 3.7+

## Files

| File | Description |
|------|-------------|
| `detector.py` | Entry point, argument parsing |
| `parser.py` | Parses plain text and JSON logs |
| `rules.py` | Detection rule functions |
| `scorer.py` | Assigns severity to each finding |
| `reporter.py` | Terminal output and JSON report |

## How to run

```bash
python detector.py --file samples/sample_windows.log
python detector.py --json samples/sample_windows.json
python detector.py --file samples/sample_windows.log --output my_report.json
```

## Detection rules

| Rule | Trigger | Severity |
|------|---------|----------|
| **Brute Force** | 5+ failed logins (4625) from same IP or user in 10 min | Low / Medium / High (5–9 / 10–19 / 20+) |
| **Off-Hours Activity** | Successful login (4624) or privilege use (4672/4728/4732) outside 08:00–18:00 or on weekends | Medium (weekday) / High (weekend) |
| **Privilege Escalation** | 2+ privilege events (4672/4728/4732) by same user in 5 min | Low / Medium / High (2 / 3–4 / 5+) |
| **Volume Spike** | Event type count exceeds 3× the average across all event types | Low / Medium / High (3–5× / 5–10× / 10×+) |
| **New IP** | Source IP first appears after the first 20% of the log's timespan | Low / Medium / High (1–4 / 5–19 / 20+ events) |

## Output

The terminal shows a summary table followed by details on each finding:

```
  [1] HIGH - Brute Force
       Reason : 8 failed logins in 10-min window (>=5 threshold)
       source_ip: 10.0.0.55  |  8 attempts
       Window : 2024-03-01T22:01:00  ->  2024-03-01T22:11:00
```

`report.json` contains the same findings in structured form:

```json
{
  "meta": { "total_events": 87, "total_anomalies": 12, ... },
  "summary_by_category": { "brute_force": {"total": 2, "High": 1, "Low": 1}, ... },
  "findings": [
    {
      "rule": "brute_force",
      "severity": "High",
      "severity_reason": "8 failed logins in 10-min window (>=5 threshold)",
      "group_type": "source_ip",
      "group_value": "10.0.0.55",
      "count": 8,
      "events": [...]
    }
  ]
}
```
