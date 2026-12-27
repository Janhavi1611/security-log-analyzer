# Security Log Analyzer

A beginner-friendly, defensive cybersecurity project built with Python. It analyzes authentication logs, detects repeated failed logins, flags suspicious login activity, and exports a CSV security report.

## Features

- Parses Linux-style SSH authentication log entries.
- Detects repeated failed login attempts from the same IP address.
- Flags successful logins from IPs that also had repeated failures.
- Produces a readable terminal summary and a CSV report.
- Includes sample logs and unit tests.
- Uses only the Python standard library.

## Requirements

- Python 3.9+
- No third-party packages required.

## Run the project

```bash
python analyzer.py --input sample_logs/auth.log --threshold 3 --output report.csv
```

The command analyzes `sample_logs/auth.log`, flags IP addresses with at least 3 failed attempts, and writes `report.csv`.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Example output

```text
SECURITY LOG ANALYSIS
---------------------
Total log entries: 10
Failed login attempts: 6
Successful logins: 2
Unique source IPs: 3

ALERTS
------
[HIGH] 203.0.113.45: 4 failed login attempts
[MEDIUM] 203.0.113.45: successful login observed after repeated failures

CSV report saved to: report.csv
```

## Detection logic

- **Repeated failed login:** an IP address reaches or exceeds the configured failure threshold.
- **Successful login after repeated failures:** an IP address has both repeated failed attempts and at least one successful login in the analyzed file.

These are indicators for review, not proof of an attack. The tool is a learning/demo project and should not be treated as a production security monitoring system.

## Project structure

```text
security-log-analyzer/
├── analyzer.py
├── README.md
├── requirements.txt
├── sample_logs/
│   └── auth.log
└── tests/
    └── test_analyzer.py
```

## Skills demonstrated

Python, log parsing, defensive security monitoring, authentication events, basic threat detection, CSV reporting, command-line tools, and unit testing.

## Data note

The included IP addresses are documentation/example ranges and the log entries are synthetic. No real user or system data is included.
