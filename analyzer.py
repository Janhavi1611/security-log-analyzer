#!/usr/bin/env python3
"""Analyze Linux-style authentication logs for basic suspicious login patterns."""

from __future__ import annotations

import argparse
import csv
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


IP_PATTERN = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
FAILED_PATTERN = re.compile(rf"Failed password for (?:invalid user )?.*? from {IP_PATTERN}")
SUCCESS_PATTERN = re.compile(rf"Accepted (?:password|publickey) for .*? from {IP_PATTERN}")


@dataclass(frozen=True)
class Event:
    """A parsed authentication event."""

    status: str
    ip: str
    raw_line: str


def parse_line(line: str) -> Event | None:
    """Return an authentication event for supported log lines, otherwise None."""
    failed = FAILED_PATTERN.search(line)
    if failed:
        return Event("FAILED", failed.group("ip"), line.rstrip())

    success = SUCCESS_PATTERN.search(line)
    if success:
        return Event("SUCCESS", success.group("ip"), line.rstrip())

    return None


def analyze_lines(lines: Iterable[str], threshold: int = 5) -> dict:
    """Analyze log lines and return counts, alerts, and parsed events."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    events = [event for line in lines if (event := parse_line(line)) is not None]
    failed_counts = Counter(event.ip for event in events if event.status == "FAILED")
    success_counts = Counter(event.ip for event in events if event.status == "SUCCESS")

    alerts = []
    for ip, count in sorted(failed_counts.items()):
        if count >= threshold:
            alerts.append({
                "severity": "HIGH",
                "ip": ip,
                "failed_attempts": count,
                "successful_logins": success_counts.get(ip, 0),
                "description": f"{count} failed login attempts (threshold: {threshold})",
            })

    for ip, successes in sorted(success_counts.items()):
        if successes and failed_counts.get(ip, 0) >= threshold:
            alerts.append({
                "severity": "MEDIUM",
                "ip": ip,
                "failed_attempts": failed_counts[ip],
                "successful_logins": successes,
                "description": "Successful login observed after repeated failures",
            })

    return {
        "total_entries": len(events),
        "failed_attempts": sum(failed_counts.values()),
        "successful_logins": sum(success_counts.values()),
        "unique_ips": len(set(failed_counts) | set(success_counts)),
        "failed_counts": failed_counts,
        "success_counts": success_counts,
        "alerts": alerts,
        "events": events,
    }


def write_csv(alerts: list[dict], output_path: Path) -> None:
    """Write detected alerts to a CSV file."""
    fieldnames = [
        "severity", "ip", "failed_attempts",
        "successful_logins", "description"
    ]
    with output_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze authentication logs for repeated failed logins."
    )
    parser.add_argument(
        "--input", default="sample_logs/auth.log",
        help="Path to an authentication log file."
    )
    parser.add_argument(
        "--threshold", type=int, default=5,
        help="Failed attempts required to create a HIGH alert (default: 5)."
    )
    parser.add_argument(
        "--output", default="security_report.csv",
        help="Path for the CSV alert report."
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.is_file():
        parser.error(f"Input file not found: {input_path}")

    try:
        with input_path.open(encoding="utf-8") as file:
            result = analyze_lines(file, args.threshold)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    print("SECURITY LOG ANALYSIS")
    print("---------------------")
    print(f"Total log entries: {result['total_entries']}")
    print(f"Failed login attempts: {result['failed_attempts']}")
    print(f"Successful logins: {result['successful_logins']}")
    print(f"Unique source IPs: {result['unique_ips']}")

    print("\nALERTS")
    print("------")
    if result["alerts"]:
        for alert in result["alerts"]:
            print(
                f"[{alert['severity']}] {alert['ip']}: "
                f"{alert['description']}"
            )
    else:
        print("No alerts detected.")

    write_csv(result["alerts"], output_path)
    print(f"\nCSV report saved to: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
