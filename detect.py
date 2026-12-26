"""Find login attacks in a Linux auth.log file.

Usage:  python detect.py data/auth.log
Uses only the Python standard library. Reads the file and never changes it.
"""
import argparse
import csv
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

WINDOW = timedelta(minutes=10)
FAIL_LIMIT = 10  # failed logins from one address inside the window

# sshd log lines look like: "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
LOGIN = re.compile(r"^(Failed|Accepted) \w+ for (?:invalid user )?(.*) from (\S+) port \d+")
# Linux squeezes identical lines into: "message repeated 5 times: [ Failed password ... ]"
REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
NEW_USER = re.compile(r"^new user: name=([^,]+)")


def parse(lines, year):
    """Turn raw log lines into simple event dictionaries."""
    events = []
    for line in lines:
        parts = line.rstrip("\n").split(": ", 1)
        if len(parts) < 2:
            continue
        header, message = parts[0], parts[1].strip()
        try:  # auth.log leaves out the year, so it has to be supplied
            time = datetime.strptime(f"{year} {header[:15]}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        program = header[16:].split(" ", 1)[-1]

        count = 1
        repeated = REPEATED.match(message)
        if repeated:
            count, message = int(repeated[1]), repeated[2]

        login = LOGIN.match(message)
        new_user = NEW_USER.match(message)
        if login and program.startswith("sshd"):
            result, user, ip = login.groups()
            events.append({"time": time, "type": result.lower(), "user": user, "ip": ip, "count": count})
        elif new_user and program.startswith("useradd"):
            events.append({"time": time, "type": "new_user", "user": new_user[1], "ip": "", "count": 1})
    return events


def detect(events):
    """Apply three rules and return a list of alerts."""
    alerts = []
    recent = defaultdict(deque)      # address -> failures inside the window
    open_alert = {}                  # address -> brute-force alert still growing

    for event in events:
        ip, now = event["ip"], event["time"]

        if event["type"] == "new_user":
            alerts.append(make_alert("INFO", "New account created", "T1136.001", event, 1))
            continue

        failures = recent[ip]
        while failures and now - failures[0]["time"] > WINDOW:
            failures.popleft()
        if not failures:
            open_alert.pop(ip, None)

        if event["type"] == "failed":
            failures.append(event)
            total = sum(f["count"] for f in failures)
            if ip in open_alert:     # same attack: update it, do not raise a new alert
                open_alert[ip]["failures"] += event["count"]
                open_alert[ip]["last_seen"] = now
            elif total >= FAIL_LIMIT:
                alert = make_alert("MEDIUM", "Brute force", "T1110.001", event, total)
                alert["first_seen"] = failures[0]["time"]
                open_alert[ip] = alert
                alerts.append(alert)

        elif event["type"] == "accepted":
            same_user = sum(f["count"] for f in failures if f["user"] == event["user"])
            if same_user >= FAIL_LIMIT:
                alerts.append(make_alert("CRITICAL", "Login after brute force", "T1078", event, same_user))
    return alerts


def make_alert(severity, rule, mitre, event, failures):
    return {"severity": severity, "rule": rule, "mitre": mitre, "ip": event["ip"],
            "user": event["user"] or "(blank)", "failures": failures if event["ip"] else "",
            "first_seen": event["time"], "last_seen": event["time"]}


def main():
    parser = argparse.ArgumentParser(description="Find login attacks in auth.log")
    parser.add_argument("logfile")
    parser.add_argument("--year", type=int, default=2017, help="auth.log does not record the year")
    parser.add_argument("--out", default="alerts.csv")
    args = parser.parse_args()

    with open(args.logfile, errors="replace") as f:
        events = parse(f, args.year)
    alerts = detect(events)
    order = ["CRITICAL", "MEDIUM", "INFO"]
    alerts.sort(key=lambda a: (order.index(a["severity"]), a["first_seen"]))

    failed = [e for e in events if e["type"] == "failed"]
    print(f"Failed logins: {sum(e['count'] for e in failed):,} from {len({e['ip'] for e in failed})} addresses")
    print(f"Successful logins: {sum(e['count'] for e in events if e['type'] == 'accepted')}")
    print(f"Alerts: {len(alerts)}\n")
    for a in alerts:
        print(f"{a['severity']:<9}{a['first_seen']}  {a['rule']:<24}{a['ip']:<17}{a['user']:<16}{a['failures']}")

    with open(args.out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(make_alert("", "", "", {"ip": "", "user": "", "time": ""}, 0)))
        writer.writeheader()
        writer.writerows(alerts)
    print(f"\nSaved to {args.out}")


if __name__ == "__main__":
    main()
