#!/usr/bin/env python3
"""Report IP addresses with repeated failed SSH logins in a Linux auth log."""
import argparse
import re
from collections import defaultdict

FAILED = re.compile(r"sshd.*Failed password for (?:invalid user )?(\S*) from (\S+) port")
ACCEPTED = re.compile(r"sshd.*Accepted \S+ for (\S+) from (\S+) port")


def analyse(lines, threshold=5):
    failures = defaultdict(list)
    success_after = defaultdict(set)
    for line in lines:
        if m := FAILED.search(line):
            failures[m.group(2)].append(m.group(1))
        elif m := ACCEPTED.search(line):
            user, ip = m.groups()
            if len(failures.get(ip, [])) >= threshold:
                success_after[ip].add(user)
    findings = [
        {"ip": ip, "failures": len(users), "users": sorted(set(users)),
         "logged_in_as": sorted(success_after.get(ip, []))}
        for ip, users in failures.items() if len(users) >= threshold
    ]
    return sorted(findings, key=lambda f: -f["failures"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("-t", "--threshold", type=int, default=5)
    args = p.parse_args()
    with open(args.logfile, errors="replace") as fh:
        findings = analyse(fh, args.threshold)
    if not findings:
        print("No IP address reached the threshold.")
    for f in findings:
        level = "CRITICAL" if f["logged_in_as"] else "WARNING"
        print(f"[{level}] {f['ip']}: {f['failures']} failed logins; users tried: {', '.join(f['users'])}")
        if f["logged_in_as"]:
            print(f"    Successful login afterwards as: {', '.join(f['logged_in_as'])}")


if __name__ == "__main__":
    main()
