#!/usr/bin/env python3
"""Log Analyzer — hunt authentication attacks in Linux auth logs.

Parses sshd / sudo lines from an auth.log-style file and reports:
  * failed and successful logins, grouped by source IP and user
  * brute-force candidates (an IP with >= N failed attempts)
  * invalid-user probing and sudo usage

Standard library only. Read-only analysis; works on copies of logs.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
SUDO_RE = re.compile(r"sudo:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<cmd>.+)$")


def analyze(lines, brute_force_threshold: int = 5) -> dict:
    failed_by_ip: Counter = Counter()
    failed_by_user: Counter = Counter()
    accepted: list[dict] = []
    invalid_users: Counter = Counter()
    sudo_commands: list[dict] = []
    first_seen: dict = {}
    last_seen: dict = {}

    for line in lines:
        stamp = line[:15].strip()  # syslog prefix "Mmm dd hh:mm:ss"
        if m := FAILED_RE.search(line):
            ip, user = m.group("ip"), m.group("user")
            failed_by_ip[ip] += 1
            failed_by_user[user] += 1
            first_seen.setdefault(ip, stamp)
            last_seen[ip] = stamp
        elif m := ACCEPTED_RE.search(line):
            accepted.append({"user": m.group("user"), "ip": m.group("ip"),
                             "time": stamp})
        elif m := INVALID_RE.search(line):
            invalid_users[m.group("user")] += 1
        elif m := SUDO_RE.search(line):
            sudo_commands.append({"user": m.group("user"),
                                  "command": m.group("cmd").strip(),
                                  "time": stamp})

    brute_force = [
        {"ip": ip, "failed_attempts": count,
         "first_seen": first_seen.get(ip), "last_seen": last_seen.get(ip)}
        for ip, count in failed_by_ip.most_common()
        if count >= brute_force_threshold
    ]
    # A success from an IP that also failed a lot is the highest-value lead.
    suspicious_success = [a for a in accepted
                          if failed_by_ip.get(a["ip"], 0) >= brute_force_threshold]

    return {
        "failed_by_ip": dict(failed_by_ip.most_common()),
        "failed_by_user": dict(failed_by_user.most_common()),
        "accepted_logins": accepted,
        "invalid_user_probes": dict(invalid_users.most_common()),
        "sudo_commands": sudo_commands,
        "brute_force_candidates": brute_force,
        "suspicious_successful_logins": suspicious_success,
    }


def render_text(report: dict) -> str:
    out = ["== Authentication Log Analysis =="]
    out.append(f"Failed attempts by IP:   {report['failed_by_ip'] or 'none'}")
    out.append(f"Failed attempts by user: {report['failed_by_user'] or 'none'}")
    out.append(f"Accepted logins:         {len(report['accepted_logins'])}")
    out.append(f"Invalid-user probes:     {report['invalid_user_probes'] or 'none'}")
    out.append(f"Sudo commands:           {len(report['sudo_commands'])}")
    if report["brute_force_candidates"]:
        out.append("\n[!] Brute-force candidates:")
        for c in report["brute_force_candidates"]:
            out.append(f"    {c['ip']}  {c['failed_attempts']} failures  "
                       f"({c['first_seen']} -> {c['last_seen']})")
    if report["suspicious_successful_logins"]:
        out.append("\n[!!] Successful login from a brute-force IP — investigate first:")
        for a in report["suspicious_successful_logins"]:
            out.append(f"    {a['user']} from {a['ip']} at {a['time']}")
    if not report["brute_force_candidates"]:
        out.append("\nNo brute-force candidates at the current threshold.")
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="log-analyzer", description=__doc__)
    parser.add_argument("logfile", help="path to auth.log copy ('-' for stdin)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failed attempts that flag an IP (default 5)")
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    args = parser.parse_args(argv)

    if args.logfile == "-":
        lines = sys.stdin.readlines()
    else:
        path = Path(args.logfile)
        if not path.is_file():
            print(f"error: not a file: {path}", file=sys.stderr)
            return 2
        lines = path.read_text(errors="replace").splitlines()

    report = analyze(lines, args.threshold)
    print(json.dumps(report, indent=2) if args.json else render_text(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
