# 📜 Log Analyzer

Hunts authentication attacks in Linux `auth.log` files: brute-force sources,
invalid-user probing, sudo usage — and the lead that matters most, a
**successful login from an IP that was just brute-forcing you**.

Built by [Mwafak Ali Al-Mustafa](https://github.com/mwafakm) — Cyber Security
Engineer, Digital Forensics & Incident Response.

## What it detects

- Failed logins grouped by source IP and by targeted user
- **Brute-force candidates** — IPs at or above a configurable failure threshold,
  with first/last seen timestamps
- **Suspicious successful logins** — accepted logins from brute-force IPs
- Invalid-user probing (account enumeration)
- Sudo commands with user and timestamp

## Usage

```bash
# Human-readable report
python3 log_analyzer.py /path/to/auth.log

# Stricter brute-force threshold
python3 log_analyzer.py auth.log --threshold 3

# Machine-readable JSON for pipelines
python3 log_analyzer.py auth.log --json

# From stdin
cat auth.log | python3 log_analyzer.py -
```

Example output:

```text
== Authentication Log Analysis ==
Failed attempts by IP:   {'203.0.113.7': 6}
Failed attempts by user: {'root': 5, 'admin': 1}
Accepted logins:         2
Invalid-user probes:     {'oracle': 1}
Sudo commands:           1

[!] Brute-force candidates:
    203.0.113.7  6 failures  (Jan  1 10:00:01 -> Jan  1 10:00:11)

[!!] Successful login from a brute-force IP — investigate first:
    root from 203.0.113.7 at Jan  1 10:01:00
```

## Requirements

Python 3.10+, standard library only. Always analyze a **copy** of the log.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- Windows Security event log (4624/4625) support
- Time-window correlation (failures burst detection)
- Geo/ASN enrichment hooks

## License

MIT — see [LICENSE](LICENSE).
