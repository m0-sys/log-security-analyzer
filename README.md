# Log File Security Analyzer

A Python-based security tool that parses system log files, detects threats, resolves attacker hostnames, and generates a detailed incident report with actionable recommendations.

Built to demonstrate core SOC analyst skills including log analysis, threat detection, and incident reporting.

## Features

- Detects 6 threat types: brute force, unauthorized access, port scans, SQL injection, malware, and unusual logins
- Automatically confirms brute force attacks based on attempt threshold
- Resolves attacker IP addresses to hostnames using reverse DNS lookup
- Assigns severity ratings: Critical, High, Medium
- Color-coded terminal output for fast threat triage
- Generates actionable security recommendations per threat type
- Saves timestamped report as a `.txt` file

## Threat Detection

| Threat | Severity |
|--------|----------|
| SQL Injection | Critical |
| Malware Detection | Critical |
| Brute Force Attack | High |
| Unauthorized Access | High |
| Port Scan | High |
| Unusual Login Time | Medium |

## Technologies Used

- Python 3
- Re — regex pattern matching for threat detection
- Socket — reverse DNS hostname resolution
- Colorama — color-coded terminal output
- Collections — attack frequency tracking

## How to Run

1. Install dependencies:
pip install colorama
2. Add your log file to the project folder
3. Update the filepath in `main()` to match your log file
4. Run:
python log_analyzer.py

## Sample Output
LOG FILE SECURITY ANALYZER
Analyzing: sample.log
[SUMMARY]
Total threats detected : 14
Critical   : 2
High       : 11
Medium     : 1
[BRUTE FORCE ATTACKS CONFIRMED]
IP: 192.168.1.105 (Unknown) — 5 failed attempts — BLOCK RECOMMENDED
[THREAT DETAILS]
Severity : Critical
Threat   : Sql Injection
Source   : 185.220.101.45 (tor-exit-45.for-privacy.net)
Log      : ERROR SQL injection attempt detected from 185.220.101.45