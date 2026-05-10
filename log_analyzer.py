import re
import socket
import datetime
from collections import defaultdict
from colorama import Fore, Style, init

init(autoreset=True)

PATTERNS = {
    "brute_force":     r"Failed login attempt for user (\w+) from ([\d.]+)",
    "unauthorized":    r"Unauthorized access attempt to (\S+) from ([\d.]+)",
    "port_scan":       r"Port scan detected from ([\d.]+)",
    "sql_injection":   r"SQL injection attempt detected from ([\d.]+)",
    "malware":         r"Malware signature detected in file upload from ([\d.]+)",
    "unusual_login":   r"Unusual login time detected for user (\w+) from ([\d.]+)",
}

SEVERITY = {
    "brute_force":   "High",
    "unauthorized":  "High",
    "port_scan":     "High",
    "sql_injection": "Critical",
    "malware":       "Critical",
    "unusual_login": "Medium",
}

SEVERITY_COLOR = {
    "Critical": Fore.RED + Style.BRIGHT,
    "High":     Fore.RED,
    "Medium":   Fore.YELLOW,
    "Low":      Fore.GREEN,
}

def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Unknown"

def parse_log(filepath):
    events = []
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            for threat, pattern in PATTERNS.items():
                match = re.search(pattern, line)
                if match:
                    events.append({
                        "line":     line,
                        "threat":   threat,
                        "severity": SEVERITY[threat],
                        "groups":   match.groups(),
                    })
    return events

def detect_brute_force(events, threshold=3):
    attempts = defaultdict(int)
    for e in events:
        if e["threat"] == "brute_force":
            ip = e["groups"][-1]
            attempts[ip] += 1

    confirmed = {}
    for ip, count in attempts.items():
        if count >= threshold:
            confirmed[ip] = count
    return confirmed

def generate_report(events, brute_force_ips):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = []
    lines.append("=" * 60)
    lines.append("          LOG FILE SECURITY ANALYSIS REPORT")
    lines.append(f"          Generated: {timestamp}")
    lines.append("=" * 60)

    lines.append(f"\n[SUMMARY]")
    lines.append(f"  Total threats detected : {len(events)}")

    counts = defaultdict(int)
    for e in events:
        counts[e["severity"]] += 1
    for sev in ["Critical", "High", "Medium", "Low"]:
        if counts[sev]:
            lines.append(f"  {sev:<10} : {counts[sev]}")

    if brute_force_ips:
        lines.append(f"\n[BRUTE FORCE ATTACKS CONFIRMED]")
        for ip, count in brute_force_ips.items():
            hostname = get_hostname(ip)
            lines.append(f"  IP: {ip} ({hostname}) — {count} failed attempts — BLOCK RECOMMENDED")

    lines.append(f"\n[THREAT DETAILS]")
    for e in events:
        ip = e["groups"][-1]
        hostname = get_hostname(ip)
        lines.append(f"\n  Severity : {e['severity']}")
        lines.append(f"  Threat   : {e['threat'].replace('_', ' ').title()}")
        lines.append(f"  Source   : {ip} ({hostname})")
        lines.append(f"  Log      : {e['line']}")

    lines.append(f"\n[RECOMMENDATIONS]")
    threats = set(e["threat"] for e in events)
    if "brute_force" in threats:
        lines.append("  - Implement account lockout after 3 failed login attempts")
        lines.append("  - Enable multi-factor authentication")
    if "port_scan" in threats:
        lines.append("  - Review and tighten firewall rules")
        lines.append("  - Consider deploying an IDS/IPS system")
    if "sql_injection" in threats:
        lines.append("  - Audit all database queries for parameterization")
        lines.append("  - Deploy a Web Application Firewall (WAF)")
    if "malware" in threats:
        lines.append("  - Quarantine affected systems immediately")
        lines.append("  - Run a full endpoint security scan")
    if "unusual_login" in threats:
        lines.append("  - Review login time policies")
        lines.append("  - Notify affected users and verify legitimacy")

    lines.append("\n" + "=" * 60)
    lines.append("END OF REPORT")
    lines.append("=" * 60)
    return "\n".join(lines)

def print_report(report):
    for line in report.split("\n"):
        if "Critical" in line:
            print(Fore.RED + Style.BRIGHT + line)
        elif "High" in line:
            print(Fore.RED + line)
        elif "Medium" in line:
            print(Fore.YELLOW + line)
        elif "BLOCK RECOMMENDED" in line:
            print(Fore.RED + Style.BRIGHT + line)
        elif "RECOMMENDATIONS" in line or "BRUTE FORCE" in line:
            print(Fore.CYAN + line)
        elif line.startswith("="):
            print(Fore.CYAN + line)
        else:
            print(line)

def main():
    filepath = "sample.log"
    print(Fore.CYAN + Style.BRIGHT + "\n  LOG FILE SECURITY ANALYZER")
    print(Fore.CYAN + f"  Analyzing: {filepath}\n")

    events = parse_log(filepath)
    brute_force_ips = detect_brute_force(events, threshold=3)
    report = generate_report(events, brute_force_ips)

    print_report(report)

    filename = f"log_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(filename, "w") as f:
        f.write(report)
    print(Fore.CYAN + f"\n[*] Report saved to {filename}")

main()