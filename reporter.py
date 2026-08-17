"""
reporter.py — Threat Output Formatter

Two output channels:
  1. Terminal  — ANSI-coloured, human-readable, severity-coded
  2. Files     — structured threat report (.txt) + iptables-ready blocklist

Zero external dependencies.
"""

import os
from datetime import datetime
import config

# ── ANSI colour codes ─────────────────────────────────────────────────────
_RED    = "\033[91m"
_ORANGE = "\033[93m"
_YELLOW = "\033[33m"
_CYAN   = "\033[96m"
_GREEN  = "\033[92m"
_BOLD   = "\033[1m"
_DIM    = "\033[2m"
_RESET  = "\033[0m"

_SEV_COLOR = {"CRITICAL": _RED, "HIGH": _ORANGE, "MEDIUM": _YELLOW}
_SEV_ICON  = {"CRITICAL": "🔴", "HIGH":  "🟠",   "MEDIUM": "🟡"}


def _line(char="─", width=62) -> str:
    return char * width


def print_threats(threats: list[dict]) -> None:
    """Pretty-print all threats to stdout with colours and severity icons."""
    if not threats:
        print(f"\n{_GREEN}[✓] No threats detected in the provided log data.{_RESET}\n")
        return

    print(f"\n{_BOLD}{_line('═')}{_RESET}")
    print(f"{_BOLD}  SSH THREAT REPORT  ·  {datetime.now():%Y-%m-%d %H:%M:%S}{_RESET}")
    print(f"{_BOLD}{_line('═')}{_RESET}\n")

    for i, t in enumerate(threats, 1):
        color = _SEV_COLOR.get(t["severity"], "")
        icon  = _SEV_ICON.get(t["severity"],  "⚪")

        print(f"{color}{_BOLD}[{i}]  {icon}  {t['type']}  —  {t['severity']}{_RESET}")
        print(f"  {'IP Address':<18}: {_BOLD}{t['ip']}{_RESET}")
        print(f"  {'Detected At':<18}: {t['timestamp']:%Y-%m-%d %H:%M:%S}")
        print(f"  {'Attempt Count':<18}: {t['count']}")
        print(f"  {'Targeted Users':<18}: {', '.join(t['users'])}")
        print(f"  {'Action':<18}: {color}{t['recommend']}{_RESET}")
        print(f"{_DIM}{_line()}{_RESET}\n")

    # Summary bar
    c = sum(1 for t in threats if t["severity"] == "CRITICAL")
    h = sum(1 for t in threats if t["severity"] == "HIGH")
    m = sum(1 for t in threats if t["severity"] == "MEDIUM")
    print(
        f"{_BOLD}  TOTAL: {len(threats)}  |  "
        f"{_RED}CRITICAL: {c}{_RESET}{_BOLD}  |  "
        f"{_ORANGE}HIGH: {h}{_RESET}{_BOLD}  |  "
        f"{_YELLOW}MEDIUM: {m}{_RESET}\n"
    )


def save_report(threats: list[dict], label: str = "") -> str:
    """
    Write a structured plain-text threat report to reports/.
    Returns the path of the saved file.
    """
    os.makedirs(config.REPORT_DIR, exist_ok=True)
    tag      = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join(config.REPORT_DIR, f"threat_report_{tag}.txt")

    with open(filepath, "w") as f:
        f.write(f"{'='*62}\n")
        f.write(f"SSH THREAT REPORT\n")
        f.write(f"Generated  : {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        if label:
            f.write(f"Source     : {label}\n")
        f.write(
            f"Thresholds : {config.BRUTE_FORCE_THRESHOLD} attempts "
            f"/ {config.TIME_WINDOW_SECONDS}s window\n"
        )
        f.write(f"{'='*62}\n\n")

        if not threats:
            f.write("No threats detected.\n")
        else:
            for i, t in enumerate(threats, 1):
                f.write(f"[{i}]  {t['type']}  —  {t['severity']}\n")
                f.write(f"  IP Address     : {t['ip']}\n")
                f.write(f"  Detected At    : {t['timestamp']:%Y-%m-%d %H:%M:%S}\n")
                f.write(f"  Attempt Count  : {t['count']}\n")
                f.write(f"  Targeted Users : {', '.join(t['users'])}\n")
                f.write(f"  Action         : {t['recommend']}\n")
                f.write(f"  {'-'*58}\n\n")

            c = sum(1 for t in threats if t["severity"] == "CRITICAL")
            h = sum(1 for t in threats if t["severity"] == "HIGH")
            m = sum(1 for t in threats if t["severity"] == "MEDIUM")
            f.write(f"\nSUMMARY\n{'─'*30}\n")
            f.write(f"Total Threats : {len(threats)}\n")
            f.write(f"CRITICAL      : {c}\n")
            f.write(f"HIGH          : {h}\n")
            f.write(f"MEDIUM        : {m}\n")

    return filepath


def save_blocklist(threats: list[dict]) -> str:
    """
    Write one attacker IP per line to blocklist/blocked_ips.txt.

    The file is iptables-ready — apply with:
      sudo xargs -a blocklist/blocked_ips.txt -I{} iptables -I INPUT -s {} -j DROP
    """
    os.makedirs(config.BLOCKLIST_DIR, exist_ok=True)
    filepath = os.path.join(config.BLOCKLIST_DIR, "blocked_ips.txt")

    attacker_ips = sorted({
        t["ip"] for t in threats
        if t["type"] in ("BRUTE_FORCE", "COMPROMISE")
    })

    with open(filepath, "w") as f:
        f.write(f"# SSH attacker blocklist\n")
        f.write(f"# Generated : {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        f.write(
            f"# Apply     : sudo xargs -a {filepath} -I{{}} "
            f"iptables -I INPUT -s {{}} -j DROP\n#\n"
        )
        for ip in attacker_ips:
            f.write(f"{ip}\n")

    return filepath