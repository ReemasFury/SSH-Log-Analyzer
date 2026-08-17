"""
analyzer.py — SSH Log Threat Detection Engine

Parses sshd entries from auth.log and detects:
  1. BRUTE_FORCE  — N failed attempts from one IP within a sliding time window
  2. COMPROMISE   — Successful login from an IP that previously triggered failures
  3. (Recon data) — Invalid user enumeration, tracked per-IP in targeting metadata

No external dependencies — stdlib only.
"""

import re
from datetime import datetime, timedelta
from collections import defaultdict
import config

# ── Regex patterns for sshd log lines ────────────────────────────────────
# Matches both:
#   "Failed password for root from 1.2.3.4 port 12345 ssh2"
#   "Failed password for invalid user pi from 1.2.3.4 port 12345 ssh2"
FAILED_RE = re.compile(
    r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
    r'Failed password for(?:\s+invalid user)?\s+(\S+)\s+from\s+([\d.]+)'
)

# Matches both password and publickey auth success
ACCEPTED_RE = re.compile(
    r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
    r'Accepted (?:password|publickey) for\s+(\S+)\s+from\s+([\d.]+)'
)

# Matches:
#   "Invalid user hadoop from 1.2.3.4 port 12345"
INVALID_USER_RE = re.compile(
    r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
    r'Invalid user\s+(\S+)\s+from\s+([\d.]+)'
)

_YEAR = datetime.now().year


def _parse_ts(raw: str) -> datetime:
    """
    Parse a syslog timestamp with no year ('Aug 17 09:01:01') into a
    datetime object, assuming the current year.
    Raises ValueError on malformed input — callers should catch this.
    """
    return datetime.strptime(f"{_YEAR} {raw.strip()}", "%Y %b %d %H:%M:%S")


class ThreatDetector:
    """
    Stateful, single-pass detector.

    Feed log lines through on_failed / on_accepted / on_invalid_user.
    Retrieve results via the .threats list.

    Design notes:
      - _failures stores per-IP timestamps inside the current sliding window.
        Each call to on_failed prunes stale entries before appending, so the
        window is always fresh without a background thread.
      - Once an IP crosses BRUTE_FORCE_THRESHOLD it's added to _flagged to
        prevent duplicate alerts for the same attack session.
      - _at_risk tracks any IP with at least one failure so we can instantly
        flag a subsequent success as a COMPROMISE regardless of window state.
    """

    def __init__(self):
        self._failures: dict[str, list[datetime]] = defaultdict(list)
        self._targets:  dict[str, set[str]]       = defaultdict(set)
        self._flagged:  set[str]                  = set()
        self._at_risk:  set[str]                  = set()
        self.threats:   list[dict]                = []

    def _prune(self, ip: str, now: datetime) -> None:
        """Drop attempt timestamps outside the current sliding window."""
        cutoff = now - timedelta(seconds=config.TIME_WINDOW_SECONDS)
        self._failures[ip] = [t for t in self._failures[ip] if t >= cutoff]

    def on_failed(self, ts: datetime, ip: str, user: str) -> None:
        self._prune(ip, ts)
        self._failures[ip].append(ts)
        self._targets[ip].add(user)
        self._at_risk.add(ip)

        count = len(self._failures[ip])
        if count >= config.BRUTE_FORCE_THRESHOLD and ip not in self._flagged:
            self._flagged.add(ip)
            severity = "HIGH" if count >= config.HIGH_SEVERITY_THRESHOLD else "MEDIUM"
            self.threats.append({
                "type":      "BRUTE_FORCE",
                "severity":  severity,
                "ip":        ip,
                "count":     count,
                "users":     sorted(self._targets[ip]),
                "timestamp": ts,
                "recommend": (
                    f"Block immediately → "
                    f"sudo iptables -I INPUT -s {ip} -j DROP"
                ),
            })

    def on_accepted(self, ts: datetime, ip: str, user: str) -> None:
        """
        A successful login from an IP that previously had failures is a
        COMPROMISE indicator — the attacker may have guessed a password.
        """
        if ip in self._at_risk:
            prior = len(self._failures.get(ip, []))
            self.threats.append({
                "type":      "COMPROMISE",
                "severity":  "CRITICAL",
                "ip":        ip,
                "count":     prior,
                "users":     [user],
                "timestamp": ts,
                "recommend": (
                    f"IMMEDIATE ACTION — terminate active session, "
                    f"audit '{user}' account for changes, "
                    f"block {ip}, rotate all credentials."
                ),
            })

    def on_invalid_user(self, ts: datetime, ip: str, user: str) -> None:
        """
        Invalid user attempts = reconnaissance / credential stuffing.
        Captured here for targeting metadata; the matching FAILED line
        (emitted by sshd alongside the Invalid user line) handles the
        actual failure count via on_failed.
        """
        self._targets[ip].add(user)


# Severity sort order for output (CRITICAL first)
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}


def analyze_lines(lines: list[str]) -> list[dict]:
    """
    Parse a sequence of raw log lines and return detected threats,
    sorted from most to least severe.

    Handles logs with no SSH entries gracefully — returns [].
    """
    detector = ThreatDetector()

    for line in lines:
        m = FAILED_RE.search(line)
        if m:
            try:
                detector.on_failed(_parse_ts(m.group(1)), m.group(3), m.group(2))
            except ValueError:
                pass
            continue

        m = ACCEPTED_RE.search(line)
        if m:
            try:
                detector.on_accepted(_parse_ts(m.group(1)), m.group(3), m.group(2))
            except ValueError:
                pass
            continue

        m = INVALID_USER_RE.search(line)
        if m:
            try:
                detector.on_invalid_user(_parse_ts(m.group(1)), m.group(3), m.group(2))
            except ValueError:
                pass

    return sorted(detector.threats, key=lambda t: _SEV_ORDER.get(t["severity"], 9))