"""
monitor.py — Real-Time Log Monitor

Opens auth.log, seeks to the current end (ignores history), and processes
new lines as they arrive. Uses a simple poll loop — no inotify or third-party
dependencies needed.

Threats are printed immediately. On Ctrl+C the session summary is saved to
reports/ and the blocklist is written to blocklist/.
"""

import time
import os
import sys
from analyzer import analyze_lines
from reporter import print_threats, save_report, save_blocklist
import config

_POLL_INTERVAL = 0.5   # seconds between reads — low enough to feel real-time


def live_monitor(log_path: str = config.LOG_FILE) -> None:
    """
    Tail log_path for new sshd entries and report threats as they appear.
    All threats seen in the session are aggregated for the final report.
    """
    if not os.path.exists(log_path):
        print(f"[ERROR] Log file not found: {log_path}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Live monitoring : {log_path}")
    print(f"[*] Threshold       : {config.BRUTE_FORCE_THRESHOLD} attempts "
          f"/ {config.TIME_WINDOW_SECONDS}s")
    print(f"[*] Press Ctrl+C to stop and save final report.\n")

    session_threats: list[dict] = []
    pending:         list[str]  = []

    with open(log_path, "r") as f:
        f.seek(0, 2)   # jump to end — we only want lines written from now on

        try:
            while True:
                line = f.readline()
                if line:
                    pending.append(line)
                else:
                    # Batch-process any accumulated lines
                    if pending:
                        new_threats = analyze_lines(pending)
                        if new_threats:
                            print_threats(new_threats)
                            session_threats.extend(new_threats)
                        pending.clear()
                    time.sleep(_POLL_INTERVAL)

        except KeyboardInterrupt:
            print("\n[*] Stopping monitor …")
            # Flush anything still in the buffer
            if pending:
                last = analyze_lines(pending)
                if last:
                    print_threats(last)
                    session_threats.extend(last)

            if session_threats:
                rpath = save_report(session_threats, label=f"live:{log_path}")
                bpath = save_blocklist(session_threats)
                print(f"[✓] Report    saved → {rpath}")
                print(f"[✓] Blocklist saved → {bpath}")
                print(f"\n    Apply blocklist:")
                print(f"    sudo xargs -a {bpath} -I{{}} iptables -I INPUT -s {{}} -j DROP\n")
            else:
                print("[✓] No threats detected during this session.\n")