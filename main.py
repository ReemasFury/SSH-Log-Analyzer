"""
SSH Log Threat Analyzer — Entry Point
======================================

Usage
-----
  # Static analysis (default — reads entire log file)
  python main.py
  python main.py --log logs/auth.log
  python main.py --log /var/log/auth.log --threshold 3 --window 120

  # Live mode (tails log for new entries in real time)
  python main.py --mode live
  python main.py --mode live --log /var/log/auth.log

  # Print only — skip saving reports/blocklist
  python main.py --no-save
"""

import argparse
import sys
import os

import config
from analyzer import analyze_lines
from reporter import print_threats, save_report, save_blocklist
from monitor  import live_monitor


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ssh-threat-analyzer",
        description=(
            "Real-time SSH brute-force detector and attacker IP blocklist generator.\n"
            "Parses auth.log, detects attack patterns, and outputs iptables-ready blocklists."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--log",
        default=config.LOG_FILE,
        metavar="PATH",
        help=f"Path to auth.log (default: {config.LOG_FILE})",
    )
    p.add_argument(
        "--mode",
        choices=["static", "live"],
        default="static",
        help="'static' = analyze whole file; 'live' = tail for new entries (default: static)",
    )
    p.add_argument(
        "--threshold",
        type=int,
        default=config.BRUTE_FORCE_THRESHOLD,
        metavar="N",
        help=f"Failed attempts to trigger brute-force alert (default: {config.BRUTE_FORCE_THRESHOLD})",
    )
    p.add_argument(
        "--window",
        type=int,
        default=config.TIME_WINDOW_SECONDS,
        metavar="SECS",
        help=f"Sliding window in seconds (default: {config.TIME_WINDOW_SECONDS})",
    )
    p.add_argument(
        "--no-save",
        action="store_true",
        help="Print to terminal only; do not write report or blocklist files",
    )
    return p


def _apply_cli_config(args: argparse.Namespace) -> None:
    """Push CLI overrides into the config module so all submodules pick them up."""
    config.BRUTE_FORCE_THRESHOLD = args.threshold
    config.TIME_WINDOW_SECONDS   = args.window


def run_static(args: argparse.Namespace) -> None:
    if not os.path.exists(args.log):
        print(f"[ERROR] Log file not found: {args.log}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Analyzing       : {args.log}")
    print(f"[*] Threshold       : {args.threshold} attempts / {args.window}s window\n")

    with open(args.log, "r") as f:
        lines = f.readlines()

    threats = analyze_lines(lines)
    print_threats(threats)

    if threats and not args.no_save:
        rpath = save_report(threats, label=args.log)
        bpath = save_blocklist(threats)
        print(f"[✓] Report    saved → {rpath}")
        print(f"[✓] Blocklist saved → {bpath}")
        print(f"\n    Apply blocklist:")
        print(f"    sudo xargs -a {bpath} -I{{}} iptables -I INPUT -s {{}} -j DROP\n")


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()
    _apply_cli_config(args)

    if args.mode == "live":
        live_monitor(args.log)
    else:
        run_static(args)


if __name__ == "__main__":
    main()