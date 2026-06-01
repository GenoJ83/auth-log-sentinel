"""CLI entrypoint (`auth-sentinel`) for Linux auth.log intrusion detection & nftables export."""
from __future__ import annotations

import argparse
import json
import sys

from src import __version__
from src.core.parser import parse_auth_file
from src.engine.detector import AuthSentinel


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="auth-sentinel", description="Linux auth.log & SSHD Intrusion Sentinel")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze Linux auth.log for brute force, sprays & compromises")
    p_an.add_argument("--input", "-i", required=True)
    p_an.add_argument("--brute-threshold", type=int, default=5)
    p_an.add_argument("--json", action="store_true")

    p_blk = sub.add_parser("blocklist", help="Generate nftables drop-set snippet for abusive IPs")
    p_blk.add_argument("--input", "-i", required=True)
    p_blk.add_argument("--brute-threshold", type=int, default=5)

    args = parser.parse_args(argv)
    events = parse_auth_file(args.input)
    report = AuthSentinel.analyze(events, brute_threshold=args.brute_threshold)

    if args.command == "blocklist":
        print(AuthSentinel.render_nftables_blocklist(report["recommended_blocklist"]), end="")
        return 0

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Auth Log Sentinel Report ({args.input} — {report['total_events']} events, {report['unique_ips']} IPs)")
        if not report["alerts"]:
            print("  CLEAR: 0 intrusion alerts.")
        else:
            for a in report["alerts"]:
                print(f"  [{a['severity']:8s}] {a['rule_id']} ({a['mitre_technique']}) {a['message']}")
    return 1 if report["alerts"] else 0


if __name__ == "__main__":
    sys.exit(main())
