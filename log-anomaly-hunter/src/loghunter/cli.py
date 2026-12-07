import argparse
import json
import sys

from .parsers import parse_file
from .detectors import run_detectors

ICONS = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED ]", "low": "[LOW ]"}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="loghunter", description="Hunt for anomalies in log files.")
    ap.add_argument("logfile")
    ap.add_argument("--format", choices=["auth", "web"], required=True,
                    help="auth = Linux auth.log / secure, web = nginx/apache access log")
    ap.add_argument("--year", type=int, help="year for auth.log timestamps (default: current)")
    ap.add_argument("--json", action="store_true", help="output JSON")
    args = ap.parse_args(argv)

    events = parse_file(args.logfile, args.format, args.year)
    findings = run_detectors(events, args.format)

    if args.json:
        print(json.dumps({"events": len(events), "findings": findings}, indent=2))
    else:
        print(f"Parsed {len(events)} events, {len(findings)} findings\n")
        for f in findings:
            print(f"{ICONS[f['severity']]} {f['rule']}: {f['summary']}")
            for ev in f["evidence"][:1]:
                print(f"        e.g. {ev[:110]}")
    return 1 if any(f["severity"] in ("high", "critical") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
