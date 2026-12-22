from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .report import render_json, render_markdown, render_text
from .fixes import apply_fix, plan_fixes, render_fix_plan
from .response import collect_indicators, render_response
from .scanner import run_scan, score_results


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lsguard",
        description="Linux Safety Guard - friendly Linux security audit & safety helper.",
    )
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Run a security/safety scan")
    scan.add_argument("--json", action="store_true", help="Output JSON")
    scan.add_argument("--md", action="store_true", help="Output Markdown")
    scan.add_argument("--explain", action="store_true", help="Show why each check matters")
    scan.add_argument("-o", "--output", help="Write report to a file")
    scan.add_argument("--fail-on-warn", action="store_true", help="Exit 1 if any WARN/FAIL found (useful for CI)")

    explain_cmd = sub.add_parser("explain", help="Explain what the checks do")
    explain_cmd.add_argument("topic", nargs="?", default="all", help="Topic to explain (or 'all')")

    fix = sub.add_parser("fix", help="Interactively apply safe fixes for issues found")
    fix.add_argument("-y", "--yes", action="store_true", help="Allow all safe fixes without prompting")
    fix.add_argument("--dry-run", action="store_true", help="Show what would be fixed without running commands")
    fix.add_argument("--explain", action="store_true", help="Show explanations in the initial scan")

    resp = sub.add_parser("respond", help="Check for compromise indicators & show a real recovery plan")
    resp.add_argument("--json", action="store_true", help="Output JSON evidence report")
    resp.add_argument("-o", "--output", help="Write report to a file")

    sub.add_parser("checks", help="List available checks")
    return p


TOPICS = {
    "firewall": "Checks if a firewall (ufw/firewalld/iptables) is active. Firewalls block unwanted incoming connections.",
    "updates": "Checks for pending system updates. Patching closes known security holes.",
    "ssh": "Reviews sshd_config for risky settings (root/password login). Important if you run an SSH server.",
    "ports": "Lists services listening on all interfaces. Unexpected open ports increase attack surface.",
    "suid": "Finds SUID binaries. SUID runs as owner (often root); unnecessary ones are risky.",
    "permissions": "Checks home/.ssh and sensitive files for overly open permissions.",
    "fail2ban": "Checks for fail2ban, which bans IPs after repeated failed logins.",
    "encryption": "Looks for signs of disk encryption (LUKS). Protects data if device is stolen.",
}


def cmd_explain(topic: str) -> int:
    topic = topic.lower().strip()
    if topic == "all":
        print("Linux Safety Guard checks:\n")
        for k, v in TOPICS.items():
            print(f"- {k}: {v}")
        print("\nRun `lsguard scan --explain` for per-result explanations.")
        return 0
    if topic in TOPICS:
        print(f"{topic}: {TOPICS[topic]}")
        return 0
    print(f"Unknown topic '{topic}'. Available: {', '.join(TOPICS.keys())}, all", file=sys.stderr)
    return 2


def cmd_scan(args: argparse.Namespace) -> int:
    results = run_scan()
    if args.json:
        out = render_json(results)
    elif args.md:
        out = render_markdown(results, explain=args.explain)
    else:
        out = render_text(results, explain=args.explain)

    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"Report written to {args.output}")
        meta = score_results(results)
        print(f"Score: {meta['score']}/100 (Grade {meta['grade']})")
    else:
        print(out)

    if args.fail_on_warn:
        meta = score_results(results)
        c = meta["counts"]
        if c.get("WARN", 0) > 0 or c.get("FAIL", 0) > 0:
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        # default to scan
        args.command = "scan"
        args.json = False
        args.md = False
        args.explain = False
        args.output = None
        args.fail_on_warn = False
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "explain":
        return cmd_explain(args.topic)
    if args.command == "fix":
        results = run_scan()
        print(render_text(results, explain=args.explain))
        print()
        fixes = plan_fixes(results)
        print(render_fix_plan(fixes))
        print()
        if args.dry_run:
            return 0
        applied = 0
        skipped = 0
        failed = 0
        for f in fixes:
            apply_fix(f, assume_yes=args.yes, dry_run=False)
            if f.applied:
                applied += 1
                print(f"[OK] {f.title}: {f.result}")
            elif f.skipped:
                skipped += 1
                print(f"[SKIP] {f.title}: {f.result}")
            else:
                failed += 1
                print(f"[FAIL] {f.title}: {f.result}")
        print(f"\nDone: {applied} applied, {skipped} skipped, {failed} failed.")
        print("Re-run `lsguard scan` to see your new score.")
        return 0 if failed == 0 else 1

    if args.command == "respond":
        indicators = collect_indicators()
        out = render_response(indicators, json_mode=args.json)
        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
            print(f"Evidence report written to {args.output}")
            high = sum(1 for r in indicators if r.severity == "HIGH")
            print(f"HIGH severity indicators: {high}")
        else:
            print(out)
        return 0

    if args.command == "checks":
        from .scanner import ALL_CHECKS
        for fn in ALL_CHECKS:
            print(f"- {fn.__name__}")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
