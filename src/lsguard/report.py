from __future__ import annotations

import json
from datetime import datetime, timezone
from .scanner import CheckResult, score_results

STATUS_ICON = {"PASS": "[PASS]", "WARN": "[WARN]", "FAIL": "[FAIL]", "INFO": "[INFO]"}


def render_text(results: list[CheckResult], explain: bool = False) -> str:
    meta = score_results(results)
    lines = []
    lines.append("Linux Safety Guard - Security Scan Report")
    lines.append("=" * 44)
    lines.append(f"Score: {meta['score']}/100  Grade: {meta['grade']}")
    c = meta["counts"]
    lines.append(f"Summary: {c.get('PASS',0)} pass, {c.get('WARN',0)} warn, {c.get('FAIL',0)} fail, {c.get('INFO',0)} info")
    lines.append("")
    for r in results:
        icon = STATUS_ICON.get(r.status, "[?]")
        lines.append(f"{icon} {r.title}  (risk: {r.risk})")
        lines.append(f"  - {r.summary}")
        if r.details:
            lines.append(f"  - Details: {r.details}")
        if r.status in ("WARN", "FAIL", "INFO"):
            lines.append(f"  - Fix: {r.fix}")
        if explain:
            lines.append(f"  - Why: {r.explain}")
        lines.append("")
    lines.append("Tip: Run with --explain for more context, or --json for machine-readable output.")
    lines.append("Note: This tool provides best-effort checks, not a guarantee of security.")
    return "\n".join(lines)


def render_json(results: list[CheckResult]) -> str:
    meta = score_results(results)
    payload = {
        "tool": "linux-safety-guard",
        "version": "0.1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "score": meta,
        "results": [r.__dict__ for r in results],
    }
    return json.dumps(payload, indent=2)


def render_markdown(results: list[CheckResult], explain: bool = False) -> str:
    meta = score_results(results)
    lines = []
    lines.append("# Linux Safety Guard Report")
    lines.append("")
    lines.append(f"- **Score:** {meta['score']}/100 (Grade {meta['grade']})")
    c = meta["counts"]
    lines.append(f"- **Summary:** {c.get('PASS',0)} pass, {c.get('WARN',0)} warn, {c.get('FAIL',0)} fail, {c.get('INFO',0)} info")
    lines.append("")
    lines.append("| Status | Check | Risk | Summary |")
    lines.append("|---|---|---|---|")
    for r in results:
        lines.append(f"| {r.status} | {r.title} | {r.risk} | {r.summary} |")
    lines.append("")
    lines.append("## Details & Fixes")
    lines.append("")
    for r in results:
        lines.append(f"### {r.title} — {r.status}")
        lines.append("")
        lines.append(f"- **Risk:** {r.risk}")
        lines.append(f"- **Summary:** {r.summary}")
        if r.details:
            lines.append(f"- **Details:** {r.details}")
        lines.append(f"- **Fix:** {r.fix}")
        if explain:
            lines.append(f"- **Why it matters:** {r.explain}")
        lines.append("")
    lines.append("> This tool provides best-effort checks, not a guarantee of security.")
    return "\n".join(lines)
