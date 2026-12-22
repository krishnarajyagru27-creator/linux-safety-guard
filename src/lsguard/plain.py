from __future__ import annotations

from .defend import Threat
from .fixes import FixAction
from .response import Indicator, RECOVERY_PLAN
from .scanner import CheckResult, score_results

import re


def _plural(n: int, singular: str, plural: str | None = None) -> str:
    return f"{n} {singular if n == 1 else (plural or singular + 's')}"


NEEDS_ATTENTION = "NEEDS ATTENTION"
LOOKS_GOOD = "LOOKS GOOD"
FYI = "GOOD TO KNOW"


def simple_title(r: CheckResult) -> str:
    friendly = {
        "firewall": "Firewall (internet shield)",
        "updates": "System updates",
        "ssh": "Remote login (SSH)",
        "fail2ban": "Intruder blocker",
        "ports": "Open doors to the network",
        "suid": "Special system programs",
        "world_writable": "Files anyone can change",
        "home_perms": "Privacy of your files",
        "disk_encryption": "Disk encryption",
        "auto_updates": "Automatic updates",
    }
    return friendly.get(r.id, r.title)


def simple_problem(r: CheckResult) -> str:
    if r.status == "PASS":
        return ""
    d = r.details.lower()
    if r.id == "firewall":
        if "needs root" in d or "could not read" in d:
            return "We couldn't check your firewall because we need admin rights."
        if "no active firewall" in d or "no firewall" in d:
            return "Your firewall is off, so unwanted connections can reach your computer."
        return "We're not fully sure your firewall is protecting you."
    if r.id == "updates":
        if r.status == "WARN":
            m = re.search(r"(\d+)", r.summary)
            n = int(m.group(1)) if m else 1
            return f"{_plural(n, 'update is', 'updates are')} waiting. Updates often fix security holes."
        return "We couldn't check for updates automatically."
    if r.id == "ssh":
        if "not running" in r.summary.lower():
            return ""
        return "Remote login settings are weaker than recommended, if SSH is ever turned on."
    if r.id == "fail2ban":
        return "No automatic intruder blocker is installed (only important if you allow remote logins)."
    if r.id == "ports":
        m = re.search(r"(\d+)", r.summary)
        n = int(m.group(1)) if m else 1
        return f"{_plural(n, 'service is', 'services are')} open to the whole network — anyone on the network could reach them."
    if r.id == "suid":
        m = re.search(r"(\d+)", r.summary)
        n = int(m.group(1)) if m else 1
        return f"{_plural(n, 'special system program needs', 'special system programs need')} a quick look (usually normal)."
    if r.id == "world_writable":
        return "Some important files can be edited by anyone on this computer."
    if r.id == "home_perms":
        return "Your home or SSH folder is too open — other users might read your private files."
    if r.id == "disk_encryption":
        return "We couldn't confirm your disk is encrypted. If this is a laptop, encryption protects your data if it's lost."
    if r.id == "auto_updates":
        return "Automatic updates aren't set up, so you need to install updates yourself."
    return r.summary


def simple_ok(r: CheckResult) -> str:
    if r.id == "firewall":
        return "Your firewall is on and blocking unwanted connections."
    if r.id == "updates":
        return "Your system is up to date."
    if r.id == "ssh":
        return "You're not exposed to remote SSH logins right now."
    if r.id == "fail2ban":
        return "Intruder blocker is active."
    if r.id == "ports":
        return "No unexpected services are open to the whole network."
    if r.id == "suid":
        return "Special system programs look normal."
    if r.id == "world_writable":
        return "Important system folders are safe."
    if r.id == "home_perms":
        return "Your personal files and SSH folder are private."
    if r.id == "disk_encryption":
        return "Disk encryption appears to be on — your data is protected if the device is lost."
    if r.id == "auto_updates":
        return "Automatic updates appear to be enabled."
    return "Looks good."


def simple_action(r: CheckResult) -> str:
    if r.status == "PASS":
        return ""
    d = r.details.lower()
    if r.id == "firewall":
        if "needs root" in d or "could not read" in d:
            return "Run: sudo lsguard scan"
        return "Turn on a firewall: sudo lsguard fix"
    if r.id == "updates":
        return "Install updates: sudo lsguard fix"
    if r.id == "ssh":
        return "Harden remote login: sudo lsguard fix"
    if r.id == "ports":
        return "Check what's open with: ss -tulnp  (or block it: sudo lsguard defend)"
    if r.id == "suid":
        return "Usually fine — review only if you suspect an intrusion."
    if r.id == "world_writable":
        return "Remove write access: sudo lsguard fix"
    if r.id == "home_perms":
        return "Make files private: lsguard fix"
    if r.id == "fail2ban":
        return "Optional: install fail2ban if you allow remote logins."
    if r.id == "disk_encryption":
        return "Consider enabling full-disk encryption for laptops."
    if r.id == "auto_updates":
        return "Remember to run updates regularly (or enable automatic updates)."
    return r.fix


def _verdict(score: int) -> str:
    if score >= 90:
        return "Great shape — only minor things to note."
    if score >= 80:
        return "Pretty good — a few things to tidy up."
    if score >= 65:
        return "Okay, but you should fix a few things below."
    if score >= 50:
        return "Needs attention — please fix the items below."
    return "High risk — please fix the items below right away."


def render_simple_scan(results: list[CheckResult]) -> str:
    meta = score_results(results)
    attention = [r for r in results if r.status in ("WARN", "FAIL")]
    good = [r for r in results if r.status == "PASS"]
    info = [r for r in results if r.status == "INFO"]

    lines = [
        "Your Linux Safety Check",
        "=======================",
        f"Safety score: {meta['score']}/100  ({meta['grade']}) — {_verdict(meta['score'])}",
        f"Summary: {len(attention)} to fix, {len(good)} look good, {len(info)} to be aware of",
        "",
    ]
    if attention:
        lines.append(f"{NEEDS_ATTENTION} ({len(attention)})")
        lines.append("-" * len(NEEDS_ATTENTION))
        for i, r in enumerate(attention, 1):
            lines.append(f"{i}. {simple_title(r)}")
            lines.append(f"   Problem: {simple_problem(r) or r.summary}")
            lines.append(f"   What to do: {simple_action(r)}")
            lines.append("")
    if good:
        lines.append(f"{LOOKS_GOOD} ({len(good)})")
        lines.append("-" * len(LOOKS_GOOD))
        for r in good:
            lines.append(f"✓ {simple_title(r)}: {simple_ok(r)}")
        lines.append("")
    if info:
        lines.append(f"{FYI} ({len(info)})")
        lines.append("-" * len(FYI))
        for r in info:
            lines.append(f"• {simple_title(r)}: {simple_problem(r)}")
            if r.status == "INFO" and simple_action(r):
                lines.append(f"  Tip: {simple_action(r)}")
        lines.append("")
    lines.append("Want automatic help? Run: lsguard fix   (asks you before every change)")
    lines.append("Want the technical details? Run: sudo lsguard scan --technical --explain")
    return "\n".join(lines)


def simple_fix_title(f: FixAction) -> str:
    return {
        "updates": "Install waiting system updates",
        "home_perms": "Make your home/SSH files private",
        "world_writable": "Stop everyone from editing important files",
        "firewall": "Turn on a firewall",
        "ssh": "Make remote login safer (with a backup)",
        "fail2ban": "Add an intruder blocker",
    }.get(f.id, f.title)


def simple_fix_reason(f: FixAction) -> str:
    if f.id == "updates":
        return "Fixes known security holes in your programs."
    if f.id == "home_perms":
        return "Keeps your private files and SSH keys away from other users."
    if f.id == "world_writable":
        return "Stops other users from changing important system files."
    if f.id == "firewall":
        return "Blocks unwanted connections from the network."
    if f.id == "ssh":
        return "Makes it harder for someone to break in through remote login."
    if f.id == "fail2ban":
        return "Automatically blocks IPs that try to guess passwords."
    return f.reason


def render_simple_fix_plan(fixes: list[FixAction]) -> str:
    lines = [
        "What I can fix for you",
        "======================",
    ]
    if not fixes:
        lines.append("Nothing needs fixing right now. Nice work!")
        lines.append("(Open ports and special system programs still need a human eye.)")
        return "\n".join(lines)
    for i, f in enumerate(fixes, 1):
        risk = " — please read carefully" if f.risky else ""
        lines.append(f"{i}. {simple_fix_title(f)}{risk}")
        lines.append(f"   Why: {simple_fix_reason(f)}")
        lines.append(f"   Command: {f.commands[-1] if f.commands else 'manual step'}")
        lines.append("")
    lines.append("I will ask 'y/N' before each change. Nothing happens unless you say yes.")
    lines.append("Preview without doing anything: lsguard fix --dry-run")
    lines.append("Allow everything: sudo lsguard fix -y")
    return "\n".join(lines)


def simple_threat_title(t: Threat) -> str:
    if t.id.startswith("shell_"):
        return "A suspicious remote-control connection is active"
    if t.id.startswith("brute_"):
        return f"Someone is repeatedly trying to guess your password ({t.extra.get('ip', 'unknown IP')})"
    if t.id.startswith("port_"):
        return f"Program is open to the whole network on port {t.extra.get('port', '?')}"
    if t.id.startswith("indicator_"):
        return f"Suspicious change found: {t.title}"
    return t.title


def simple_threat_action(t: Threat) -> str:
    if t.id.startswith("shell_"):
        return "Stop that program right away."
    if t.id.startswith("brute_"):
        return "Block that attacker's IP address."
    if t.id.startswith("port_"):
        return "Close it to outside traffic if you don't need it open."
    return t.action


def simple_threat_evidence(t: Threat) -> str:
    if t.id.startswith("shell_"):
        return "A program that looks like a remote-control shell has an active internet connection."
    if t.id.startswith("brute_"):
        return t.evidence
    if t.id.startswith("port_"):
        return f"A program is accepting connections from anyone on port {t.extra.get('port', '?')}."
    return t.evidence[:160]


def render_simple_defend(threats: list[Threat]) -> str:
    high = sum(1 for t in threats if t.severity == "HIGH")
    lines = [
        "Active Attack Check",
        "===================",
        f"Found: {len(threats)} item(s) to look at | Serious: {high}",
        "",
    ]
    if not threats:
        lines.append("No active attack signs right now.")
        lines.append("Keep your firewall on, updates installed, and SSH protected.")
        return "\n".join(lines)
    for i, t in enumerate(threats, 1):
        tag = "SERIOUS" if t.severity == "HIGH" else "CHECK THIS"
        lines.append(f"{i}. [{tag}] {simple_threat_title(t)}")
        lines.append(f"   What's happening: {simple_threat_evidence(t)}")
        lines.append(f"   What to do: {simple_threat_action(t)}")
        lines.append("")
    lines.append("I will ask before blocking or stopping anything. Nothing happens unless you say yes.")
    lines.append("Emergency cut-off: sudo lsguard defend --isolate -y  (undo: --restore)")
    return "\n".join(lines)


SIMPLE_RECOVERY = [
    ("Unplug from the internet", "So the attacker cannot keep accessing your computer."),
    ("Save this report", "Keep a copy on another device: lsguard respond --json -o evidence.json"),
    ("Change your passwords from a DIFFERENT, clean device", "Email, banking, GitHub, Wi-Fi, SSH keys — turn on 2-step verification."),
    ("Copy only your personal files (photos, documents)", "Don't copy programs or scripts from the infected computer."),
    ("Reinstall your operating system from official media", "This is the only sure way to remove a hidden attacker."),
    ("Restore your files, then run: sudo lsguard fix -y", "This puts your safety settings back in place."),
]


def render_simple_response(indicators: list[Indicator]) -> str:
    high = [i for i in indicators if i.severity == "HIGH"]
    lines = [
        "Hacked? Quick Safety Check",
        "==========================",
        f"Checked {len(indicators)} common hiding spots | Serious signs: {len(high)}",
        "",
        "Important: no app can promise your computer is 100% clean.",
        "This checks the most common places attackers hide, then tells you what to do.",
        "",
    ]
    if high:
        lines.append("SERIOUS SIGNS FOUND")
        lines.append("-------------------")
        for i in high:
            lines.append(f"• {i.title}: {i.finding}")
            lines.append(f"  Next: {i.next_step}")
        lines.append("")
    else:
        lines.append("No obvious break-in signs in the places we checked.")
        lines.append("")
    lines.append("If you think you were hacked, here is the real fix:")
    lines.append("--------------------------------------------------")
    for n, (step, why) in enumerate(SIMPLE_RECOVERY, 1):
        lines.append(f"{n}. {step}")
        lines.append(f"   {why}")
    return "\n".join(lines)
