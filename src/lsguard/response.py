from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .scanner import _run

SUSPICIOUS_PATTERNS = [
    (r"curl[^\n|]*\|\s*(ba)?sh", "pipe-to-shell download"),
    (r"wget[^\n|]*\|\s*(ba)?sh", "wget pipe-to-shell"),
    (r"/dev/tcp/", "bash /dev/tcp network redirect"),
    (r"base64\s+-d", "obfuscated base64 payload"),
    (r"\bnc\s+.*-e\b|\bncat\s+.*-e\b", "netcat reverse shell flag"),
    (r"chmod\s+[^\n]*\+s", "sets SUID bit"),
    (r"chattr\s+\+i", "immutable-file lock (anti-removal)"),
    (r"python[23]?\s+-c\s+['\"].*socket", "python socket one-liner"),
    (r"bash\s+-i\s+>&\s*/dev/tcp", "interactive reverse shell"),
]


@dataclass
class Indicator:
    id: str
    title: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    finding: str
    why: str
    next_step: str
    extra: dict = field(default_factory=dict)


def _match_patterns(text: str) -> list[str]:
    hits = []
    for pattern, label in SUSPICIOUS_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            hits.append(label)
    return sorted(set(hits))


def _recent_files(paths: list[str], days: int = 7) -> list[str]:
    now = datetime.now().timestamp()
    cutoff = now - days * 86400
    recent = []
    for p in paths:
        try:
            st = os.stat(p)
            if st.st_mtime >= cutoff:
                recent.append(f"{p} (modified {datetime.fromtimestamp(st.st_mtime).strftime('%Y-%m-%d %H:%M')})")
        except Exception:
            continue
    return recent


def check_cron_persistence() -> Indicator:
    sources: dict[str, str] = {}
    if shutil.which("crontab"):
        rc, out, _ = _run(["crontab", "-l"], timeout=3)
        if rc == 0 and out.strip():
            sources["user crontab"] = out
    for p in ["/etc/crontab"]:
        if os.path.isfile(p):
            try:
                sources[p] = open(p, encoding="utf-8", errors="ignore").read()
            except Exception:
                pass
    for d in ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly"]:
        if os.path.isdir(d):
            try:
                for name in os.listdir(d):
                    fp = os.path.join(d, name)
                    if os.path.isfile(fp):
                        sources[fp] = open(fp, encoding="utf-8", errors="ignore").read()
            except Exception:
                pass
    hits = []
    for src, text in sources.items():
        matched = _match_patterns(text)
        if matched:
            hits.append(f"{src}: {', '.join(matched)}")
    if hits:
        return Indicator(
            "cron", "Suspicious cron persistence", "HIGH",
            "; ".join(hits[:5]),
            "Attackers often add cron jobs to regain access after reboot.",
            "Inspect the listed files and remove unauthorized entries. Do not delete blindly.",
            extra={"hits": hits},
        )
    return Indicator(
        "cron", "Cron persistence", "INFO",
        f"Scanned {len(sources)} cron source(s); no suspicious patterns matched.",
        "Cron jobs are a common persistence mechanism.",
        "No suspicious pattern found. Review manually if you suspect compromise.",
    )


def check_shell_startup() -> Indicator:
    home = os.path.expanduser("~")
    paths = [
        os.path.join(home, ".bashrc"), os.path.join(home, ".bash_profile"),
        os.path.join(home, ".profile"), os.path.join(home, ".zshrc"),
        "/etc/profile", "/etc/bash.bashrc",
    ]
    if os.path.isdir("/etc/profile.d"):
        paths.extend(os.path.join("/etc/profile.d", n) for n in os.listdir("/etc/profile.d"))
    hits = []
    for p in paths:
        if not os.path.isfile(p):
            continue
        try:
            text = open(p, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        matched = _match_patterns(text)
        if matched:
            hits.append(f"{p}: {', '.join(matched)}")
    if hits:
        return Indicator(
            "startup", "Suspicious shell startup content", "HIGH",
            "; ".join(hits[:5]),
            "Malicious commands in shell startup files run every time you open a terminal.",
            "Open the listed files and remove unauthorized lines.",
            extra={"hits": hits},
        )
    return Indicator(
        "startup", "Shell startup files", "INFO",
        "No suspicious patterns found in shell startup files.",
        "Shell rc files can hide persistent backdoors.",
        "No action needed from this check.",
    )


def check_recent_suid() -> Indicator:
    paths: list[str] = []
    for root in ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/tmp"):
        if not os.path.isdir(root):
            continue
        try:
            for name in os.listdir(root):
                p = os.path.join(root, name)
                try:
                    st = os.lstat(p)
                except Exception:
                    continue
                if stat.S_ISREG(st.st_mode) and (st.st_mode & stat.S_ISUID):
                    paths.append(p)
        except Exception:
            continue
    recent = _recent_files(paths, days=7)
    if recent:
        return Indicator(
            "recent_suid", "Recently modified SUID binaries", "HIGH",
            "; ".join(recent[:6]),
            "Newly created SUID binaries are a classic privilege-escalation backdoor.",
            "Inspect these files immediately: ls -l <path>, and verify against your package manager.",
            extra={"recent": recent},
        )
    return Indicator(
        "recent_suid", "Recently modified SUID binaries", "INFO",
        f"Checked {len(paths)} SUID binaries; none modified in the last 7 days.",
        "Fresh SUID files can signal privilege-escalation abuse.",
        "No action needed from this check.",
    )


def check_ssh_keys() -> Indicator:
    home = os.path.expanduser("~")
    auth = os.path.join(home, ".ssh", "authorized_keys")
    if not os.path.isfile(auth):
        return Indicator("ssh_keys", "SSH authorized keys", "INFO",
            "No ~/.ssh/authorized_keys file.", "Unexpected SSH keys allow silent remote access.",
            "No action needed.")
    try:
        lines = [l.strip() for l in open(auth, encoding="utf-8", errors="ignore") if l.strip() and not l.startswith("#")]
        keys = [l for l in lines if l.startswith(("ssh-", "ecdsa-", "sk-"))]
        weird = [l for l in lines if l not in keys]
    except Exception as exc:
        return Indicator("ssh_keys", "SSH authorized keys", "INFO", f"Could not read: {exc}", "", "Check manually.")
    issues = []
    if weird:
        issues.append(f"{len(weird)} non-key line(s) / command option(s) found")
    mtime = datetime.fromtimestamp(os.stat(auth).st_mtime).strftime("%Y-%m-%d %H:%M")
    if issues:
        return Indicator("ssh_keys", "SSH authorized keys", "MEDIUM",
            "; ".join(issues) + f"; {len(keys)} key(s) total, last modified {mtime}",
            "Command options in authorized_keys can execute arbitrary commands on login.",
            "Read ~/.ssh/authorized_keys and remove any key/option you do not recognize.",
            extra={"count": len(keys), "weird": weird})
    return Indicator("ssh_keys", "SSH authorized keys", "INFO",
        f"{len(keys)} key(s) present; last modified {mtime}. Only you can verify if they are yours.",
        "Unrecognized SSH keys grant persistent remote access.",
        "Review ~/.ssh/authorized_keys to confirm every key is yours.")


def check_uid0_accounts() -> Indicator:
    try:
        import pwd
        uid0 = [e.pw_name for e in pwd.getpwall() if e.pw_uid == 0]
    except Exception as exc:
        return Indicator("uid0", "Root-equivalent accounts", "INFO", str(exc), "", "Check /etc/passwd manually.")
    extra = [u for u in uid0 if u != "root"]
    if extra:
        return Indicator("uid0", "Root-equivalent accounts", "HIGH",
            "UID 0 accounts: " + ", ".join(uid0),
            "Any UID 0 account has full root privileges; extra ones can be hidden backdoor accounts.",
            "Inspect /etc/passwd and remove unauthorized UID 0 accounts.",
            extra={"accounts": extra})
    return Indicator("uid0", "Root-equivalent accounts", "INFO",
        "Only 'root' has UID 0.", "Extra UID 0 accounts are a common backdoor.",
        "No action needed.")


def check_recent_systemd() -> Indicator:
    dirs = ["/etc/systemd/system", "/usr/local/lib/systemd/system"]
    files: list[str] = []
    for d in dirs:
        if os.path.isdir(d):
            for root, _, names in os.walk(d):
                files.extend(os.path.join(root, n) for n in names)
    recent = _recent_files(files, days=7)
    suspicious = []
    for p in recent:
        try:
            text = open(p, encoding="utf-8", errors="ignore").read()
            if _match_patterns(text) or re.search(r"ExecStart.*(curl|wget|/tmp/|/dev/shm/)", text):
                suspicious.append(p)
        except Exception:
            continue
    if suspicious:
        return Indicator("systemd", "Suspicious recent systemd units", "HIGH",
            "; ".join(suspicious[:6]),
            "Recently added systemd services can auto-start malware on boot.",
            "Inspect with: systemctl cat <unit>; disable unauthorized units.",
            extra={"recent": recent})
    return Indicator("systemd", "Recent systemd units", "INFO",
        f"{len(recent)} unit file(s) modified in last 7 days; no suspicious patterns matched.",
        "New systemd units are a common boot-persistence method.",
        "No suspicious pattern found.")


def check_suspicious_processes() -> Indicator:
    if not shutil.which("ps"):
        return Indicator("procs", "Process check", "INFO", "ps unavailable", "", "")
    rc, out, _ = _run(["ps", "-eo", "pid,user,args"], timeout=5)
    if rc != 0:
        return Indicator("procs", "Process check", "INFO", "ps failed", "", "")
    hits = []
    for line in out.splitlines():
        low = line.lower()
        if re.search(r"bash\s+-i|/dev/tcp/|nc\s+-[el]|ncat\s+-[el]|reverse.?shell", low):
            hits.append(line.strip()[:180])
    if hits:
        return Indicator("procs", "Suspicious process command lines", "HIGH",
            "; ".join(hits[:4]),
            "Reverse shells or interactive network shells may indicate active compromise.",
            "Verify the process; if unauthorized, disconnect network and investigate immediately.",
            extra={"hits": hits})
    return Indicator("procs", "Process check", "INFO",
        "No obvious reverse-shell command lines found in running processes.",
        "Active backdoors may show up as unusual shell/network processes.",
        "No action needed from this check.")


ALL_RESPONSE_CHECKS = [
    check_cron_persistence,
    check_shell_startup,
    check_recent_suid,
    check_recent_systemd,
    check_ssh_keys,
    check_uid0_accounts,
    check_suspicious_processes,
]


def collect_indicators() -> list[Indicator]:
    out = []
    for fn in ALL_RESPONSE_CHECKS:
        try:
            out.append(fn())
        except Exception as exc:
            out.append(Indicator(fn.__name__, "Check error", "INFO", str(exc), "", "Re-run or report issue."))
    return out


RECOVERY_PLAN = [
    ("Disconnect from the network", "Unplug Ethernet / turn off Wi-Fi so the attacker cannot continue accessing or exfiltrating data."),
    ("Do NOT just run a 'cleaner' and continue", "A script cannot prove a machine is clean: kernel rootkits, stolen keys, and persistence can survive."),
    ("Preserve this evidence report", "Save `lsguard respond --json` to a USB/other device before making changes."),
    ("Investigate the high-severity findings", "Review any HIGH items above (cron, startup files, recent SUID, systemd units, UID 0 accounts)."),
    ("Rotate credentials from a CLEAN device", "Change passwords & passkeys for email, banking, GitHub, SSH keys, VPN, Wi-Fi and enable 2FA."),
    ("Back up personal files (not executables)", "Copy documents/photos only; do not restore binaries/scripts from the infected system."),
    ("Reinstall the OS from trusted media", "Wipe disks and reinstall from an official image; this is the only reliable way to 'unhack'."),
    ("Restore data and re-harden", "Restore files, run `sudo lsguard fix -y`, re-scan with `lsguard respond` and `sudo lsguard scan`."),
]


def render_response(results: list[Indicator], json_mode: bool = False) -> str:
    if json_mode:
        return json.dumps({
            "tool": "linux-safety-guard",
            "mode": "incident-response",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "indicators": [r.__dict__ for r in results],
            "recovery_plan": [{"step": t, "detail": d} for t, d in RECOVERY_PLAN],
        }, indent=2)
    high = sum(1 for r in results if r.severity == "HIGH")
    lines = [
        "Linux Safety Guard - Incident Response Check",
        "=" * 46,
        f"Indicators checked: {len(results)} | HIGH severity: {high}",
        "",
        "IMPORTANT: No tool can guarantee a compromised machine is clean.",
        "This checks for common compromise indicators and gives a real recovery plan.",
        "",
    ]
    for r in results:
        lines.append(f"[{r.severity}] {r.title}")
        lines.append(f"  - Finding: {r.finding}")
        lines.append(f"  - Why: {r.why}")
        lines.append(f"  - Next: {r.next_step}")
        lines.append("")
    lines.append("Recovery plan (the real 'unhack'):")
    lines.append("-" * 34)
    for i, (title, detail) in enumerate(RECOVERY_PLAN, 1):
        lines.append(f"{i}. {title}")
        lines.append(f"   {detail}")
        lines.append("")
    return "\n".join(lines)
