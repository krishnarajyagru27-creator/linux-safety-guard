from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field

from .response import collect_indicators
from .scanner import _is_root, _run, run_scan, score_results

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PRIVATE_IPS = ("127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
               "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
               "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
               "100.64.", "100.101.", "100.115.", "169.254.", "0.0.0.0")

SUSPICIOUS_CMD = re.compile(
    r"bash\s+-i|/dev/tcp/|nc\s+-[el]|ncat\s+-[el]|reverse.?shell|python[23]?\s+-c\s+['\"].*socket|curl[^\n|]*\|\s*(ba)?sh",
    re.IGNORECASE,
)


@dataclass
class Threat:
    id: str
    title: str
    severity: str  # HIGH, MEDIUM, INFO
    evidence: str
    action: str
    commands: list[str]
    risky: bool = False
    requires_root: bool = True
    applied: bool = False
    result: str = ""
    extra: dict = field(default_factory=dict)


def _is_private(ip: str) -> bool:
    return any(ip.startswith(p) for p in PRIVATE_IPS)


def _block_ip_commands(ip: str) -> list[str]:
    return [
        f"iptables -C INPUT -s {ip} -j DROP 2>/dev/null || iptables -I INPUT -s {ip} -j DROP",
        f"iptables -C OUTPUT -d {ip} -j DROP 2>/dev/null || iptables -I OUTPUT -d {ip} -j DROP",
    ]


def detect_active_shells() -> list[Threat]:
    if not shutil.which("ss"):
        return []
    rc, out, _ = _run(["ss", "-tnp"], timeout=5)
    if rc != 0:
        return []
    threats = []
    seen = set()
    for line in out.splitlines():
        if "ESTAB" not in line:
            continue
        m = re.search(r'pid=(\d+)', line)
        cmd = re.search(r'users:\(\("([^"]+)"', line)
        pid = m.group(1) if m else ""
        proc = cmd.group(1) if cmd else "unknown"
        is_shell_proc = proc in ("bash", "sh", "dash", "zsh", "nc", "ncat", "socat", "netcat")
        if not (SUSPICIOUS_CMD.search(line) or is_shell_proc):
            continue
        key = (pid, proc)
        if key in seen:
            continue
        seen.add(key)
        cmds = [f"kill -TERM {pid}"] if pid.isdigit() else []
        threats.append(Threat(
            id=f"shell_{pid or proc}",
            title=f"Suspicious active connection ({proc})",
            severity="HIGH",
            evidence=line.strip()[:220],
            action=f"Terminate PID {pid}" if pid else "Manual termination required",
            commands=cmds,
            risky=True,
            requires_root=True,
            extra={"pid": pid, "proc": proc},
        ))
    return threats


def detect_ssh_bruteforce() -> list[Threat]:
    lines: list[str] = []
    if shutil.which("journalctl"):
        rc, out, _ = _run(["journalctl", "-u", "sshd", "--since", "1 hour ago", "--no-pager"], timeout=8)
        if rc == 0:
            lines.extend(out.splitlines())
    for log in ("/var/log/auth.log", "/var/log/secure"):
        if os.path.isfile(log):
            try:
                lines.extend(open(log, encoding="utf-8", errors="ignore").read().splitlines()[-500:])
            except Exception:
                pass
    counts: dict[str, int] = {}
    for line in lines:
        if "Failed password" in line or "Invalid user" in line:
            m = IPV4.search(line)
            if m:
                ip = m.group(0)
                if not _is_private(ip):
                    counts[ip] = counts.get(ip, 0) + 1
    threats = []
    for ip, count in sorted(counts.items(), key=lambda kv: -kv[1]):
        if count >= 5:
            threats.append(Threat(
                id=f"brute_{ip}",
                title=f"SSH brute-force from {ip} ({count} failures)",
                severity="HIGH",
                evidence=f"{count} failed SSH login attempts in recent logs from {ip}",
                action=f"Block {ip} in iptables (INPUT + OUTPUT)",
                commands=_block_ip_commands(ip),
                risky=False,
                requires_root=True,
                extra={"ip": ip, "count": count},
            ))
    return threats


def detect_exposed_tcp_ports() -> list[Threat]:
    if not shutil.which("ss"):
        return []
    rc, out, _ = _run(["ss", "-tlnp"], timeout=5)
    if rc != 0:
        return []
    threats = []
    seen = set()
    for line in out.splitlines():
        parts = line.split()
        if line.startswith("tcp") and len(parts) >= 5:
            local = parts[4]
        elif line.startswith("LISTEN") and len(parts) >= 4:
            local = parts[3]
        else:
            continue
        if not (local.startswith("0.0.0.0:") or local.startswith("[::]:")):
            continue
        port = local.rsplit(":", 1)[-1]
        if port in seen or port in ("22", "80", "443"):
            continue
        seen.add(port)
        proc = ""
        if "users:((" in line:
            proc = line.split("users:((", 1)[1].split(")", 1)[0].split(",")[0].split('"')[0]
        threats.append(Threat(
            id=f"port_{port}",
            title=f"TCP port {port} exposed on all interfaces" + (f" ({proc})" if proc else ""),
            severity="MEDIUM",
            evidence=line.strip()[:200],
            action=f"Firewall-block inbound TCP/{port}",
            commands=[f"iptables -C INPUT -p tcp --dport {port} -j DROP 2>/dev/null || iptables -I INPUT -p tcp --dport {port} -j DROP"],
            risky=True,
            requires_root=True,
            extra={"port": port, "proc": proc},
        ))
    return threats


ISOLATE_RULES = [
    "iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || iptables -I INPUT -i lo -j ACCEPT",
    "iptables -C OUTPUT -o lo -j ACCEPT 2>/dev/null || iptables -I OUTPUT -o lo -j ACCEPT",
    "iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "iptables -C INPUT ! -i lo -j DROP 2>/dev/null || iptables -I INPUT ! -i lo -j DROP",
    "iptables -C OUTPUT ! -o lo -j DROP 2>/dev/null || iptables -I OUTPUT ! -o lo -j DROP",
]

RESTORE_RULES = [
    "iptables -D OUTPUT ! -o lo -j DROP 2>/dev/null || true",
    "iptables -D INPUT ! -i lo -j DROP 2>/dev/null || true",
]


def detect_threats() -> list[Threat]:
    threats: list[Threat] = []
    threats.extend(detect_active_shells())
    threats.extend(detect_ssh_bruteforce())
    threats.extend(detect_exposed_tcp_ports())
    for ind in collect_indicators():
        if ind.severity == "HIGH":
            threats.append(Threat(
                id=f"indicator_{ind.id}",
                title=ind.title,
                severity="HIGH",
                evidence=ind.finding,
                action="Manual investigation required (do not auto-delete unknown files)",
                commands=[],
                risky=True,
                requires_root=True,
            ))
    return threats


def _exec(cmd: str, requires_root: bool, timeout: int = 30) -> tuple[int, str]:
    import signal
    argv = ["sh", "-c", cmd]
    if requires_root and not _is_root():
        if shutil.which("sudo"):
            argv = ["sudo", "-n"] + argv
        else:
            return 2, "root privileges required (no sudo found)"
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, start_new_session=True)
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.communicate(timeout=5)
        except Exception:
            pass
        return 3, "timed out"
    text = ((out or "") + (err or "")).strip()
    if "password is required" in text.lower() or "a password is required" in text.lower():
        return 2, "needs interactive sudo (run: sudo lsguard defend)"
    return proc.returncode, text


def apply_threat(t: Threat, assume_yes: bool = False, dry_run: bool = False) -> None:
    if dry_run:
        t.result = "dry-run"
        return
    if not t.commands:
        t.result = "manual review only"
        return
    if not assume_yes:
        tag = " [RISK]" if t.risky else ""
        try:
            ans = input(f"Block/contain: {t.title}{tag}? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "n"
        if ans not in ("y", "yes"):
            t.result = "skipped by user"
            return
    for cmd in t.commands:
        rc, out = _exec(cmd, t.requires_root)
        if rc != 0:
            t.result = f"failed (rc={rc}): {out or 'no output'}"
            return
    t.applied = True
    t.result = "contained"


def render_defend(threats: list[Threat], json_mode: bool = False) -> str:
    import json
    if json_mode:
        return json.dumps({"mode": "defend", "threats": [t.__dict__ for t in threats]}, indent=2)
    lines = [
        "Linux Safety Guard - Active Defense Check",
        "=" * 42,
        f"Threats found: {len(threats)} | HIGH: {sum(1 for t in threats if t.severity == 'HIGH')}",
        "",
    ]
    if not threats:
        lines.append("No active attack indicators detected right now.")
        lines.append("Keep your firewall on, system updated, and SSH key-protected.")
        return "\n".join(lines)
    for i, t in enumerate(threats, 1):
        lines.append(f"{i}. [{t.severity}] {t.title}")
        lines.append(f"   Evidence: {t.evidence}")
        lines.append(f"   Action: {t.action}")
        for c in t.commands:
            lines.append(f"   $ {c}")
        lines.append("")
    return "\n".join(lines)


def recheck() -> str:
    results = run_scan()
    meta = score_results(results)
    threats = detect_threats()
    high = sum(1 for t in threats if t.severity == "HIGH")
    lines = [
        "",
        "Post-action verification:",
        "-" * 25,
        f"Safety score: {meta['score']}/100 (Grade {meta['grade']})",
        f"Remaining HIGH threats: {high}",
    ]
    for t in threats:
        if t.severity == "HIGH":
            lines.append(f"  ! {t.title}: {t.evidence}")
    if high == 0:
        lines.append("No high-severity active threats remain detected.")
    else:
        lines.append("High-severity indicators remain. Disconnect from network and follow `lsguard respond`.")
    lines.append("Note: absence of detected threats is not proof of a clean system.")
    return "\n".join(lines)
