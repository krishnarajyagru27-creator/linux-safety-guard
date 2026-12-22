from __future__ import annotations

import os
import shutil
import stat
import subprocess
from dataclasses import dataclass, field

from .scanner import CheckResult, _is_root, _run


@dataclass
class FixAction:
    id: str
    title: str
    reason: str
    commands: list[str]
    requires_root: bool = False
    risky: bool = False
    result: str = ""
    applied: bool = False
    skipped: bool = False
    extra: dict = field(default_factory=dict)


def _pkg_manager():
    if shutil.which("pacman"):
        return "pacman"
    if shutil.which("apt"):
        return "apt"
    if shutil.which("dnf"):
        return "dnf"
    return None


def _has_ssh_keys() -> bool:
    home = os.path.expanduser("~")
    auth = os.path.join(home, ".ssh", "authorized_keys")
    return os.path.isfile(auth) and os.path.getsize(auth) > 0


def plan_fixes(results: list[CheckResult]) -> list[FixAction]:
    by_id = {r.id: r for r in results}
    fixes: list[FixAction] = []

    # 1. System updates (safe, high impact)
    r = by_id.get("updates")
    if r and r.status == "WARN":
        pm = _pkg_manager()
        cmd = {
            "pacman": "pacman -Syu --noconfirm",
            "apt": "DEBIAN_FRONTEND=noninteractive apt update && DEBIAN_FRONTEND=noninteractive apt upgrade -y",
            "dnf": "dnf upgrade -y",
        }.get(pm or "")
        if cmd:
            fixes.append(FixAction(
                id="updates", title="Update system packages",
                reason=r.summary, commands=[cmd],
                requires_root=True, risky=False,
            ))

    # 2. Home / .ssh permissions (safe, local user)
    r = by_id.get("home_perms")
    if r and r.status in ("WARN", "INFO"):
        home = os.path.expanduser("~")
        cmds = ["chmod o-rwx \"$HOME\""]
        ssh = os.path.join(home, ".ssh")
        if os.path.isdir(ssh):
            cmds.append("chmod 700 \"$HOME/.ssh\"")
            cmds.append("find \"$HOME/.ssh\" -maxdepth 1 -type f -name '*.pub' -exec chmod 644 {} + 2>/dev/null || true")
            cmds.append("find \"$HOME/.ssh\" -maxdepth 1 -type f ! -name '*.pub' -exec chmod 600 {} + 2>/dev/null || true")
        fixes.append(FixAction(
            id="home_perms", title="Tighten home & SSH permissions",
            reason=r.summary, commands=cmds, requires_root=False, risky=False,
        ))

    # 3. World-writable files in sensitive dirs
    r = by_id.get("world_writable")
    if r and r.status == "WARN":
        paths = r.extra.get("paths", [])
        if paths:
            quoted = " ".join(f'"{p}"' for p in paths)
            fixes.append(FixAction(
                id="world_writable", title="Remove world-writable bits on sensitive files",
                reason=r.summary, commands=[f"chmod o-w {quoted}"],
                requires_root=True, risky=True,
            ))

    # 4. Firewall (only when no firewall rules exist at all)
    r = by_id.get("firewall")
    if r and r.status == "WARN":
        cmds = []
        pm = _pkg_manager()
        if pm == "pacman" and "ufw" in str(r.summary + r.details):
            cmds.append("pacman -S --needed --noconfirm ufw")
        elif pm == "apt":
            cmds.append("DEBIAN_FRONTEND=noninteractive apt install -y ufw")
        elif pm == "dnf":
            cmds.append("dnf install -y firewalld")
        if pm == "dnf":
            cmds.append("systemctl enable --now firewalld")
        else:
            # keep SSH accessible if sshd is running
            ssh_active = shutil.which("systemctl") and _run(["systemctl", "is-active", "sshd"])[1].strip() == "active"
            if ssh_active:
                cmds.append("ufw allow ssh")
            cmds.append("ufw --force enable")
        fixes.append(FixAction(
            id="firewall", title="Install and enable a firewall",
            reason=r.summary, commands=cmds,
            requires_root=True, risky=True,
        ))

    # 5. SSH hardening (only if server actually runs)
    r = by_id.get("ssh")
    if r and r.status == "WARN":
        cfg = "/etc/ssh/sshd_config"
        cmds = [f"cp -n {cfg} {cfg}.lsguard.bak"]
        if _has_ssh_keys() or not shutil.which("sshd"):
            # only disable password auth if keys present on this user (safety)
            cmds.append(
                "sed -i -E 's/^#?\\s*PermitRootLogin\\s+.*/PermitRootLogin no/; "
                "s/^#?\\s*PasswordAuthentication\\s+.*/PasswordAuthentication no/; "
                "s/^#?\\s*PermitEmptyPasswords\\s+.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config"
            )
            cmds.append("sshd -t && systemctl restart sshd")
        else:
            cmds.append(
                "sed -i -E 's/^#?\\s*PermitRootLogin\\s+.*/PermitRootLogin no/; "
                "s/^#?\\s*PermitEmptyPasswords\\s+.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config"
            )
            cmds.append("sshd -t && systemctl restart sshd")
        fixes.append(FixAction(
            id="ssh", title="Harden SSH server config (with backup)",
            reason=r.summary, commands=cmds,
            requires_root=True, risky=True,
        ))

    # 6. fail2ban (opt-in, only if sshd active)
    r = by_id.get("fail2ban")
    if r and r.status == "INFO":
        sshd_active = False
        if shutil.which("systemctl"):
            for svc in ("sshd", "ssh"):
                if _run(["systemctl", "is-active", svc])[1].strip() == "active":
                    sshd_active = True
        if sshd_active:
            pm = _pkg_manager()
            install = {"pacman": "pacman -S --needed --noconfirm fail2ban",
                       "apt": "DEBIAN_FRONTEND=noninteractive apt install -y fail2ban",
                       "dnf": "dnf install -y fail2ban"}.get(pm or "")
            if install:
                fixes.append(FixAction(
                    id="fail2ban", title="Install & enable fail2ban",
                    reason=r.summary, commands=[install, "systemctl enable --now fail2ban"],
                    requires_root=True, risky=False,
                ))
    return fixes


def _execute(cmd: str, requires_root: bool, timeout: int = 90) -> tuple[int, str]:
    import signal
    argv = ["sh", "-c", cmd]
    if requires_root and not _is_root():
        if shutil.which("sudo"):
            argv = ["sudo", "-n"] + argv
        else:
            return 2, "root privileges required (no sudo found)"
    try:
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True,
        )
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.communicate(timeout=5)
        except Exception:
            pass
        return 3, f"timed out after {timeout}s (command stopped)"
    combined = (out or "") + (err or "")
    if "password is required" in combined.lower() or "a password is required" in combined.lower():
        return 2, "needs interactive sudo (run: sudo lsguard fix)"
    return proc.returncode, combined.strip()


def apply_fix(fix: FixAction, assume_yes: bool = False, dry_run: bool = False) -> FixAction:
    if dry_run:
        fix.result = "dry-run"
        return fix

    if not assume_yes:
        tag = " [RISK]" if fix.risky else ""
        prompt = f"Apply fix: {fix.title}{tag}? [y/N] "
        try:
            answer = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = "n"
        if answer not in ("y", "yes"):
            fix.skipped = True
            fix.result = "skipped by user"
            return fix

    outputs = []
    for cmd in fix.commands:
        rc, out = _execute(cmd, fix.requires_root)
        if out:
            outputs.append(out[-400:])
        if rc == 2 and "needs interactive sudo" in out or (rc == 2 and "root privileges required" in out):
            fix.skipped = True
            fix.result = out
            return fix
        if rc != 0:
            fix.result = f"failed (rc={rc}): {out or 'no output'}"
            return fix
    fix.applied = True
    fix.result = "applied" + (": " + outputs[-1][:160] if outputs and outputs[-1] else "")
    return fix


def render_fix_plan(fixes: list[FixAction]) -> str:
    lines = ["Linux Safety Guard - Fix Plan", "=" * 30]
    if not fixes:
        lines.append("No automatic fixes needed. Your scan looks good!")
        lines.append("Listening ports and SUID binaries require manual review.")
        return "\n".join(lines)
    for i, f in enumerate(fixes, 1):
        flag = " [RISK - requires confirmation]" if f.risky else ""
        root = " (needs root)" if f.requires_root else ""
        lines.append(f"{i}. {f.title}{flag}{root}")
        lines.append(f"   Reason: {f.reason}")
        for c in f.commands:
            lines.append(f"   $ {c}")
        lines.append("")
    lines.append("Review each command before allowing. Risky actions ask separately unless --yes is used.")
    return "\n".join(lines)
