from __future__ import annotations

import os
import shutil
import stat
import subprocess
from dataclasses import dataclass


@dataclass
class CheckResult:
    id: str
    title: str
    status: str  # PASS, WARN, FAIL, INFO
    risk: str    # LOW, MEDIUM, HIGH
    summary: str
    details: str
    fix: str
    explain: str


def _run(cmd: list[str], timeout: int = 5) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)


def _read_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def check_firewall() -> CheckResult:
    if shutil.which("ufw"):
        rc, out, _ = _run(["ufw", "status"])
        low = out.lower()
        if rc == 0 and "status: active" in low:
            return CheckResult(
                "firewall", "Firewall", "PASS", "HIGH",
                "UFW firewall is active.",
                out.splitlines()[0] if out else "active",
                "No action needed.",
                "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
            )
        detail = out.splitlines()[0] if out else "status unavailable (may need sudo)"
        if "inactive" in low:
            return CheckResult(
                "firewall", "Firewall", "WARN", "HIGH",
                "UFW is installed but not active.", detail,
                "Enable it: sudo ufw allow ssh (if needed) && sudo ufw enable",
                "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
            )
        return CheckResult(
            "firewall", "Firewall", "INFO", "HIGH",
            "Could not confirm UFW status.", detail,
            "Check manually: sudo ufw status verbose",
            "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
        )

    if shutil.which("firewall-cmd"):
        rc, out, _ = _run(["firewall-cmd", "--state"])
        if rc == 0 and "running" in out:
            return CheckResult(
                "firewall", "Firewall", "PASS", "HIGH",
                "firewalld is running.", out,
                "No action needed.",
                "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
            )
        return CheckResult(
            "firewall", "Firewall", "WARN", "HIGH",
            "firewalld is not running.", out or "not running",
            "Start it: sudo systemctl enable --now firewalld",
            "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
        )

    if shutil.which("iptables"):
        rc, out, _ = _run(["iptables", "-S"])
        rules = [l for l in out.splitlines() if l.startswith("-A") or l.startswith("-P")]
        if rc == 0 and any(l.startswith("-A") for l in rules):
            return CheckResult(
                "firewall", "Firewall", "PASS", "MEDIUM",
                "iptables rules detected.", f"{len([l for l in rules if l.startswith('-A')])} rule(s) found",
                "Make sure rules are saved and default-deny where appropriate.",
                "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
            )
        return CheckResult(
            "firewall", "Firewall", "WARN", "HIGH",
            "No active firewall manager detected.", "No ufw/firewalld and no iptables rules found.",
            "Install/enable a firewall (e.g., ufw or firewalld) for your distro.",
            "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
        )

    return CheckResult(
        "firewall", "Firewall", "WARN", "HIGH",
        "No firewall tool detected.", "ufw/firewalld/iptables not found.",
        "Install a firewall. On Arch: sudo pacman -S ufw && sudo ufw enable.",
        "A firewall blocks unwanted incoming connections and reduces exposure to remote attacks.",
    )


def check_ssh() -> CheckResult:
    cfg = "/etc/ssh/sshd_config"
    if not os.path.exists(cfg):
        return CheckResult(
            "ssh", "SSH Hardening", "PASS", "MEDIUM",
            "SSH server config not found (sshd likely not installed).", f"{cfg} missing",
            "No action needed unless you run an SSH server.",
            "Exposed SSH with weak settings can allow brute-force or unauthorized access.",
        )
    content = _read_file(cfg)
    if not content:
        return CheckResult(
            "ssh", "SSH Hardening", "INFO", "MEDIUM",
            "Could not read sshd_config (permission denied).", "Run as root for a full SSH audit.",
            "Re-run: sudo lsguard scan",
            "Exposed SSH with weak settings can allow brute-force or unauthorized access.",
        )
    settings: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            settings[parts[0].lower()] = parts[1].strip().lower()

    issues = []
    permit_root = settings.get("permitrootlogin", "prohibit-password")
    if permit_root in ("yes",):
        issues.append("PermitRootLogin is enabled")
    pw_auth = settings.get("passwordauthentication", "yes")
    if pw_auth == "yes":
        issues.append("PasswordAuthentication is enabled (prefer SSH keys)")
    empty = settings.get("permitemptypasswords", "no")
    if empty == "yes":
        issues.append("PermitEmptyPasswords is enabled")
    x11 = settings.get("x11forwarding", "no")
    # x11 forwarding is a mild note, not a failure

    if issues:
        return CheckResult(
            "ssh", "SSH Hardening", "WARN", "MEDIUM",
            f"{len(issues)} SSH hardening suggestion(s).", "; ".join(issues),
            "Edit /etc/ssh/sshd_config: set PermitRootLogin no, PasswordAuthentication no (after adding keys), PermitEmptyPasswords no; then restart sshd.",
            "Exposed SSH with weak settings can allow brute-force or unauthorized access.",
        )
    return CheckResult(
        "ssh", "SSH Hardening", "PASS", "MEDIUM",
        "SSH config looks reasonably hardened.",
        f"PermitRootLogin={permit_root}, PasswordAuthentication={pw_auth}",
        "No action needed.",
        "Exposed SSH with weak settings can allow brute-force or unauthorized access.",
    )


def check_updates() -> CheckResult:
    # Arch
    if shutil.which("checkupdates"):
        rc, out, _ = _run(["checkupdates"], timeout=10)
        # checkupdates exits 0 with updates, 2 with no updates
        count = len([l for l in out.splitlines() if l.strip()])
        if rc == 0 and count > 0:
            return CheckResult(
                "updates", "System Updates", "WARN", "HIGH",
                f"{count} package update(s) available.", "Pending updates detected.",
                "Update: sudo pacman -Syu",
                "Unpatched packages can contain known vulnerabilities attackers exploit.",
            )
        if rc == 2 or (rc == 0 and count == 0):
            return CheckResult(
                "updates", "System Updates", "PASS", "HIGH",
                "No pending package updates detected.", "System appears up to date.",
                "No action needed.",
                "Unpatched packages can contain known vulnerabilities attackers exploit.",
            )

    if shutil.which("pacman"):
        rc, out, _ = _run(["pacman", "-Qu"], timeout=10)
        if rc == 0 and out.strip():
            count = len([l for l in out.splitlines() if l.strip()])
            return CheckResult(
                "updates", "System Updates", "WARN", "HIGH",
                f"{count} package update(s) available.", "pacman -Qu reports updates.",
                "Update: sudo pacman -Syu",
                "Unpatched packages can contain known vulnerabilities attackers exploit.",
            )
        if rc == 1 and not out.strip():
            return CheckResult(
                "updates", "System Updates", "PASS", "HIGH",
                "No pending package updates detected.", "pacman -Qu reports none.",
                "No action needed.",
                "Unpatched packages can contain known vulnerabilities attackers exploit.",
            )

    # Debian/Ubuntu
    if shutil.which("apt"):
        rc, out, _ = _run(["apt", "list", "--upgradable"], timeout=10)
        lines = [l for l in out.splitlines() if l and not l.startswith("Listing...")]
        if lines:
            return CheckResult(
                "updates", "System Updates", "WARN", "HIGH",
                f"{len(lines)} package update(s) available.", "apt reports upgradable packages.",
                "Update: sudo apt update && sudo apt upgrade",
                "Unpatched packages can contain known vulnerabilities attackers exploit.",
            )
        return CheckResult(
            "updates", "System Updates", "INFO", "HIGH",
            "Could not confirm updates (or none listed).", "apt list --upgradable returned no packages.",
            "Run: sudo apt update && sudo apt upgrade",
            "Unpatched packages can contain known vulnerabilities attackers exploit.",
        )

    # Fedora
    if shutil.which("dnf"):
        rc, out, _ = _run(["dnf", "check-update", "-q"], timeout=15)
        lines = [l for l in out.splitlines() if l.strip()]
        if rc == 100 and lines:
            return CheckResult(
                "updates", "System Updates", "WARN", "HIGH",
                f"{len(lines)} update(s) available.", "dnf check-update reports updates.",
                "Update: sudo dnf upgrade",
                "Unpatched packages can contain known vulnerabilities attackers exploit.",
            )
        if rc == 0:
            return CheckResult(
                "updates", "System Updates", "PASS", "HIGH",
                "No pending package updates detected.", "dnf check-update reports none.",
                "No action needed.",
                "Unpatched packages can contain known vulnerabilities attackers exploit.",
            )

    return CheckResult(
        "updates", "System Updates", "INFO", "HIGH",
        "Could not determine update status.", "Unsupported package manager or check unavailable.",
        "Check updates using your distro's package manager.",
        "Unpatched packages can contain known vulnerabilities attackers exploit.",
    )


def check_fail2ban() -> CheckResult:
    if shutil.which("fail2ban-client"):
        rc, out, _ = _run(["fail2ban-client", "ping"])
        if rc == 0 and "pong" in out.lower():
            return CheckResult(
                "fail2ban", "Brute-force Protection (fail2ban)", "PASS", "MEDIUM",
                "fail2ban is running.", out,
                "No action needed.",
                "fail2ban bans IPs that show malicious signs (like too many failed logins).",
            )
        return CheckResult(
            "fail2ban", "Brute-force Protection (fail2ban)", "WARN", "MEDIUM",
            "fail2ban is installed but not responding.", out or "no pong",
            "Start it: sudo systemctl enable --now fail2ban",
            "fail2ban bans IPs that show malicious signs (like too many failed logins).",
        )
    # Only warn strongly if ssh server present
    if os.path.exists("/etc/ssh/sshd_config"):
        return CheckResult(
            "fail2ban", "Brute-force Protection (fail2ban)", "INFO", "LOW",
            "fail2ban not installed (useful if SSH is exposed).", "fail2ban-client not found.",
            "Consider installing fail2ban if you expose SSH to the network.",
            "fail2ban bans IPs that show malicious signs (like too many failed logins).",
        )
    return CheckResult(
        "fail2ban", "Brute-force Protection (fail2ban)", "PASS", "LOW",
        "fail2ban not installed (not critical if no SSH server).", "No sshd config detected.",
        "No action needed for typical desktop use.",
        "fail2ban bans IPs that show malicious signs (like too many failed logins).",
    )


def check_open_ports() -> CheckResult:
    if not shutil.which("ss"):
        return CheckResult(
            "ports", "Listening Ports", "INFO", "MEDIUM",
            "Could not check listening ports (ss not found).", "ss command missing.",
            "Install iproute2 to enable port scanning.",
            "Unexpected open ports can expose services to the network.",
        )
    rc, out, _ = _run(["ss", "-tuln"], timeout=5)
    if rc != 0:
        return CheckResult(
            "ports", "Listening Ports", "INFO", "MEDIUM",
            "Could not enumerate listening ports.", "ss command failed.",
            "Run manually: ss -tuln",
            "Unexpected open ports can expose services to the network.",
        )
    lines = [l for l in out.splitlines() if l.startswith(("tcp", "udp"))]
    listeners = []
    for line in lines:
        parts = line.split()
        if len(parts) < 5:
            continue
        local = parts[4]
        # filter common local-only listeners as less risky
        listeners.append(local)
    exposed = [l for l in listeners if not (l.startswith("127.") or l.startswith("[::1]") or l.startswith("0.0.0.0") is False and l.startswith("[::]") is False)]
    # Better: detect wildcard binds
    wildcard = [l for l in listeners if l.startswith("0.0.0.0:") or l.startswith("[::]:") or l.startswith("*:")]
    # exclude common benign ones? keep simple
    risky = [p for p in wildcard]
    if risky:
        sample = ", ".join(risky[:6])
        more = "" if len(risky) <= 6 else f" (+{len(risky)-6} more)"
        return CheckResult(
            "ports", "Listening Ports", "WARN", "MEDIUM",
            f"{len(risky)} service(s) listening on all interfaces.", sample + more,
            "Review with: ss -tulpn. Close/disable services you don't need, or bind them to localhost/firewall them.",
            "Services listening on all interfaces are reachable from the network; unexpected ones increase attack surface.",
        )
    return CheckResult(
        "ports", "Listening Ports", "PASS", "MEDIUM",
        "No services detected listening on all network interfaces.", f"{len(listeners)} listening socket(s) total (mostly local).",
        "No action needed.",
        "Services listening on all interfaces are reachable from the network; unexpected ones increase attack surface.",
    )


def check_suid() -> CheckResult:
    # Scan common system bins (fast, safe)
    roots = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
    suid = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        try:
            for name in os.listdir(root):
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except Exception:
                    continue
                if stat.S_ISREG(st.st_mode) and (st.st_mode & stat.S_ISUID):
                    suid.append(path)
        except Exception:
            continue
    suid = sorted(set(suid))
    # Known common SUID binaries (not exhaustive) - informational baseline
    common = {
        "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/mount",
        "/usr/bin/umount", "/usr/bin/newgrp", "/usr/bin/chsh", "/usr/bin/chfn",
        "/usr/bin/gpasswd", "/usr/bin/pkexec", "/bin/sudo", "/bin/su", "/bin/mount",
        "/bin/umount", "/usr/bin/fusermount", "/usr/bin/fusermount3",
        "/usr/bin/chage", "/usr/bin/expiry", "/usr/bin/ksu", "/usr/bin/sg",
        "/usr/bin/unix_chkpwd", "/usr/bin/pam_timestamp_check", "/usr/bin/crontab",
        "/usr/bin/write", "/usr/bin/wall", "/usr/bin/locate", "/usr/bin/plocate",
        "/usr/lib/ssh/ssh-keysign", "/usr/lib/openssh/ssh-keysign",
        "/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "/usr/lib/polkit-1/polkit-agent-helper-1",
        "/usr/lib/Xorg.wrap", "/usr/sbin/unix_chkpwd", "/usr/sbin/pam_timestamp_check",
        "/bin/chage", "/bin/chfn", "/bin/chsh", "/bin/expiry", "/bin/gpasswd",
        "/bin/newgrp", "/bin/passwd", "/bin/sg", "/bin/write", "/sbin/mount.nfs",
        "/usr/bin/mount.nfs", "/usr/bin/ndisc6", "/usr/bin/rdisc6", "/usr/bin/rltraceroute6",
        "/usr/bin/screen", "/usr/bin/utempter",
    }
    unusual = [p for p in suid if p not in common]
    detail = f"{len(suid)} SUID binaries found; {len(unusual)} uncommon."
    if unusual:
        sample = ", ".join(unusual[:6])
        more = "" if len(unusual) <= 6 else f" (+{len(unusual)-6} more)"
        return CheckResult(
            "suid", "SUID Binaries", "INFO", "MEDIUM",
            "SUID binaries found (review uncommon ones).",
            f"{detail} Uncommon: {sample}{more}",
            "Review uncommon SUID files. Remove SUID bit if not needed: sudo chmod u-s /path/to/file",
            "SUID binaries run with elevated privileges; unnecessary ones can be abused in exploits.",
        )
    return CheckResult(
        "suid", "SUID Binaries", "PASS", "LOW",
        "No uncommon SUID binaries detected in standard locations.",
        detail,
        "No action needed.",
        "SUID binaries run with elevated privileges; unnecessary ones can be abused in exploits.",
    )


def check_world_writable() -> CheckResult:
    # Check sensitive dirs for world-writable files (non-symlink) - shallow scan
    dirs = ["/etc", "/usr/local/bin"]
    bad = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for root, dirnames, filenames in os.walk(d):
            # don't go too deep into /etc noise
            depth = root[len(d):].count(os.sep)
            if depth > 2:
                dirnames[:] = []
                continue
            for name in filenames:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except Exception:
                    continue
                if stat.S_ISREG(st.st_mode) and (st.st_mode & stat.S_IWOTH):
                    bad.append(path)
                    if len(bad) >= 20:
                        break
            if len(bad) >= 20:
                break
        if len(bad) >= 20:
            break
    if bad:
        sample = ", ".join(bad[:5])
        more = "" if len(bad) <= 5 else f" (+{len(bad)-5} more)"
        return CheckResult(
            "world_writable", "World-Writable Files", "WARN", "HIGH",
            f"Found {len(bad)} world-writable file(s) in sensitive locations.",
            sample + more,
            "Remove world-writable permission: sudo chmod o-w <file> (verify before changing).",
            "World-writable files in sensitive areas can be modified by any user/process to escalate or persist.",
        )
    return CheckResult(
        "world_writable", "World-Writable Files", "PASS", "HIGH",
        "No world-writable files found in checked sensitive locations.",
        "Checked /etc and /usr/local/bin (shallow).",
        "No action needed.",
        "World-writable files in sensitive areas can be modified by any user/process to escalate or persist.",
    )


def check_home_permissions() -> CheckResult:
    home = os.path.expanduser("~")
    try:
        st = os.stat(home)
    except Exception:
        return CheckResult(
            "home_perms", "Home Directory Permissions", "INFO", "MEDIUM",
            "Could not read home directory permissions.", home,
            "Check manually: ls -ld ~",
            "A world-readable/writable home directory can expose your private files and SSH keys.",
        )
    mode = st.st_mode
    issues = []
    if mode & stat.S_IWOTH:
        issues.append("home is world-writable")
    if mode & stat.S_IROTH:
        issues.append("home is world-readable")
    # check ~/.ssh
    ssh_dir = os.path.join(home, ".ssh")
    ssh_issue = None
    if os.path.isdir(ssh_dir):
        try:
            sm = os.stat(ssh_dir).st_mode
            if sm & (stat.S_IRWXG | stat.S_IRWXO):
                ssh_issue = f".ssh perms are {oct(sm)[-3:]} (should be 700)"
        except Exception:
            pass
    if ssh_issue:
        issues.append(ssh_issue)

    if any("world-writable" in i or ".ssh" in i for i in issues):
        return CheckResult(
            "home_perms", "Home Directory Permissions", "WARN", "MEDIUM",
            "Home/SSH permissions are too open.", "; ".join(issues),
            "Fix: chmod 750 ~ (or 700) and chmod 700 ~/.ssh && chmod 600 ~/.ssh/*",
            "Loose permissions can expose private files and SSH keys to other local users/malware.",
        )
    if issues:
        return CheckResult(
            "home_perms", "Home Directory Permissions", "INFO", "LOW",
            "Home directory is readable by others.", "; ".join(issues),
            "Consider: chmod 750 ~ to keep files private on multi-user systems.",
            "Loose permissions can expose private files and SSH keys to other local users/malware.",
        )
    return CheckResult(
        "home_perms", "Home Directory Permissions", "PASS", "MEDIUM",
        "Home directory permissions look good.", f"~ mode {oct(mode)[-3:]}",
        "No action needed.",
        "Loose permissions can expose private files and SSH keys to other local users/malware.",
    )


def check_disk_encryption_hint() -> CheckResult:
    # Best-effort heuristic
    indicators = []
    if os.path.exists("/dev/mapper"):
        try:
            names = os.listdir("/dev/mapper")
            cryptish = [n for n in names if any(k in n.lower() for k in ("crypt", "luks"))]
            if cryptish:
                indicators.append("LUKS/crypt mapper present: " + ", ".join(cryptish[:3]))
        except Exception:
            pass
    if shutil.which("lsblk"):
        rc, out, _ = _run(["lsblk", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"], timeout=5)
        if rc == 0 and "crypt" in out.lower():
            indicators.append("lsblk shows crypt device")
    if indicators:
        return CheckResult(
            "disk_encryption", "Disk Encryption", "PASS", "MEDIUM",
            "Disk encryption indicators detected.", "; ".join(indicators),
            "No action needed.",
            "Disk encryption protects your data if your laptop/drive is lost or stolen.",
        )
    return CheckResult(
        "disk_encryption", "Disk Encryption", "INFO", "MEDIUM",
        "Could not confirm disk encryption.", "No obvious LUKS/crypt indicators found.",
        "Consider full-disk encryption (LUKS) for laptops/portable devices.",
        "Disk encryption protects your data if your laptop/drive is lost or stolen.",
    )


def check_auto_updates() -> CheckResult:
    # check common timers/services
    if shutil.which("systemctl"):
        # unattended-upgrades (debian) / dnf-automatic / pacman helpers
        candidates = [
            "unattended-upgrades.service",
            "dnf-automatic.timer",
            "packagekit.service",
        ]
        found = []
        for svc in candidates:
            rc, out, _ = _run(["systemctl", "is-enabled", svc], timeout=3)
            if out.strip() in ("enabled", "static", "indirect"):
                found.append(f"{svc}:{out.strip()}")
        # Arch common: no official auto-updates; check for pacman-contrib timer etc not standard
        if found:
            return CheckResult(
                "auto_updates", "Automatic Updates", "PASS", "LOW",
                "Automatic update mechanism appears enabled.", ", ".join(found),
                "No action needed.",
                "Automatic updates help you get security patches sooner.",
            )
        return CheckResult(
            "auto_updates", "Automatic Updates", "INFO", "LOW",
            "No common automatic update service detected.", "Checked common systemd services/timers.",
            "Enable unattended upgrades for your distro, or update regularly (at least weekly).",
            "Automatic updates help you get security patches sooner.",
        )
    return CheckResult(
        "auto_updates", "Automatic Updates", "INFO", "LOW",
        "Could not check automatic updates (systemctl not found).", "",
        "Ensure you have a routine for installing security updates.",
        "Automatic updates help you get security patches sooner.",
    )


ALL_CHECKS = [
    check_firewall,
    check_updates,
    check_ssh,
    check_fail2ban,
    check_open_ports,
    check_suid,
    check_world_writable,
    check_home_permissions,
    check_disk_encryption_hint,
    check_auto_updates,
]


def run_scan() -> list[CheckResult]:
    results: list[CheckResult] = []
    for fn in ALL_CHECKS:
        try:
            results.append(fn())
        except Exception as exc:
            results.append(CheckResult(
                getattr(fn, "__name__", "check"), "Check failed", "INFO", "LOW",
                "Check errored.", str(exc),
                "Run again or report this issue.",
                "A failed check does not necessarily mean your system is unsafe.",
            ))
    return results


def score_results(results: list[CheckResult]) -> dict:
    weights = {"HIGH": 15, "MEDIUM": 8, "LOW": 3}
    penalties = {"FAIL": 1.0, "WARN": 0.5, "INFO": 0.15, "PASS": 0.0}
    max_score = sum(weights.get(r.risk, 5) for r in results)
    penalty = sum(weights.get(r.risk, 5) * penalties.get(r.status, 0) for r in results)
    score = max(0, round(100 - (penalty / max_score * 100))) if max_score else 100
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "INFO": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    return {"score": score, "grade": grade, "max": max_score, "counts": counts}
