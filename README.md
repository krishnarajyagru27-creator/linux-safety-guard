# Linux Safety Guard

A friendly Linux security audit & safety helper for everyday Linux users.

It scans your system for common security risks, gives you a clear **safety score (A–F)**, and explains **what’s wrong + how to fix it** in plain language.

![Scan demo](assets/scan-demo.png)

## Why this project?

Linux is powerful, but it’s easy to miss basic security hygiene (firewall off, pending updates, open ports, weak SSH settings). Linux Safety Guard gives you a quick, readable checkup without being overwhelming.

> This tool provides best-effort checks, not a guarantee of security.

## Simple, plain-language output

By default the app speaks plain English — no jargon. Every issue shows:
- **Problem:** what is wrong, in one simple sentence
- **What to do:** the exact easy step

Example:
```text
Your Linux Safety Check
=======================
Safety score: 82/100  (B) — Pretty good — a few things to tidy up.

NEEDS ATTENTION (2)
1. System updates
   Problem: 1 update is waiting. Updates often fix security holes.
   What to do: Install updates: sudo lsguard fix
```

Want the raw technical details instead? Add `--technical` (and `--explain`).

## Features

- ✅ **Security score & grade** (0–100, A–F)
- ✅ **Clear PASS/WARN/INFO results** with risk levels
- ✅ **Actionable fix suggestions** (safe, practical commands)
- ✅ **"Why it matters" explanations** (`--explain`)
- ✅ **Export reports** as JSON or Markdown
- ✅ **No runtime dependencies** (Python standard library only)
- ✅ Works on common Linux distros (Arch, Ubuntu/Debian, Fedora, etc.)

![Features](assets/features.png)

## Fix mode (your permission required)

Run `lsguard fix` to scan, show the exact commands it wants to run, and ask before each one:

```bash
lsguard fix              # asks y/N for every fix
lsguard fix -y           # allow all safe fixes automatically
lsguard fix --dry-run    # preview commands without changing anything
sudo lsguard fix -y      # include root-level fixes (updates, firewall, SSH)
sudo lsguard defend      # detect & block active attacks, then verify
lsguard respond          # compromise indicators + real recovery plan
```

![Fix demo](assets/fix-demo.png)

**Safety rules:**
- It only runs fixes for issues actually detected.
- Every command is shown before execution.
- Risky changes (firewall, SSH, chmod on system files) are marked `[RISK]` and prompt separately unless `-y` is given.
- SSH config is backed up to `/etc/ssh/sshd_config.lsguard.bak` and password auth is not disabled unless SSH keys exist.
- Needs root for system-level fixes; if passwordless `sudo` is unavailable it prints the command instead of hanging.
- Some findings (unexpected listening ports, SUID binaries, disk encryption) require **human review** and are never auto-"fixed".

## Active Defense (block an attack, then verify)

`lsguard defend` looks for **active attack indicators** and offers to contain them, then **re-scans to verify**:

- Suspicious active outbound connections (reverse shells / shell processes with ESTAB sockets) → terminate the process
- SSH brute-force IPs from recent logs (5+ failed logins) → block IP in `iptables` (INPUT + OUTPUT)
- Exposed TCP services on all interfaces → optionally firewall-block the port
- HIGH persistence indicators from `respond` → flagged for manual review
- Emergency `--isolate` cuts all network traffic except loopback (undo with `--restore`)

```bash
sudo lsguard defend              # shows exact actions, asks y/N each
sudo lsguard defend -y           # allow all containment
sudo lsguard defend --dry-run    # preview only
sudo lsguard defend --isolate -y # emergency network kill switch
sudo lsguard defend --restore    # undo isolation
```

![Defend demo](assets/defend-demo.png)

**Limits:** This can block common active abuse, but it cannot prove a system is unhacked. If HIGH indicators persist, disconnect and follow `lsguard respond` (reinstall + rotate credentials).

## Can it "unhack" a device? (Incident Response mode)

Honest answer: **no script can guarantee a compromised machine is clean.** Rootkits, stolen credentials, and hidden persistence can survive any "cleaner". The only reliable way to unhack a device is to **reinstall from trusted media and rotate credentials from a clean device**.

What `lsguard respond` *does* give you is a real incident-response kit:

- Scans for common compromise indicators (suspicious cron jobs, shell startup files, recently added SUID binaries/systemd units, SSH authorized keys, extra UID 0 accounts, reverse-shell processes)
- Exports a machine-readable evidence report (`--json -o evidence.json`) before you make changes
- Prints a step-by-step recovery plan (contain → preserve evidence → rotate credentials → wipe & reinstall → restore & re-harden)

```bash
lsguard respond
lsguard respond --json -o evidence.json
```

![Respond demo](assets/respond-demo.png)

## Are the results real?

Yes — every result comes from real system commands and files, not made-up text:

| Check | Real source |
|---|---|
| Firewall | `ufw status` / `firewall-cmd --state` / `iptables -S` / `nft list ruleset` |
| Updates | `checkupdates` / `pacman -Qu` / `apt list --upgradable` / `dnf check-update` |
| SSH | `/etc/ssh/sshd_config` + `systemctl is-active sshd` |
| fail2ban | `fail2ban-client ping` |
| Ports | `ss -tulnp` |
| SUID | `os.lstat` on `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` |
| World-writable | `os.lstat` under `/etc`, `/usr/local/bin` |
| Home perms | `os.stat` on `~` and `~/.ssh` |
| Encryption | `/dev/mapper`, `lsblk` |
| Auto updates | `systemctl is-enabled` |

> **Why run with `sudo`?** Without root, some checks cannot read firewall rules or `sshd_config`, so they report `INFO` ("needs root") instead of guessing. Run `sudo lsguard scan --explain` for the most accurate report.

## What it checks

| Check | What it looks for |
|---|---|
| Firewall | Is `ufw`/`firewalld`/iptables active? |
| System updates | Pending security/package updates |
| SSH hardening | Risky `sshd_config` settings (root/password login) |
| Brute-force protection | Is `fail2ban` running (when relevant)? |
| Listening ports | Services exposed on all network interfaces |
| SUID binaries | Uncommon SUID binaries in system paths |
| World-writable files | Dangerous writable files in sensitive locations |
| Home/SSH permissions | Overly open `~` or `~/.ssh` permissions |
| Disk encryption | Signs of LUKS/disk encryption |
| Auto updates | Common automatic update services |

## How it works

![How it works](assets/how-it-works.png)

## Install

### From source

```bash
git clone https://github.com/krishnarajyagru27-creator/linux-safety-guard.git
cd linux-safety-guard
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

### Run without installing

```bash
git clone https://github.com/krishnarajyagru27-creator/linux-safety-guard.git
cd linux-safety-guard
PYTHONPATH=src python -m lsguard scan
```

## Usage

Run a scan:

```bash
lsguard scan
```

Show explanations for each check:

```bash
lsguard scan --explain
lsguard fix
```

Export a Markdown report:

```bash
lsguard scan --md --explain -o report.md
```

Export JSON (useful for scripts/CI):

```bash
lsguard scan --json -o report.json
```

List checks / learn more:

```bash
lsguard checks
lsguard explain all
lsguard explain ssh
```

## Example output

```text
Linux Safety Guard - Security Scan Report
============================================
Score: 78/100  Grade: C
Summary: 5 pass, 3 warn, 0 fail, 2 info

[PASS] Firewall  (risk: HIGH)
  - UFW firewall is active.

[WARN] System Updates  (risk: HIGH)
  - 12 package update(s) available.
  - Fix: Update: sudo pacman -Syu
```

## Notes for best results

- Some checks (like reading `sshd_config` or firewall status) may need root for full details:
  ```bash
  sudo lsguard scan --explain
  ```
- The tool **does not change your system** — it only reads and reports.
- Always review suggested commands before running them.

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## Roadmap ideas

- More distro-specific checks
- Optional HTML report
- Package for AUR / pip

## Contributing

Issues and PRs are welcome. If you have an idea for a useful Linux safety check, open an issue.

## License

MIT © Krishna
