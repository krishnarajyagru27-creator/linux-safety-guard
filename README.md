# Linux Safety Guard

A friendly Linux security audit & safety helper for everyday Linux users.

It scans your system for common security risks, gives you a clear **safety score (A–F)**, and explains **what’s wrong + how to fix it** in plain language.

![Scan demo](assets/scan-demo.png)

## Why this project?

Linux is powerful, but it’s easy to miss basic security hygiene (firewall off, pending updates, open ports, weak SSH settings). Linux Safety Guard gives you a quick, readable checkup without being overwhelming.

> This tool provides best-effort checks, not a guarantee of security.

## Features

- ✅ **Security score & grade** (0–100, A–F)
- ✅ **Clear PASS/WARN/INFO results** with risk levels
- ✅ **Actionable fix suggestions** (safe, practical commands)
- ✅ **"Why it matters" explanations** (`--explain`)
- ✅ **Export reports** as JSON or Markdown
- ✅ **No runtime dependencies** (Python standard library only)
- ✅ Works on common Linux distros (Arch, Ubuntu/Debian, Fedora, etc.)

![Features](assets/features.png)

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
- A `--fix` mode that prints a safe, copy-paste remediation script
- Package for AUR / pip

## Contributing

Issues and PRs are welcome. If you have an idea for a useful Linux safety check, open an issue.

## License

MIT © Krishna
