# Linux Safety Guard

[![CI](https://github.com/krishnarajyagru27-creator/linux-safety-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/krishnarajyagru27-creator/linux-safety-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-orange.svg)](https://www.linux.org/)

> ⭐ If this helped you, please give the repo a **star** — it helps more Linux users find it.

**Latest release:** [v1.0.0](https://github.com/krishnarajyagru27-creator/linux-safety-guard/releases/latest) · [All releases](https://github.com/krishnarajyagru27-creator/linux-safety-guard/releases)

A friendly Linux security app for everyday Linux users.

It checks your computer for common problems, gives you a **safety score (0–100, A–F)**, explains **what is wrong in simple English**, and can **fix things for you — only if you say yes**.

![Scan demo](assets/scan-demo.png)

## What it does, in simple words

| Command | What it does |
|---|---|
| `lsguard scan` | Checks your computer and gives a simple safety report |
| `lsguard fix` | Offers to fix the problems it found (asks `y/N` before each change) |
| `sudo lsguard defend` | Looks for an active attack, blocks it, then checks again |
| `lsguard respond` | If you think you were hacked: checks hiding spots + gives a real recovery plan |
| `lsguard checks` / `lsguard explain all` | Lists checks / explains them simply |

## Simple, plain-English output

No confusing jargon. The report is split into **NEEDS ATTENTION**, **LOOKS GOOD**, and **GOOD TO KNOW**, and every problem shows a one-line **Problem** and **What to do**:

```text
Your Linux Safety Check
=======================
Safety score: 82/100  (B) — Pretty good — a few things to tidy up.
Summary: 2 to fix, 6 look good, 2 to be aware of

NEEDS ATTENTION (2)
1. System updates
   Problem: 1 update is waiting. Updates often fix security holes.
   What to do: Install updates: sudo lsguard fix

2. Open doors to the network
   Problem: 14 services are open to the whole network — anyone on the network could reach them.
   What to do: Check what's open with: ss -tulnp  (or block it: sudo lsguard defend)
```

Prefer the detailed technical version? Add `--technical` (and `--explain`).

![Features](assets/features.png)

## Fix mode (you are always in control)

```bash
lsguard fix              # shows a simple fix plan, asks y/N before every change
lsguard fix --dry-run    # preview only, changes nothing
lsguard fix -y           # allow all safe fixes
sudo lsguard fix -y      # include admin-level fixes (updates, firewall, SSH)
```

![Fix demo](assets/fix-demo.png)

**Safety rules**
- `lsguard scan` never changes anything — it only reads.
- `lsguard fix` only acts on problems actually found, and shows each command first.
- Risky changes (firewall, SSH, file permissions) ask separately unless you use `-y`.
- SSH config is backed up to `/etc/ssh/sshd_config.lsguard.bak` before editing.
- If admin (`sudo`) access isn't available, it prints the command instead of hanging.

## Active Defense (block an attack, then verify)

`sudo lsguard defend` looks for active trouble and offers to stop it, then **re-checks your score**:

- Suspicious remote-control connections → offers to stop the process
- Repeated SSH password guesses → offers to block that IP address
- Programs open to the whole network → offers to firewall-block the port
- Emergency kill switch `--isolate` cuts network traffic (undo with `--restore`)

```bash
sudo lsguard defend              # asks y/N before blocking anything
sudo lsguard defend --dry-run    # preview only
sudo lsguard defend -y           # allow all containment
sudo lsguard defend --isolate -y # emergency: cut network (undo: --restore)
```

![Defend demo](assets/defend-demo.png)

## If you think you were hacked (`lsguard respond`)

Honest answer: **no app can promise a hacked computer is clean again.** Hidden backdoors can survive any "cleaner". The real fix is to **reinstall from official media and change your passwords from a different, clean device**.

`lsguard respond` helps by checking common hiding spots (cron jobs, startup files, new special system programs, SSH keys, extra root accounts, active reverse shells), saving an evidence report, and printing a simple 6-step recovery plan.

```bash
lsguard respond
lsguard respond --json -o evidence.json
```

![Respond demo](assets/respond-demo.png)

## Are the results real?

Yes — every line comes from real Linux commands and files, not made-up text:

| What | Real source |
|---|---|
| Firewall | `ufw status`, `firewall-cmd --state`, `iptables -S`, `nft list ruleset` |
| Updates | `checkupdates`, `pacman -Qu`, `apt list --upgradable`, `dnf check-update` |
| Remote login | `/etc/ssh/sshd_config`, `systemctl is-active sshd` |
| Intruder blocker | `fail2ban-client ping` |
| Open ports | `ss -tulnp`, `ss -tlnp` |
| Special programs / file permissions | `os.lstat`, `os.stat` |
| Disk encryption / auto updates | `lsblk`, `/dev/mapper`, `systemctl is-enabled` |

> Tip: run `sudo lsguard scan` for the most accurate firewall and SSH results. Without admin rights, those checks say "we need admin rights" instead of guessing.

## Install

Requires Python 3.9+ and Linux. No extra runtime libraries needed.

```bash
git clone https://github.com/krishnarajyagru27-creator/linux-safety-guard.git
cd linux-safety-guard
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

Or run straight from the folder without installing:

```bash
PYTHONPATH=src python -m lsguard scan
```

## More options

```bash
sudo lsguard scan --explain          # simple report + why each item matters
sudo lsguard scan --technical        # detailed technical output
lsguard scan --json -o report.json   # save machine-readable report
lsguard scan --md --explain -o report.md
lsguard checks                       # list checks
lsguard explain all                  # simple explanations
```

## Development

```bash
pip install -e ".[dev]"
pytest -q
```

## License

MIT © Krishna

## Made with

- 🐍 **Python 3** (standard library only — no extra packages needed)
- 🐧 Built for **Linux** (Arch, Ubuntu/Debian, Fedora, and others)
- 🧪 Tested with **pytest** + **GitHub Actions** CI
- 📄 Open-source under the **MIT License**
- 💡 Made to be simple enough for everyday users, useful enough for pros

## Releases & updates

Download or view releases here: [Releases](https://github.com/krishnarajyagru27-creator/linux-safety-guard/releases)

| Version | What's included |
|---|---|
| **v1.0.0** | Simple English scan, permission-gated `fix`, active `defend`, `respond` incident check, screenshots, CI & tests |

## Star & share

If you want more Linux safety tools like this, **star the repo** and share it with a friend who uses Linux:
https://github.com/krishnarajyagru27-creator/linux-safety-guard

Issues and ideas are welcome: [Open an issue](https://github.com/krishnarajyagru27-creator/linux-safety-guard/issues)
