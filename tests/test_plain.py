from lsguard.defend import Threat
from lsguard.plain import render_simple_defend, render_simple_scan
from lsguard.scanner import CheckResult


def test_simple_scan_uses_plain_words():
    results = [
        CheckResult("updates", "System Updates", "WARN", "HIGH", "1 package update(s) available.", "Pending updates detected.", "Update: sudo pacman -Syu", "why"),
        CheckResult("home_perms", "Home Directory Permissions", "PASS", "MEDIUM", "good", "~ mode 700", "", "why"),
    ]
    out = render_simple_scan(results)
    assert "1 update is waiting" in out
    assert "NEEDS ATTENTION" in out
    assert "LOOKS GOOD" in out
    assert "lsguard fix" in out


def test_simple_defend_plain():
    t = Threat("port_3306", "TCP port 3306", "MEDIUM", "LISTEN 0 80 0.0.0.0:3306", "Firewall-block", [],
               extra={"port": "3306"})
    out = render_simple_defend([t])
    assert "port 3306" in out
    assert "accepting connections from anyone" in out
    assert "LISTEN" not in out
