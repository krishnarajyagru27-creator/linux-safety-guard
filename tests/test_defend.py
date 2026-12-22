import json
from lsguard.defend import (
    Threat, _is_private, detect_active_shells, detect_exposed_tcp_ports,
    detect_ssh_bruteforce, render_defend, apply_threat,
)


def test_private_ip_filter():
    assert _is_private("192.168.1.5")
    assert _is_private("127.0.0.1")
    assert not _is_private("8.8.8.8")


def test_detect_active_shells(monkeypatch):
    line = 'tcp ESTAB 0 0 192.168.1.10:4444 1.2.3.4:80 users:(("bash",pid=999,fd=0))'
    monkeypatch.setattr("lsguard.defend._run", lambda cmd, timeout=5: (0, line, ""))
    monkeypatch.setattr("lsguard.defend.shutil.which", lambda x: "/usr/bin/ss" if x == "ss" else None)
    threats = detect_active_shells()
    assert len(threats) == 1
    assert threats[0].extra["pid"] == "999"
    assert threats[0].commands == ["kill -TERM 999"]


def test_detect_ssh_bruteforce(monkeypatch):
    lines = ["Failed password for root from 203.0.113.9 port 22 ssh2"] * 6
    monkeypatch.setattr("lsguard.defend._run", lambda cmd, timeout=8: (0, "\n".join(lines), ""))
    monkeypatch.setattr("lsguard.defend.shutil.which", lambda x: "/usr/bin/journalctl" if x == "journalctl" else None)
    monkeypatch.setattr("lsguard.defend.os.path.isfile", lambda x: False)
    threats = detect_ssh_bruteforce()
    assert len(threats) == 1
    assert threats[0].extra["ip"] == "203.0.113.9"
    assert "-s 203.0.113.9 -j DROP" in threats[0].commands[0]


def test_detect_exposed_ports(monkeypatch):
    line = 'tcp LISTEN 0 80 0.0.0.0:3306 0.0.0.0:* users:(("mariadbd",pid=847,fd=12))'
    monkeypatch.setattr("lsguard.defend._run", lambda cmd, timeout=5: (0, line, ""))
    monkeypatch.setattr("lsguard.defend.shutil.which", lambda x: "/usr/bin/ss" if x == "ss" else None)
    threats = detect_exposed_tcp_ports()
    assert len(threats) == 1
    assert threats[0].extra["port"] == "3306"


def test_apply_threat_skip(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "n")
    t = Threat("x", "Test", "HIGH", "ev", "act", ["true"])
    apply_threat(t)
    assert t.result == "skipped by user"
    assert not t.applied


def test_apply_threat_contains(monkeypatch):
    monkeypatch.setattr("lsguard.defend._exec", lambda cmd, root: (0, "ok"))
    t = Threat("x", "Test", "HIGH", "ev", "act", ["true"])
    apply_threat(t, assume_yes=True)
    assert t.applied
    assert t.result == "contained"


def test_render_json():
    out = render_defend([], json_mode=True)
    assert json.loads(out)["mode"] == "defend"


def test_detect_exposed_ports_listen_format(monkeypatch):
    line = 'LISTEN 0 80 0.0.0.0:3306 0.0.0.0:*'
    monkeypatch.setattr("lsguard.defend._run", lambda cmd, timeout=5: (0, line, ""))
    monkeypatch.setattr("lsguard.defend.shutil.which", lambda x: "/usr/bin/ss" if x == "ss" else None)
    threats = detect_exposed_tcp_ports()
    assert len(threats) == 1
    assert threats[0].extra["port"] == "3306"
