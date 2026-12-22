from lsguard.fixes import FixAction, apply_fix, plan_fixes, render_fix_plan
from lsguard.scanner import CheckResult


def test_plan_updates_fix():
    results = [CheckResult("updates", "System Updates", "WARN", "HIGH", "1 package update", "", "", "")]
    fixes = plan_fixes(results)
    assert any(f.id == "updates" and f.requires_root for f in fixes)


def test_plan_no_fix_for_pass():
    results = [CheckResult("updates", "System Updates", "PASS", "HIGH", "none", "", "", "")]
    assert plan_fixes(results) == []


def test_plan_world_writable_uses_extra_paths():
    results = [CheckResult("world_writable", "World-Writable Files", "WARN", "HIGH", "found", "", "", "",
                           extra={"paths": ["/etc/badfile"]})]
    fixes = plan_fixes(results)
    assert fixes
    assert "/etc/badfile" in fixes[0].commands[0]


def test_render_fix_plan_empty():
    assert "No automatic fixes needed" in render_fix_plan([])


def test_apply_fix_skipped_when_user_declines(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "n")
    f = FixAction("x", "Test", "why", ["true"])
    apply_fix(f, assume_yes=False)
    assert f.skipped
    assert not f.applied


def test_apply_fix_applies(monkeypatch):
    monkeypatch.setattr("lsguard.fixes._execute", lambda cmd, root: (0, "ok"))
    f = FixAction("x", "Test", "why", ["true"])
    apply_fix(f, assume_yes=True)
    assert f.applied
    assert f.result.startswith("applied")


def test_apply_fix_failure(monkeypatch):
    monkeypatch.setattr("lsguard.fixes._execute", lambda cmd, root: (1, "boom"))
    f = FixAction("x", "Test", "why", ["false"])
    apply_fix(f, assume_yes=True)
    assert not f.applied
    assert "failed" in f.result
