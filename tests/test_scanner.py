from lsguard.scanner import run_scan, score_results
from lsguard.report import render_text, render_json, render_markdown


def test_run_scan_returns_results():
    results = run_scan()
    assert len(results) >= 5
    ids = {r.id for r in results}
    assert "firewall" in ids
    assert "updates" in ids


def test_score_results_shape():
    results = run_scan()
    meta = score_results(results)
    assert 0 <= meta["score"] <= 100
    assert meta["grade"] in {"A", "B", "C", "D", "F"}
    assert "counts" in meta


def test_render_text_contains_score():
    results = run_scan()
    text = render_text(results)
    assert "Linux Safety Guard" in text
    assert "Score:" in text


def test_render_json_is_valid():
    import json
    results = run_scan()
    payload = json.loads(render_json(results))
    assert payload["tool"] == "linux-safety-guard"
    assert "results" in payload


def test_render_markdown_has_table():
    results = run_scan()
    md = render_markdown(results)
    assert "| Status | Check | Risk | Summary |" in md
