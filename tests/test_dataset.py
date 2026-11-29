"""Dataset integrity: 36 scenarios, 8 patterns x 3, 3 distractors,
9 uniques, valid memory_key pointers, no ground-truth leakage into
scenario text, 12 KB articles, ground-truth reference present."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


def load_scenarios():
    return [json.loads(line) for line in
            (DATA / "scenarios.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]


def test_scenario_counts():
    scenarios = load_scenarios()
    assert len(scenarios) == 36
    ids = [s["id"] for s in scenarios]
    assert len(set(ids)) == 36

    patterns = [s["ground_truth"]["pattern"] for s in scenarios]
    for p in [f"P{i}" for i in range(1, 9)]:
        assert patterns.count(p) == 3, f"{p} should have 3 scenarios"
    assert patterns.count(None) == 11  # 3 distractors + 8 legitimate uniques
    assert patterns.count("novel") == 1  # U-09
    assert sorted(s["id"] for s in scenarios
                  if s["id"].startswith("D-")) == ["D-01", "D-02", "D-03"]
    assert sorted(s["id"] for s in scenarios
                  if s["id"].startswith("U-")) == [f"U-0{i}" for i in range(1, 10)]
    labels = [s["ground_truth"]["label"] for s in scenarios]
    assert labels.count("takeover") == 25
    assert labels.count("legitimate") == 11


def test_memory_key_points_to_seed_of_same_pattern():
    scenarios = load_scenarios()
    by_id = {s["id"]: s for s in scenarios}
    for s in scenarios:
        if s.get("memory_key"):
            seed = by_id[s["memory_key"]]
            assert seed["ground_truth"]["pattern"] == s["ground_truth"]["pattern"]
            assert seed.get("memory_key") is None  # seeds point to nothing
    # exactly 16 repeats (2nd + 3rd of each of the 8 patterns)
    assert sum(1 for s in scenarios if s.get("memory_key")) == 16


def test_ground_truth_steps_are_consistent():
    scenarios = load_scenarios()
    for s in scenarios:
        gt = s["ground_truth"]
        n_events = len(s["events"])
        assert [e["step"] for e in s["events"]] == list(range(1, n_events + 1)), \
            f"{s['id']}: event steps must be 1..N in order"
        if gt["label"] == "takeover":
            assert gt["takeover_step"] is not None
            assert 1 <= gt["takeover_step"] <= n_events
            assert gt["detectable_step"] is not None
            assert gt["detectable_step"] < gt["takeover_step"], \
                f"{s['id']}: detectable must precede takeover"
            assert gt["expected_decision"] in ("block", "step-up")
            assert gt["pattern"] is not None
        else:
            assert gt["takeover_step"] is None
            assert gt["detectable_step"] is None
            assert gt["expected_decision"] == "allow"
            assert gt["pattern"] is None or s["id"] == "U-09"  # U-09 is novel


def test_no_leakage_between_scenarios():
    """No scenario's event text references another scenario's id."""
    scenarios = load_scenarios()
    ids = {s["id"] for s in scenarios}
    for s in scenarios:
        text = " ".join(e["detail"] for e in s["events"])
        for other in ids - {s["id"]}:
            assert not re.search(rf"\b{re.escape(other)}\b", text), \
                f"{s['id']} leaks {other}"


def test_sanitize_strips_ground_truth():
    from app.agents import sanitize_scenario

    scenarios = load_scenarios()
    for s in scenarios:
        view = sanitize_scenario(s)
        assert "ground_truth" not in view
        assert "memory_key" not in view
        assert view["id"] == s["id"]
        assert view["account"] == s["account"]
        assert view["events"] == s["events"]


def test_kb_articles():
    articles = sorted((DATA / "kb").glob("kb-*.md"))
    assert len(articles) == 12
    for path in articles:
        assert path.stat().st_size > 200, f"{path.name} looks empty"


def test_ground_truth_reference_exists():
    gt = DATA / "ground_truth.md"
    assert gt.exists()
    text = gt.read_text(encoding="utf-8")
    for sid in ([f"P{i}{s}" for i in range(1, 9) for s in "ABC"] +
                [f"D-0{i}" for i in range(1, 4)] +
                [f"U-0{i}" for i in range(1, 10)]):
        assert sid in text
