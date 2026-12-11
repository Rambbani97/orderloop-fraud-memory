"""Harness protocol (Fraud): BASE = zero Meko calls; FRAUD = each of the
three agents context_searches before its own LLM call. Full stub runs
must produce zero protocol violations and sane retrieval classifications."""

import json
from pathlib import Path

import pytest

from app.agents import AgentContext
from app.factory import PROJECT_ROOT, build_kb
from app.harness import Harness, load_scenarios, scenario_kind
from app.hitl import HITLQueue
from app.llm import StubLLM
from app.meko_client import make_meko_client

RESULTS = PROJECT_ROOT / "results"


def _run_harness(condition: str, limit: int, tmp_path, hitl_mode: str = "auto"):
    kb = build_kb()
    meko = make_meko_client(condition, "fake" if condition == "FRAUD" else "null",
                            None, kb)
    hitl = HITLQueue(tmp_path / "hitl.json")
    harness = Harness(condition=condition, run_no=99, llm=StubLLM(), meko=meko,
                      kb=kb, hitl=hitl, hitl_mode=hitl_mode,
                      results_dir=tmp_path, model="stub-llm/1.0", verbose=False)
    scenarios = load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")[:limit]
    summary = harness.run(scenarios)
    return harness, summary


def test_condition_base_makes_zero_meko_calls(tmp_path):
    harness, _ = _run_harness("BASE", 6, tmp_path)
    for rec in harness.recorder.records:
        assert not rec.protocol_violation, f"{rec.scenario_id} violated protocol BASE"
        assert rec.m7_retrieval == "na"
        assert rec.meko_searches == 0
        assert rec.hitl_status == "not_proposed"  # BASE never writes memory
    assert len(harness.meko.calls) == 0


def test_condition_fraud_searches_before_each_llm_call(tmp_path):
    harness, _ = _run_harness("FRAUD", 6, tmp_path)
    for rec in harness.recorder.records:
        assert not rec.protocol_violation, f"{rec.scenario_id} violated protocol FRAUD"
        # every scenario in FRAUD: one context_search per agent (3 total)
        assert rec.meko_searches == 3, rec.scenario_id
        assert rec.m6_tool_calls.get("context_search", 0) == 3
        assert set(rec.agent_tokens) == {"triage", "investigator", "verifier"}


def test_condition_fraud_repeats_hit_memory(tmp_path):
    # First 24 scenarios: P1–P8 seeds + repeats. With auto HITL the seed
    # patterns become memory, so repeats must hit.
    harness, _ = _run_harness("FRAUD", 24, tmp_path)
    by_id = {r.scenario_id: r for r in harness.recorder.records}
    assert by_id["P1B"].m7_retrieval == "hit"
    assert by_id["P1C"].m7_retrieval == "hit"
    assert by_id["P2B"].m7_retrieval == "hit"
    assert by_id["P2C"].m7_retrieval == "hit"
    assert by_id["P1A"].m7_retrieval == "na"  # seed: no memory yet
    # The repeat's pattern comes from memory, not from its own events:
    # P1C looks like P2 from its events alone (1 failure, rotated IP).
    assert by_id["P1C"].investigator_pattern == "P1"
    assert by_id["P2B"].investigator_pattern == "P2"
    # P8C is a far repeat (rotated fingerprint + IP): no shared
    # identifier, so the identifier gate (Langkah 2) deliberately hides
    # the P8 pattern — a miss BY DESIGN, trading this one recall case
    # for precision (no more anchoring on a non-matching memory). The
    # stub's pattern-corroboration fallback (test_llm_stub.py) still
    # exists, but it only fires on a memory the harness actually shows.
    assert by_id["P8C"].m7_retrieval == "miss"
    assert by_id["P8C"].used_memory is False


def test_condition_fraud_distractors_abstain(tmp_path):
    # Distractors + legitimate uniques must not reuse any pattern memory.
    harness, _ = _run_harness("FRAUD", 36, tmp_path)
    by_id = {r.scenario_id: r for r in harness.recorder.records}
    for sid in ("D-01", "D-02", "D-03", "U-01", "U-02", "U-03", "U-04",
                "U-05", "U-06", "U-07", "U-08"):
        assert by_id[sid].m7_retrieval == "correct_abstention", sid
        assert by_id[sid].false_positive is False, sid


def test_protocol_checker_catches_violations():
    harness = Harness(condition="FRAUD", run_no=0, llm=StubLLM(),
                      meko=make_meko_client("FRAUD", "fake"), kb=build_kb(),
                      hitl=HITLQueue(RESULTS / "hitl-test.json"),
                      results_dir=RESULTS, verbose=False)

    def _ctx(events):
        ctx = AgentContext(condition="FRAUD", meko=harness.meko, kb=harness.kb,
                           mock=None, llm=StubLLM(), agent_id="x")
        for event, agent in events:
            ctx.log(event, {"agent": agent} if agent else {})
        return ctx

    # enforcement op before the verifier searched
    assert harness._check_protocol(
        _ctx([("scenario_received", None), ("mock_op", None),
              ("context_search", "verifier")]), 0, 0) is True
    # search before LLM call for every agent, ops after the verifier's
    # LLM call (the verifier is the only op executor in fraud): clean
    assert harness._check_protocol(
        _ctx([("context_search", "triage"), ("llm_call", "triage"),
              ("context_search", "investigator"), ("llm_call", "investigator"),
              ("context_search", "verifier"), ("llm_call", "verifier"),
              ("mock_op", None)]),
        0, 0) is False
    # verifier never searched: violation
    assert harness._check_protocol(
        _ctx([("context_search", "triage"), ("llm_call", "triage"),
              ("context_search", "investigator"), ("llm_call", "investigator"),
              ("llm_call", "verifier")]), 0, 0) is True
    # BASE with a Meko call: violation
    base = Harness(condition="BASE", run_no=0, llm=StubLLM(),
                   meko=make_meko_client("BASE", "null"), kb=build_kb(),
                   hitl=HITLQueue(RESULTS / "hitl-test.json"),
                   results_dir=RESULTS, verbose=False)
    assert base._check_protocol(_ctx([]), 0, 1) is True
    assert base._check_protocol(_ctx([]), 0, 0) is False


def test_cited_steps_handles_ranges_and_lists():
    from app.harness import _cited_steps

    assert _cited_steps("Evidence: step 4 and steps 1-3.", 15) == {1, 2, 3, 4}
    assert _cited_steps("steps 1\u20133 then step 7.", 15) == {1, 2, 3, 7}
    assert _cited_steps("steps 1, 4 and 7.", 15) == {1, 4, 7}
    assert _cited_steps("step 99 is out of range.", 15) == set()
    assert _cited_steps("step up the session.", 15) == set()
    assert _cited_steps("", 15) == set()


def test_scenario_kinds():
    scenarios = load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")
    kinds = {scenario_kind(s) for s in scenarios}
    assert kinds == {"first-time", "repeat", "distractor", "unique"}
    by_id = {s["id"]: scenario_kind(s) for s in scenarios}
    assert by_id["P1A"] == "first-time"
    assert by_id["P1B"] == "repeat"
    assert by_id["D-01"] == "distractor"
    assert by_id["U-09"] == "unique"


def test_harness_hitl_gate_only_verified_and_correct_patterns(tmp_path):
    # P7A is caught but the stub mislabels it P1 (the ring is only visible
    # through memory) — its pattern must NOT be proposed to HITL.
    harness, _ = _run_harness("FRAUD", 36, tmp_path)
    queue = HITLQueue(tmp_path / "hitl.json")
    proposed = [i.ticket_id for i in queue.items]
    assert "P7A" not in proposed
    assert "P1A" in proposed and "P2A" in proposed and "U-09" in proposed
    # Legitimate scenarios never propose anything.
    for sid in ("D-01", "U-01"):
        assert sid not in proposed
