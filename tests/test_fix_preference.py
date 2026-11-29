"""Regression tests for the two pre-official-run fixes from the spike
(26 Nov 2026, build-log "Findings to decide BEFORE official runs"),
adapted to fraud patterns:

1. Pattern-memory preference: Meko auto-extracts fact memories from
   conversation turns (1 explicit memory_add -> 7 memories: 1 pattern + 6
   facts with empty metadata). Facts can outrank the pattern in
   context_search, and the agent used a fact instead of the pattern on
   T-003 (classified miss). The harness must prefer hits with
   metadata.source == "agent" (or a memory_key) when picking memory_hit.
   Classification rules are unchanged — only the pick order changes.

2. Minimal conversation turns: the harness logged the full scenario body +
   full final answer to Meko on EVERY condition-FRAUD scenario, which is
   what the auto-extractor mined facts from. A Meko turn is now logged only
   when the scenario creates shared memory (a pattern proposed to HITL),
   and its content is the decision only (scenario id, the agent's pattern
   guess, decision, executed ops, verification) — no scenario body, no
   explanation trace. Reuse/abstain decisions stay traced in the harness
   metrics, which is what the demo reads.
"""

from app.agents import prefer_fix_memories, prefer_pattern_memories
from app.factory import PROJECT_ROOT, build_kb
from app.harness import Harness, build_trace_messages, load_scenarios
from app.hitl import HITLQueue
from app.llm import StubLLM
from app.meko_client import make_meko_client

# ---------------------------------------------------------------------------
# 1. Pattern-memory preference (unit)
# ---------------------------------------------------------------------------

_PATTERN_META = {"scenario_id": "P1A", "pattern": "P1", "cluster": "P1",
                 "memory_key": "P1A", "source": "agent",
                 "agent": "pipeline", "run_id": "FRAUD99"}


def _hit(memory_id, text, metadata):
    return {"memory_id": memory_id, "text": text, "score": 0.9,
            "metadata": metadata}


def test_prefer_pattern_memories_puts_agent_pattern_first():
    hits = [
        _hit("fact-1", "The owner rotated keys.", {}),
        _hit("pat-1", "PATTERN [P1] credential stuffing.", _PATTERN_META),
        _hit("fact-2", "9 orders stuck.", {}),
    ]
    ordered = prefer_pattern_memories(hits)
    assert [h["memory_id"] for h in ordered] == ["pat-1", "fact-1", "fact-2"]


def test_prefer_pattern_memories_keeps_relative_order_within_groups():
    hits = [
        _hit("pat-a", "pattern A", {"source": "agent"}),
        _hit("fact-a", "fact A", {}),
        _hit("pat-b", "pattern B", {"memory_key": "P2A"}),
        _hit("fact-b", "fact B", {}),
    ]
    ordered = prefer_pattern_memories(hits)
    assert [h["memory_id"] for h in ordered] == [
        "pat-a", "pat-b", "fact-a", "fact-b"]


def test_memory_key_without_source_counts_as_pattern():
    # A hit carrying a memory_key is a stored pattern even without source.
    hits = [_hit("fact-1", "fact", {}),
            _hit("pat-1", "pattern", {"memory_key": "P1A"})]
    assert prefer_pattern_memories(hits)[0]["memory_id"] == "pat-1"


def test_source_agent_without_memory_key_counts_as_pattern():
    hits = [_hit("fact-1", "fact", {}),
            _hit("pat-1", "pattern", {"source": "agent"})]
    assert prefer_pattern_memories(hits)[0]["memory_id"] == "pat-1"


def test_all_facts_keep_server_order():
    hits = [_hit("fact-1", "fact", {}), _hit("fact-2", "fact", {})]
    assert prefer_pattern_memories(hits) == hits
    assert prefer_pattern_memories([]) == []


def test_prefer_fix_memories_alias_still_works():
    # Backwards-compatible alias (Theme 2 / Challenge 8 naming).
    hits = [_hit("fact-1", "fact", {}),
            _hit("pat-1", "pattern", {"source": "agent"})]
    assert prefer_fix_memories(hits)[0]["memory_id"] == "pat-1"


# ---------------------------------------------------------------------------
# 1. Pattern-memory preference (P1C end-to-end regression)
# ---------------------------------------------------------------------------

# Realistic P1A pattern text, as the harness stores it via build_memory_text.
_PATTERN_TEXT = """PATTERN [P1 — account takeover]
Attacker identifiers: 185.220.101.4, 185.220.101.9, 185.220.102.17, fp-9f2c, billing.alerts.221@proton.me
Signal sequence:
- Failed login from IP 185.220.101.4 (Lagos, NG), unknown device, incorrect password
- Failed login from IP 185.220.101.9 (Lagos, NG), unknown device, incorrect password
- Failed login from IP 185.220.102.17 (Lagos, NG), unknown device, incorrect password
- Successful login from IP 185.220.101.4 (Lagos, NG) on a new device - Windows 11, Chrome 131 (fp-9f2c); first login ever from Nigeria
Recommended decision: block at step 4 (takeover would complete at step 7)
Caught before takeover: True, steps early: 3
Source scenario: P1A"""


def _seeded_harness(tmp_path):
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    hitl = HITLQueue(tmp_path / "hitl.json")
    harness = Harness(condition="FRAUD", run_no=99, llm=StubLLM(), meko=meko,
                      kb=kb, hitl=hitl, hitl_mode="auto",
                      results_dir=tmp_path, model="stub-llm/1.0", verbose=False)
    return harness, meko


def test_p1c_regression_pattern_beats_ranking_fact(tmp_path):
    """Spike scenario: P1C's context_search returns facts above the pattern.

    Raw FakeMeko ranking must put a fact first (otherwise the test proves
    nothing); the harness must still pick the P1A pattern and classify hit.
    The facts are phrased in P1C's own words (account line + full event
    details) — the pattern text is victim-agnostic by design, so it
    overlaps less with the query than a fact that repeats the account.
    """
    harness, meko = _seeded_harness(tmp_path)
    pattern_id = meko.memory_add(_PATTERN_TEXT, dict(_PATTERN_META))["memory_id"]

    scenarios = {s["id"]: s for s in
                 load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")}
    p1c = scenarios["P1C"]
    acct = p1c["account"]
    fact_1 = (f"Account of {acct['owner']} ({acct['company']}, plan "
              f"{acct['plan']}, {acct['country']}, usual city "
              f"{acct['usual_city']}, usual device {acct['usual_device']}). "
              + " ".join(e["detail"] for e in p1c["events"]))
    fact_2 = ("The owner reports failed logins from Amsterdam and a new "
              "device Windows 11 Chrome 131, password reset requested, "
              "notification email changed.")
    meko.memory_add(fact_1, {})
    meko.memory_add(fact_2, {})

    from app.agents import _scenario_query, sanitize_scenario  # noqa: E402
    query = _scenario_query(sanitize_scenario(p1c))
    raw = meko.context_search(query, limit=5)
    raw_ids = [h["memory_id"] for h in raw["buckets"]["memory"]]
    assert raw_ids[0] != pattern_id, f"no ranking inversion to fix: {raw_ids}"

    rec = harness.run_scenario(p1c)
    assert rec.m7_retrieval == "hit", (
        f"P1C must reuse the P1A pattern, got {rec.m7_retrieval} "
        f"(memory_id={rec.memory_id})")
    assert rec.used_memory is True
    assert rec.memory_id == pattern_id
    assert rec.investigator_pattern == "P1"


# ---------------------------------------------------------------------------
# 2. Minimal conversation turns
# ---------------------------------------------------------------------------

def _turns_recorded(meko) -> list:
    return [c for c in meko.calls if c["tool"] == "conversation_add_message"]


def _run_fraud(scenario_ids, tmp_path, limit=None):
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    hitl = HITLQueue(tmp_path / "hitl.json")
    harness = Harness(condition="FRAUD", run_no=99, llm=StubLLM(), meko=meko,
                      kb=kb, hitl=hitl, hitl_mode="auto",
                      results_dir=tmp_path, model="stub-llm/1.0", verbose=False)
    all_scenarios = load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")
    chosen = [s for s in all_scenarios if s["id"] in scenario_ids]
    harness.run(chosen[:limit] if limit else chosen)
    return harness, meko


def test_turns_recorded_only_when_shared_memory_created(tmp_path):
    """P1A proposes a pattern (turn logged); P1B reuses it and P1C
    reuses it — but reuse is traced in the harness metrics, not in Meko.
    Before the fix every condition-FRAUD scenario logged a turn (3 turns)."""
    harness, meko = _run_fraud(["P1A", "P1B", "P1C"], tmp_path)
    assert len(_turns_recorded(meko)) == 1, (
        f"expected 1 turn (P1A proposal only), got {len(_turns_recorded(meko))}")
    by_id = {r.scenario_id: r for r in harness.recorder.records}
    assert by_id["P1B"].m7_retrieval == "hit"  # reuse still works
    assert by_id["P1C"].m7_retrieval == "hit"
    # ... and the reuse decisions are still fully traced in the metrics.
    assert by_id["P1B"].used_memory is True
    assert by_id["P1B"].trace, "decision trace must survive in metrics"


def test_full_run_records_one_turn_per_proposed_pattern(tmp_path):
    """36 scenarios, auto HITL: 7 seeds + U-09 propose patterns = 8 turns
    (was 36 — one per scenario). P7A is caught but mislabelled P1 by the
    stub, so it proposes nothing."""
    harness, meko = _run_fraud(
        [s["id"] for s in load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")],
        tmp_path)
    assert len(_turns_recorded(meko)) == 8
    assert len(harness.recorder.records) == 36


def test_recorded_turn_has_no_scenario_body_or_trace(tmp_path):
    """The recorded turn is the decision only: id, the agent's pattern
    guess, decision, executed ops, verification. The scenario body (event
    details, attacker identifiers, account name) and the explanation
    trace — the fact-mining surface — must not be in it."""
    harness, meko = _run_fraud(["P1A"], tmp_path)
    assert len(_turns_recorded(meko)) == 1
    turns = meko.conversations.get("FRAUD99-P1A", [])
    assert len(turns) == 1
    recorded = turns[0]["user_message"] + "\n" + turns[0]["agent_reply"]

    scenarios = {s["id"]: s for s in
                 load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")}
    p1a = scenarios["P1A"]
    assert p1a["account"]["owner"] not in recorded  # account name
    assert "185.220.101.4" not in recorded  # attacker IP from the events
    assert "billing.alerts.221@proton.me" not in recorded  # attacker email
    assert "fp-9f2c" not in recorded  # device fingerprint
    assert "Decision block at step 4" not in recorded  # explanation trace
    assert "Pattern guess: P1" in recorded
    assert "block_account" in recorded  # executed op
    assert "verified: True" in recorded
    # Old code logged the scenario header + full event stream as the user
    # turn AND the full explanation trace as the assistant turn. The new
    # turn (both messages together) must be smaller than the old user
    # message alone.
    from app.agents import sanitize_scenario  # noqa: E402
    view = sanitize_scenario(p1a)
    old_user_message = " ".join(
        [view["account"]["owner"]] +
        [e["detail"] for e in view["events"]])
    assert len(recorded) < len(old_user_message), (
        f"recorded turn ({len(recorded)} chars) must be smaller than the "
        f"old user message alone ({len(old_user_message)} chars)")


def test_build_trace_messages_is_minimal_and_complete():
    """Unit: the trace builder keeps the decision, drops the body."""
    from app.agents import AgentResult

    scenario = {"id": "P1A"}
    result = AgentResult(
        agent="pipeline", diagnosis="Credential-stuffing burst.",
        steps=["Failed login burst.", "New device login."],
        actions=[{"op": "block_account", "args": {}, "ok": True, "message": ""}],
        used_memory=False, memory_id=None, memory_cluster=None,
        confidence=0.9, escalated=False, escalation_reason="",
        verified=True, verify_checks={}, final_answer="Decision block at step 4.",
        input_tokens=10, output_tokens=10, tool_calls={}, trace=[],
        llm_calls=3, memory_key=None,
        decision="block", decision_step=4, pattern="P1",
        investigator_pattern="P1",
        explanation_trace="Decision block at step 4. Evidence: step 1 ...")
    msgs = build_trace_messages(scenario, result)
    text = "\n".join(m["content"] for m in msgs)
    assert "P1A" in text
    assert "Pattern guess: P1" in text
    assert "decision: block at step 4" in text
    assert "block_account" in text
    assert "verified: True" in text
    assert "Decision block at step 4. Evidence:" not in text  # trace not traced
