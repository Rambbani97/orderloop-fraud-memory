"""Stub denylist + capture kill-switch, Fase 1 (11 Dec 2026) — offline tests (0 Meko quota).

The FRAUD4 smoke left 5 auto-captured stub memories in datapack
orderloop-fraud-1 (one per recorded conversation turn; empty shells, no
pattern label, no identifiers; P4A's stub fabricates a "related to P3A"
link). The fix, all in one canonical place (``app/meko_client.py``):

- denylist of the 5 stub UUIDs, applied at retrieval normalisation;
- text filter on the auto-extraction phrasing "referenced a topic
  titled 'Scenario ..." (catches future stubs not yet denylisted);
- ``--no-conversation-capture`` kill-switch so the re-run plants no new
  stubs (harness ``conversation_capture_enabled=False``, default True).

Nothing is deleted from the datapack; P1 (HITL-approved) must keep
flowing through every path.
"""

import pytest

from app.agents import (AgentContext, _assemble_investigator_context,
                        assemble_context, sanitize_scenario)
from app.factory import PROJECT_ROOT, build_kb
from app.harness import Harness, load_scenarios
from app.hitl import HITLQueue
from app.llm import StubLLM
from app.meko_client import (BLOCKED_STUB_MEMORY_IDS,
                             MekoCLIClient, filter_blocked_memory_hits,
                             is_blocked_memory_hit, make_meko_client)

_SCENARIOS = {s["id"]: s for s in
              load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")}

# Live stub texts, copied verbatim from memory_get_all on datapack
# orderloop-fraud-1 (11 Dec 2026, read-only).
STUB_TEXTS = {
    "5d44a22b-c292-4ecf-b1ed-262c1924e9fb": (
        "User referenced a topic titled 'Scenario P3A: account-security "
        "event stream' without additional details or context."),
    "f05be254-d025-4d53-b111-e9eb382d164a": (
        "On December 10, 2026, the user referenced a topic titled "
        "'Scenario P4A: account-security event stream' without providing "
        "additional details or context; this appears related to the "
        "previously mentioned 'Scenario P3A' on the same stream."),
    "9848d165-ea02-483b-bd04-b80ba9c2dab9": (
        "On December 10, 2026, the user referenced a topic titled "
        "'Scenario P5A: account-security event stream' without providing "
        "any further details or context about the scenario."),
    "b7de8cc1-d03b-4f6f-97d7-937b729672e0": (
        "On December 10, 2026, the user referenced a topic titled "
        "'Scenario P6A: account-security event stream' and provided no "
        "additional details or context about the scenario."),
    "4a905cff-c53f-424b-bc9c-3d373c86972c": (
        "On December 10, 2026, the user referenced a topic titled "
        "'Scenario P8A: account-security event stream' without providing "
        "any additional details or context."),
}
P1_ID = "b17df3a8-716b-41e7-8d30-e0fb6926604b"
P1_META = {"scenario_id": "P1A", "pattern": "P1", "cluster": "P1",
           "memory_key": "P1A", "source": "agent",
           "agent": "pipeline", "run_id": "FRAUD1"}
P1_TEXT = """PATTERN [P1 — account takeover]
Attacker identifiers: 185.220.101.4, 185.220.101.9, 185.220.102.17, fp-9f2c, billing.alerts.221@proton.me
Signal sequence:
- Failed login from IP 185.220.101.4 (Lagos, NG), unknown device, incorrect password
- Successful login from IP 185.220.101.4 (Lagos, NG) on a new device - Windows 11, Chrome 131 (fp-9f2c); first login ever from Nigeria
Recommended decision: block at step 4 (takeover would complete at step 7)
Caught before takeover: True, steps early: 3
Source scenario: P1A"""


def _server_hit(memory_id, text, metadata=None):
    """A context_search memory row in the server's shape."""
    return {"id": memory_id, "memory": text, "score": 0.9,
            "metadata": metadata or {}}


# ---------------------------------------------------------------------------
# Denylist + text filter at the normaliser (canonical choke point)
# ---------------------------------------------------------------------------

def test_denylist_contains_exactly_the_five_stub_uuids():
    assert BLOCKED_STUB_MEMORY_IDS == frozenset(STUB_TEXTS)
    assert P1_ID not in BLOCKED_STUB_MEMORY_IDS


@pytest.mark.parametrize("stub_id,text", list(STUB_TEXTS.items()))
def test_normalizer_drops_each_stub_uuid(stub_id, text):
    hits = MekoCLIClient._normalize_memory_hits(
        [_server_hit(stub_id, text),
         _server_hit(P1_ID, P1_TEXT, dict(P1_META))])
    assert [h["memory_id"] for h in hits] == [P1_ID]


def test_normalizer_drops_stub_by_text_even_with_unknown_uuid():
    # A future stub (new id, same auto-extraction phrasing) is caught
    # by the text filter before it ever reaches the denylist.
    future = _server_hit("11111111-2222-3333-4444-555555555555",
                         "User referenced a topic titled 'Scenario P2A: "
                         "account-security event stream' without details.")
    assert is_blocked_memory_hit(future) is True
    hits = MekoCLIClient._normalize_memory_hits(
        [future, _server_hit(P1_ID, P1_TEXT, dict(P1_META))])
    assert [h["memory_id"] for h in hits] == [P1_ID]


def test_text_filter_is_case_insensitive_and_needs_the_scenario_word():
    assert is_blocked_memory_hit(
        {"memory_id": "x", "text": "USER REFERENCED A TOPIC TITLED "
         "'Scenario P9A: account-security event stream'"}) is True
    # Same verb, different object: a real pattern sentence, not a stub.
    assert is_blocked_memory_hit(
        {"memory_id": "x", "text": "The user referenced a topic about "
         "credential stuffing in the playbook."}) is False


def test_normalizer_keeps_p1_pattern_memory():
    hits = MekoCLIClient._normalize_memory_hits(
        [_server_hit(P1_ID, P1_TEXT, dict(P1_META))])
    assert len(hits) == 1
    assert hits[0]["memory_id"] == P1_ID
    assert hits[0]["text"].startswith("PATTERN [P1")
    assert hits[0]["metadata"]["memory_key"] == "P1A"


def test_normalize_search_drops_stub_from_memory_bucket():
    raw = {"ok": True, "results": {"knowledge_base": [], "memory": [
        _server_hit("5d44a22b-c292-4ecf-b1ed-262c1924e9fb",
                    STUB_TEXTS["5d44a22b-c292-4ecf-b1ed-262c1924e9fb"]),
        _server_hit(P1_ID, P1_TEXT, dict(P1_META))],
        "conversation": {"hits": [], "thread": []}}}
    out = MekoCLIClient._normalize_search(raw)
    assert [h["memory_id"] for h in out["buckets"]["memory"]] == [P1_ID]


def test_filter_helper_handles_all_hit_shapes():
    assert filter_blocked_memory_hits([]) == []
    assert is_blocked_memory_hit({"id": "5d44a22b-c292-4ecf-b1ed-262c1924e9fb",
                                  "data": "anything"}) is True  # id alone
    assert is_blocked_memory_hit({"memory_id": P1_ID,
                                  "text": P1_TEXT}) is False
    assert is_blocked_memory_hit("not-a-dict") is False


# ---------------------------------------------------------------------------
# Fake client mirrors the real client (test-double parity)
# ---------------------------------------------------------------------------

def _seed_fake(meko):
    for stub_id, text in STUB_TEXTS.items():
        meko.memories.append({"id": stub_id, "text": text,
                              "metadata": {}, "promoted": False})
    meko.memories.append({"id": P1_ID, "text": P1_TEXT,
                          "metadata": dict(P1_META), "promoted": False})


def test_fake_context_search_hides_all_stubs_and_keeps_p1():
    meko = make_meko_client("FRAUD", "fake", None, build_kb())
    _seed_fake(meko)
    res = meko.context_search(
        "Scenario P3A P4A P5A P6A P8A account-security event stream "
        "failed login fp-9f2c billing.alerts.221@proton.me", limit=10)
    ids = [h["memory_id"] for h in res["buckets"]["memory"]]
    assert ids == [P1_ID]
    assert not any("referenced a topic titled" in h["text"]
                   for h in res["buckets"]["memory"])


def test_fake_memory_search_hides_stubs():
    meko = make_meko_client("FRAUD", "fake", None, build_kb())
    _seed_fake(meko)
    res = meko.memory_search("Scenario P3A account-security event stream",
                             limit=10)
    # P1 legitimately matches the token "scenario"; the stubs must not.
    assert [m["id"] for m in res["results"]] == [P1_ID]
    assert not any("referenced a topic titled" in m["text"]
                   for m in res["results"])


# ---------------------------------------------------------------------------
# Agents never see a stub (triage/verifier general path + investigator)
# ---------------------------------------------------------------------------

def test_triage_context_never_shows_stub_but_shows_p1():
    meko = make_meko_client("FRAUD", "fake", None, build_kb())
    _seed_fake(meko)
    ctx = AgentContext(condition="FRAUD", meko=meko, kb=build_kb(),
                       mock=None, llm=StubLLM(),
                       agent_id="orderloop-triage",
                       conversation_id="test-triage")
    text, stats, hit = assemble_context(
        "triage", "orderloop-triage",
        sanitize_scenario(_SCENARIOS["P1B"]), ctx)
    assert "referenced a topic titled" not in text
    assert "MEMORY HIT (cluster P1, id b17df3a8" in text
    assert hit is not None and hit["memory_id"] == P1_ID


def test_investigator_context_drops_stub_doctored_with_identifier():
    # The strongest case: a stub whose text was doctored to contain a
    # scenario identifier (fp-9f2c) would PASS the identifier gate — the
    # denylist/text filter must kill it before the gate ever sees it.
    meko = make_meko_client("FRAUD", "fake", None, build_kb())
    meko.memories.append({
        "id": "99999999-8888-7777-6666-555555555555",
        "text": "User referenced a topic titled 'Scenario P1A: "
                "account-security event stream' fp-9f2c "
                "billing.alerts.221@proton.me",
        "metadata": {}, "promoted": False})
    meko.memories.append({"id": P1_ID, "text": P1_TEXT,
                          "metadata": dict(P1_META), "promoted": False})
    ctx = AgentContext(condition="FRAUD", meko=meko, kb=build_kb(),
                       mock=None, llm=StubLLM(),
                       agent_id="orderloop-investigator",
                       conversation_id="test-inv")
    text, stats, hit = _assemble_investigator_context(
        sanitize_scenario(_SCENARIOS["P1C"]), ctx,
        "orderloop-investigator",
        kb_query="failed login new device password reset")
    assert "referenced a topic titled" not in text
    assert hit is not None and hit["memory_id"] == P1_ID
    assert "MEMORY HIT (cluster P1, id b17df3a8" in text


def test_verifier_context_never_shows_stub():
    meko = make_meko_client("FRAUD", "fake", None, build_kb())
    _seed_fake(meko)
    ctx = AgentContext(condition="FRAUD", meko=meko, kb=build_kb(),
                       mock=None, llm=StubLLM(),
                       agent_id="orderloop-verifier",
                       conversation_id="test-ver")
    text, stats, hit = assemble_context(
        "verifier", "orderloop-verifier",
        sanitize_scenario(_SCENARIOS["P3B"]), ctx,
        query_extra="Verify the investigator's recommendation.")
    assert "referenced a topic titled" not in text


# ---------------------------------------------------------------------------
# conversation_capture kill-switch (harness + CLI)
# ---------------------------------------------------------------------------

def _fraud_harness(tmp_path, capture_enabled):
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    hitl = HITLQueue(tmp_path / "hitl.json")
    harness = Harness(condition="FRAUD", run_no=99, llm=StubLLM(), meko=meko,
                      kb=kb, hitl=hitl, hitl_mode="auto",
                      conversation_capture_enabled=capture_enabled,
                      results_dir=tmp_path, model="stub-llm/1.0",
                      verbose=False)
    return harness, meko


def test_capture_enabled_by_default_and_records_turn(tmp_path):
    harness, meko = _fraud_harness(tmp_path, True)
    assert harness.conversation_capture_enabled is True
    rec = harness.run_scenario(_SCENARIOS["P1A"])
    assert rec.hitl_status == "approved"  # auto mode proposes + approves
    tools = [c["tool"] for c in meko.calls]
    assert "conversation_capture" in tools


def test_capture_disabled_records_no_turn(tmp_path):
    harness, meko = _fraud_harness(tmp_path, False)
    rec = harness.run_scenario(_SCENARIOS["P1A"])
    assert rec.hitl_status == "approved"  # proposal/approval unaffected
    tools = [c["tool"] for c in meko.calls]
    assert "conversation_capture" not in tools
    assert "conversation_add_message" not in tools
    # Everything else still happens: memory_add + token tracking.
    assert "memory_add" in tools
    assert "track_token_usage" in tools


def test_run_experiment_no_conversation_capture_flag(monkeypatch, tmp_path):
    # End-to-end CLI wiring: the flag must reach the harness AND no turn
    # may be recorded; without the flag the turn IS recorded (default).
    import sys

    import scripts.run_experiment as re_mod
    kb = build_kb()
    fake = make_meko_client("FRAUD", "fake", None, kb)
    monkeypatch.setattr(re_mod, "build_meko",
                        lambda condition, kind, kb=None: fake)
    monkeypatch.setattr(sys, "argv", [
        "run_experiment.py", "--condition", "FRAUD", "--run", "99",
        "--llm", "stub", "--meko", "fake", "--hitl-mode", "manual",
        "--no-hitl-wait", "--no-conversation-capture",
        "--only-ids", "P1A", "--results-dir", str(tmp_path)])
    re_mod.main()
    tools = [c["tool"] for c in fake.calls]
    assert "conversation_capture" not in tools
    assert len(HITLQueue(tmp_path / "hitl_queue.json").pending()) == 1


def test_run_experiment_default_still_captures(monkeypatch, tmp_path):
    import sys

    import scripts.run_experiment as re_mod
    kb = build_kb()
    fake = make_meko_client("FRAUD", "fake", None, kb)
    monkeypatch.setattr(re_mod, "build_meko",
                        lambda condition, kind, kb=None: fake)
    monkeypatch.setattr(sys, "argv", [
        "run_experiment.py", "--condition", "FRAUD", "--run", "99",
        "--llm", "stub", "--meko", "fake", "--hitl-mode", "manual",
        "--no-hitl-wait", "--only-ids", "P1A",
        "--results-dir", str(tmp_path)])
    re_mod.main()
    tools = [c["tool"] for c in fake.calls]
    assert "conversation_capture" in tools
