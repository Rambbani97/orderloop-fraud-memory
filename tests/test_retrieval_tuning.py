"""Retrieval tuning, Langkah 2 (11 Dec 2026) — offline tests (0 Meko quota).

Change 1 — identifier-gated memory display + split investigator retrieval:
the investigator's Meko query carries ONLY the attacker identifiers, a
pattern memory is shown only on an exact identifier match, and the KB
comes from a separate local lookup queried by signal order.
Change 2 — closed-set pattern cards in every Investigator prompt.
Change 3 (DEFAULT OFF) — HITL proposals decoupled from the investigator
label (verified-caught seeds proposed as CANDIDATE, approver may correct
the label); cluster dedup is always on.

The stub LLM is used throughout: it parses the same "MEMORY HIT" lines a
real model sees, so the gating/display contract is exercised exactly.
"""

import json

import pytest

from app.agents import (PATTERN_CARDS, SYSTEM_PROMPT_INVESTIGATOR,
                        AgentContext, _assemble_investigator_context,
                        _extract_identifiers, assemble_context,
                        gate_memory_hits)
from app.factory import PROJECT_ROOT, build_kb
from app.harness import (Harness, _hitl_cluster_decided, build_memory_text,
                         load_scenarios)
from app.hitl import CORRECTABLE_LABELS, HITLQueue
from app.llm import StubLLM
from app.meko_client import make_meko_client
from scripts.approve_pending import cmd_approve, cmd_list

_SCENARIOS = {s["id"]: s for s in
              load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")}

_PATTERN_META = {"scenario_id": "P1A", "pattern": "P1", "cluster": "P1",
                 "memory_key": "P1A", "source": "agent",
                 "agent": "pipeline", "run_id": "FRAUD99"}
_PATTERN_TEXT = """PATTERN [P1 — account takeover]
Attacker identifiers: 185.220.101.4, 185.220.101.9, 185.220.102.17, fp-9f2c, billing.alerts.221@proton.me
Signal sequence:
- Failed login from IP 185.220.101.4 (Lagos, NG), unknown device, incorrect password
- Successful login from IP 185.220.101.4 (Lagos, NG) on a new device - Windows 11, Chrome 131 (fp-9f2c); first login ever from Nigeria
Recommended decision: block at step 4 (takeover would complete at step 7)
Caught before takeover: True, steps early: 3
Source scenario: P1A"""


# ---------------------------------------------------------------------------
# Change 1 — identifier extraction (incl. phone, new in Langkah 2)
# ---------------------------------------------------------------------------

def test_extract_identifiers_covers_ip_fp_email_phone():
    ids = _extract_identifiers(_SCENARIOS["P4A"]["events"])
    assert "+1-415-555-0142" in ids  # phone: new in Langkah 2
    assert "fp-88c1" in ids
    assert _extract_identifiers(_SCENARIOS["P1A"]["events"]) == [
        "185.220.101.4", "185.220.101.9", "185.220.102.17",
        "fp-9f2c", "billing.alerts.221@proton.me"]


def test_extract_identifiers_scans_event_details_only():
    # The victim's usual device lives in the account header, not the
    # events — it must never count as an attacker identifier.
    ids = _extract_identifiers(_SCENARIOS["P1A"]["events"])
    assert "fp-2a1c" not in ids  # Maya Chen's usual MacBook Pro


def test_extract_identifiers_phone_mutation_breaks_phone_match_only():
    # P4C rotated the phone (+44-...) but kept the fingerprint: the phone
    # no longer matches, the fingerprint still does.
    assert "+44-20-7946-0118" in _extract_identifiers(_SCENARIOS["P4C"]["events"])
    assert "+1-415-555-0142" not in _extract_identifiers(_SCENARIOS["P4C"]["events"])
    assert "fp-88c1" in _extract_identifiers(_SCENARIOS["P4C"]["events"])


# ---------------------------------------------------------------------------
# Change 1 — identifier gate
# ---------------------------------------------------------------------------

def _hit(memory_id, text, metadata=None):
    return {"memory_id": memory_id, "text": text, "score": 0.9,
            "metadata": metadata or {}}


def test_gate_shows_hit_on_exact_identifier_match():
    shown, matched, hidden = gate_memory_hits(
        [_hit("pat-1", _PATTERN_TEXT, _PATTERN_META)],
        ["185.220.101.4", "fp-9f2c", "billing.alerts.221@proton.me"])
    assert [h["memory_id"] for h in shown] == ["pat-1"]
    assert matched == ["185.220.101.4", "billing.alerts.221@proton.me", "fp-9f2c"]
    assert hidden == 0


def test_gate_hides_hit_with_no_exact_match():
    # P2A's identifiers share nothing with the P1 pattern: the P1 memory
    # must not be shown (this is the anchoring the tuning removes).
    shown, matched, hidden = gate_memory_hits(
        [_hit("pat-1", _PATTERN_TEXT, _PATTERN_META)],
        _extract_identifiers(_SCENARIOS["P2A"]["events"]))
    assert shown == [] and matched == [] and hidden == 1


def test_gate_rotated_ip_still_matches_via_fingerprint_and_email():
    # P1C rotated the IP range but kept fp + email: still a match.
    shown, matched, hidden = gate_memory_hits(
        [_hit("pat-1", _PATTERN_TEXT, _PATTERN_META)],
        _extract_identifiers(_SCENARIOS["P1C"]["events"]))
    assert len(shown) == 1 and "fp-9f2c" in matched
    assert "billing.alerts.221@proton.me" in matched


def test_gate_similar_but_different_identifier_does_not_match():
    # Same /24, different host — not an exact match, so no show.
    shown, _, hidden = gate_memory_hits(
        [_hit("pat-1", _PATTERN_TEXT, _PATTERN_META)],
        ["185.220.101.99", "fp-0000", "other@example.com"])
    assert shown == [] and hidden == 1


def test_gate_shows_nothing_when_no_identifiers_observed():
    shown, matched, hidden = gate_memory_hits(
        [_hit("pat-1", _PATTERN_TEXT, _PATTERN_META)], [])
    assert shown == [] and matched == [] and hidden == 1


# ---------------------------------------------------------------------------
# Change 2 — pattern cards
# ---------------------------------------------------------------------------

def test_pattern_cards_cover_all_eight_patterns_plus_novel_and_none():
    for label in ("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8",
                  "novel", "none"):
        assert (f"- {label} " in PATTERN_CARDS
                or f"- {label}:" in PATTERN_CARDS), label
    # One line per pattern: 10 card lines + the header/intro block.
    card_lines = [ln for ln in PATTERN_CARDS.split("\n")
                  if ln.startswith("- P") or ln.startswith("- novel")
                  or ln.startswith("- none")]
    assert len(card_lines) == 10
    # Token budget: ~2.2K chars ≈ 500–600 tokens per investigator call
    # (measured exactly in the live smoke, not assumed here).
    assert len(PATTERN_CARDS) < 3000


def test_pattern_cards_are_in_every_investigator_prompt():
    assert PATTERN_CARDS in SYSTEM_PROMPT_INVESTIGATOR
    assert "corroborates a label but never decides it" in SYSTEM_PROMPT_INVESTIGATOR


# ---------------------------------------------------------------------------
# Changes 1+2 — investigator context, offline (FakeMeko, stub-shaped)
# ---------------------------------------------------------------------------

def _investigator_ctx(tmp_path, meko):
    kb = build_kb()
    return AgentContext(condition="FRAUD", meko=meko, kb=kb, mock=None,
                        llm=StubLLM(), agent_id="orderloop-investigator",
                        conversation_id="test-inv")


def _seed_p1(meko):
    return meko.memory_add(_PATTERN_TEXT, dict(_PATTERN_META))["memory_id"]


def test_investigator_context_shows_p1_for_p1c_and_hides_it_for_p2a(tmp_path):
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    _seed_p1(meko)
    from app.agents import sanitize_scenario

    # P1C: rotated IP, same fp + email -> memory shown, identifiers named.
    ctx = _investigator_ctx(tmp_path, meko)
    text, stats, hit = _assemble_investigator_context(
        sanitize_scenario(_SCENARIOS["P1C"]), ctx, "orderloop-investigator",
        kb_query="failed login new device password reset")
    assert hit is not None and hit["metadata"]["memory_key"] == "P1A"
    assert "MEMORY HIT (cluster P1" in text
    assert "fp-9f2c" in text and "billing.alerts.221@proton.me" in text
    assert stats["memory_hits"] == 1 and stats["memory_hits_gated_out"] == 0
    assert stats["kb_local_hits"] >= 1  # KB came from the local lookup

    # P2A: no shared identifier -> P1 hidden, KB still present.
    ctx = _investigator_ctx(tmp_path, meko)
    text, stats, hit = _assemble_investigator_context(
        sanitize_scenario(_SCENARIOS["P2A"]), ctx, "orderloop-investigator",
        kb_query="new device new country password reset")
    assert hit is None
    assert "MEMORY HIT" not in text
    assert "no pattern memory matches any attacker identifier" in text
    assert stats["memory_hits_gated_out"] == 1
    assert "KB ARTICLE" in text


def test_investigator_still_uses_one_meko_search_per_scenario(tmp_path):
    # Quota guard: the split is 1 Meko search (identifiers) + 1 local KB
    # lookup, NOT 2 Meko searches — 3 Meko searches/scenario total.
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    _seed_p1(meko)
    from app.agents import sanitize_scenario
    ctx = _investigator_ctx(tmp_path, meko)
    _assemble_investigator_context(sanitize_scenario(_SCENARIOS["P1B"]), ctx,
                                   "orderloop-investigator", kb_query="burst")
    searches = [c for c in meko.calls if c["tool"] == "context_search"]
    assert len(searches) == 1
    assert "185.220.101.22" in searches[0]["args"]["query"]  # identifiers only
    assert "Failed login" not in searches[0]["args"]["query"]


def test_full_stub_run_p1_repeats_hit_p8c_misses_by_design(tmp_path):
    # End to end with the stub: every repeat with a shared identifier
    # hits; P8C (rotated fp + IP, zero shared identifiers) misses —
    # the documented recall cost of the gate (see METHODOLOGY.md).
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    hitl = HITLQueue(tmp_path / "hitl.json")
    harness = Harness(condition="FRAUD", run_no=99, llm=StubLLM(), meko=meko,
                      kb=kb, hitl=hitl, hitl_mode="auto",
                      results_dir=tmp_path, model="stub-llm/1.0", verbose=False)
    scenarios = load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")[:24]
    harness.run(scenarios)
    by_id = {r.scenario_id: r for r in harness.recorder.records}
    for sid in ("P1B", "P1C", "P2B", "P2C", "P3B", "P3C", "P4B", "P4C",
                "P5B", "P5C", "P6B", "P6C", "P8B"):
        assert by_id[sid].m7_retrieval == "hit", sid
    # P7B/P7C miss for a different, pre-existing reason: the stub
    # mislabels the P7A seed as P1, so no P7 pattern ever entered memory.
    # P8C misses because of the gate itself (zero shared identifiers).
    assert by_id["P7B"].m7_retrieval == "miss"
    assert by_id["P7C"].m7_retrieval == "miss"
    assert by_id["P8C"].m7_retrieval == "miss"
    # Protocol unchanged: 3 Meko searches per scenario, zero violations.
    for rec in harness.recorder.records:
        assert rec.meko_searches == 3, rec.scenario_id
        assert not rec.protocol_violation, rec.scenario_id


# ---------------------------------------------------------------------------
# Change 3 — HITL decouple (OFF by default) + cluster dedup (always on)
# ---------------------------------------------------------------------------

def _fraud_harness(tmp_path, hitl_mode="auto", decouple=False, wait=False):
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    hitl = HITLQueue(tmp_path / "hitl.json")
    harness = Harness(condition="FRAUD", run_no=99, llm=StubLLM(), meko=meko,
                      kb=kb, hitl=hitl, hitl_mode=hitl_mode,
                      hitl_wait=wait, hitl_decouple_label=decouple,
                      results_dir=tmp_path, model="stub-llm/1.0", verbose=False)
    return harness, meko, hitl


def test_decouple_off_default_mislabelled_seed_is_not_proposed(tmp_path):
    # P7A: stub catches it (verified) but mislabels it P1 — the old gate
    # must still refuse it when the flag is OFF (the default).
    harness, _, _ = _fraud_harness(tmp_path, decouple=False)
    rec = harness.run_scenario(_SCENARIOS["P7A"])
    assert rec.verified is True and rec.investigator_pattern == "P1"
    assert rec.pattern_correct is False
    assert rec.hitl_status == "not_proposed"


def test_decouple_on_proposes_mislabelled_seed_as_candidate(tmp_path):
    harness, _, hitl = _fraud_harness(tmp_path, decouple=True)
    rec = harness.run_scenario(_SCENARIOS["P7A"])
    assert rec.hitl_status == "approved"  # auto mode: test-only approval
    assert len(hitl.items) == 1
    item = hitl.items[0]
    assert item.metadata["label_candidate"] is True
    assert item.metadata["pattern_correct"] is False
    assert item.metadata["pattern"] == "P1"  # the investigator's guess
    assert "Label status: CANDIDATE" in item.memory_text


def test_decouple_off_does_not_change_correct_seed(tmp_path):
    harness, _, hitl = _fraud_harness(tmp_path, decouple=False)
    rec = harness.run_scenario(_SCENARIOS["P1A"])
    assert rec.hitl_status == "approved"
    assert hitl.items[0].metadata["label_candidate"] is False
    assert "CANDIDATE" not in hitl.items[0].memory_text


def test_cluster_dedup_skips_already_approved_pattern(tmp_path):
    # FRAUD2/FRAUD3 defect: P1A re-proposed after FRAUD1 approved it.
    # Pre-seed the queue with an approved P1 item, then run P1A: the
    # harness must skip it (duplicate_skipped) and add no new item.
    kb = build_kb()
    meko = make_meko_client("FRAUD", "fake", None, kb)
    hitl = HITLQueue(tmp_path / "hitl.json")
    old = hitl.propose("P1A", "P1", _PATTERN_TEXT, dict(_PATTERN_META))
    hitl.approve(old.item_id, decided_by="human-chat")
    assert _hitl_cluster_decided(hitl, "P1") == "approved"
    harness = Harness(condition="FRAUD", run_no=99, llm=StubLLM(), meko=meko,
                      kb=kb, hitl=hitl, hitl_mode="auto",
                      results_dir=tmp_path, model="stub-llm/1.0", verbose=False)
    rec = harness.run_scenario(_SCENARIOS["P1A"])
    assert rec.hitl_status == "duplicate_skipped"
    assert len(hitl.items) == 1  # no second P1A proposal


def test_cluster_dedup_pending_blocks_but_rejected_does_not(tmp_path):
    hitl = HITLQueue(tmp_path / "hitl.json")
    pending = hitl.propose("P2A", "P2", "PATTERN [P2]", {"cluster": "P2"})
    assert _hitl_cluster_decided(hitl, "P2") == "pending"
    hitl.reject(pending.item_id, "wrong_fix", decided_by="human-chat")
    assert _hitl_cluster_decided(hitl, "P2") is None  # rejected: may re-propose


def test_build_memory_text_candidate_flag():
    from app.agents import AgentResult
    result = AgentResult(
        agent="pipeline", diagnosis="x", steps=[], actions=[],
        used_memory=False, memory_id=None, memory_cluster=None,
        confidence=0.9, escalated=False, escalation_reason="",
        verified=True, verify_checks={"caught_before_takeover": True,
                                      "steps_early": 3},
        final_answer="", input_tokens=0, output_tokens=0, tool_calls={},
        trace=[], llm_calls=3, decision="block", decision_step=4,
        investigator_pattern="P1")
    text = build_memory_text(_SCENARIOS["P1A"], result,
                             {"checks": {"caught_before_takeover": True,
                                         "steps_early": 3}},
                             label_candidate=True)
    assert "Label status: CANDIDATE" in text
    assert "approve_pending.py approve" in text


# ---------------------------------------------------------------------------
# Change 3 — approve UI: label correction
# ---------------------------------------------------------------------------

def _queue_with_candidate(tmp_path):
    queue = HITLQueue(tmp_path / "hitl_queue.json")
    meta = dict(_PATTERN_META)
    meta["label_candidate"] = True
    meta["pattern_correct"] = False
    item = queue.propose("P7A", "P1", _PATTERN_TEXT, meta)
    return queue, item


def test_approve_with_label_correction_writes_corrected_pattern(tmp_path):
    queue, item = _queue_with_candidate(tmp_path)
    meko = make_meko_client("FRAUD", "fake", None, build_kb())
    assert cmd_approve(queue, item.item_id, meko, label="P7") == 0
    assert len(meko.memories) == 1
    mem = meko.memories[0]
    assert mem["metadata"]["pattern"] == "P7"
    assert mem["metadata"]["cluster"] == "P7"
    assert mem["metadata"]["label_corrected_from"] == "P1"
    assert mem["text"].startswith("PATTERN [P7 — ")
    fresh = HITLQueue(tmp_path / "hitl_queue.json")
    decided = [i for i in fresh.items if i.item_id == item.item_id][0]
    assert decided.status == "approved"
    assert "label corrected P1 -> P7" in decided.note


def test_approve_label_correction_rejects_invalid_label(tmp_path, capsys):
    queue, item = _queue_with_candidate(tmp_path)
    meko = make_meko_client("FRAUD", "fake", None, build_kb())
    with pytest.raises(SystemExit):
        # argparse-level: --label choices exclude "none" and bad values.
        from scripts.approve_pending import main
        main(["--results-dir", str(tmp_path), "--meko", "fake",
              "approve", item.item_id, "--label", "P9"])
    assert meko.memories == []
    assert len(queue.pending()) == 1


def test_approve_label_none_is_not_correctable(tmp_path):
    queue, item = _queue_with_candidate(tmp_path)
    with pytest.raises(ValueError):
        queue.correct_label(item.item_id, "none", decided_by="human-chat")
    assert len(queue.pending()) == 1


def test_list_flags_candidates_and_prints_pattern_cards(tmp_path, capsys):
    queue, item = _queue_with_candidate(tmp_path)
    assert cmd_list(queue) == 0
    out = capsys.readouterr().out
    assert "CANDIDATE label" in out
    assert "P1 credential stuffing" in out  # the cards are in the UI
    assert "P8 dormant account" in out


def test_run_experiment_only_ids_and_no_hitl_wait(tmp_path, monkeypatch):
    # The smoke path (Langkah 2): only the named scenarios, manual mode,
    # no wait — proposals stay pending, nothing written to Meko.
    # run_experiment.main() reads sys.argv (no argv parameter).
    import sys
    from scripts.run_experiment import main
    monkeypatch.setattr(sys, "argv", [
        "run_experiment.py", "--condition", "FRAUD", "--run", "99",
        "--llm", "stub", "--meko", "fake", "--hitl-mode", "manual",
        "--no-hitl-wait", "--only-ids", "P1A,P2A",
        "--results-dir", str(tmp_path)])
    main()
    import json as _json
    rows = [_json.loads(ln) for ln in
            open(tmp_path / "run-FRAUD99.jsonl", encoding="utf-8")]
    assert [r["scenario_id"] for r in rows] == ["P1A", "P2A"]
    # Both seeds propose (stub labels both correctly) and neither waits.
    assert rows[0]["hitl_status"] == "pending"  # P1A proposes, no wait
    assert rows[1]["hitl_status"] == "pending"  # P2A proposes, no wait
    assert len(HITLQueue(tmp_path / "hitl_queue.json").pending()) == 2
