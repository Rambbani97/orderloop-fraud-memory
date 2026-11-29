"""StubLLM: deterministic JSON plans from the prompt only (suspicion-point
analysis of the event stream); Gemini client needs no key and locks the
model."""

import json
from pathlib import Path

import pytest

from app.agents import parse_llm_json, sanitize_scenario
from app.llm import GeminiClient, MissingAPIKeyError, StubLLM, analyze_events
from app.agents import (SYSTEM_PROMPT_INVESTIGATOR, SYSTEM_PROMPT_TRIAGE,
                        SYSTEM_PROMPT_VERIFIER)

ROOT = Path(__file__).resolve().parent.parent


def _load(sid):
    scenarios = [json.loads(line) for line in
                 (ROOT / "data" / "scenarios.jsonl").read_text(encoding="utf-8")
                 .splitlines() if line.strip()]
    return next(s for s in scenarios if s["id"] == sid)


def _event_lines(scenario):
    view = sanitize_scenario(scenario)
    lines = [f"Scenario {view['id']} — account of {view['account']['owner']}:"]
    for e in view["events"]:
        lines.append(f"  step {e['step']} [{e['channel']}] {e['type']}: {e['detail']}")
    return "\n".join(lines)


def test_analyze_events_p1a_blocks_at_detectable_step():
    a = analyze_events(_load("P1A")["events"])
    assert a["decision"] == "block"
    assert a["decision_step"] == 4  # detectable_step
    assert a["pattern"] == "P1"
    assert a["risk_level"] == "high"


def test_analyze_events_p4a_blocks_and_names_sim_swap():
    a = analyze_events(_load("P4A")["events"])
    assert a["decision"] == "block"
    assert a["decision_step"] == 3
    assert a["pattern"] == "P4"


def test_analyze_events_u09_novel_slow_drain():
    a = analyze_events(_load("U-09")["events"])
    assert a["decision"] == "block"
    assert a["pattern"] == "novel"


def test_analyze_events_legitimate_allows():
    for sid in ("D-01", "D-02", "D-03", "U-01"):
        a = analyze_events(_load(sid)["events"])
        assert a["decision"] == "allow", f"{sid}: {a}"
        assert a["pattern"] == "none"


def test_analyze_events_catches_all_takeovers_without_false_positives():
    scenarios = [json.loads(line) for line in
                 (ROOT / "data" / "scenarios.jsonl").read_text(encoding="utf-8")
                 .splitlines() if line.strip()]
    caught = fp = 0
    for s in scenarios:
        a = analyze_events(s["events"])
        gt = s["ground_truth"]
        if gt["label"] == "takeover":
            if (a["decision"] in ("block", "step-up")
                    and a["decision_step"] is not None
                    and a["decision_step"] < gt["takeover_step"]):
                caught += 1
        elif a["decision"] == "block":
            fp += 1
    assert caught == 25, f"stub must catch all 25 takeovers, caught {caught}"
    assert fp == 0, f"stub must have zero false positives, got {fp}"


def test_stub_triage_returns_valid_json_plan():
    stub = StubLLM()
    res = stub.generate(SYSTEM_PROMPT_TRIAGE, _event_lines(_load("P1A")))
    plan = json.loads(res.text)
    assert plan["signals"], "triage should extract signals for P1A"
    assert plan["risk_level"] == "high"
    assert plan["pattern_guess"] == "P1"
    assert res.model == "stub-llm/1.0"


def test_stub_investigator_reuses_memory_hit():
    stub = StubLLM()
    user = (_event_lines(_load("P1B")) + "\nRetrieved context:\n"
            "MEMORY HIT (cluster P1, id mem-1): PATTERN [P1 — account takeover]\n"
            "Attacker identifiers: 185.220.101.4, fp-9f2c, "
            "billing.alerts.221@proton.me\n"
            "Signal sequence:\n- Failed login from IP 185.220.101.4")
    res = stub.generate(SYSTEM_PROMPT_INVESTIGATOR, user)
    plan = json.loads(res.text)
    assert plan["used_memory"] is True
    assert plan["pattern"] == "P1"
    assert plan["recommended_decision"] == "block"


def test_stub_investigator_corroborates_pattern_without_identifiers():
    # P8C is a far repeat: the attacker rotated every identifier (new
    # fingerprint fp-3b9a, new IP range), so the identifier match fails —
    # but the retrieved P8 pattern memory matches the agent's own P8
    # analysis, so the stub still reuses it.
    stub = StubLLM()
    user = (_event_lines(_load("P8C")) + "\nRetrieved context:\n"
            "MEMORY HIT (cluster P8, id mem-7): PATTERN [P8 — account takeover]\n"
            "Attacker identifiers: fp-e5d0\n"
            "Signal sequence:\n- Failed login with an old password from a "
            "new device - account dormant for 11 months")
    res = stub.generate(SYSTEM_PROMPT_INVESTIGATOR, user)
    plan = json.loads(res.text)
    assert plan["used_memory"] is True
    assert plan["pattern"] == "P8"


def test_stub_investigator_abstains_without_memory_match():
    stub = StubLLM()
    user = (_event_lines(_load("U-01")) + "\nRetrieved context:\n"
            "(no relevant memory, knowledge base article, or past conversation found)")
    res = stub.generate(SYSTEM_PROMPT_INVESTIGATOR, user)
    plan = json.loads(res.text)
    assert plan["used_memory"] is False
    assert plan["recommended_decision"] == "allow"
    stub = StubLLM()
    user = (_event_lines(_load("U-01")) + "\nRetrieved context:\n"
            "(no relevant memory, knowledge base article, or past conversation found)")
    res = stub.generate(SYSTEM_PROMPT_INVESTIGATOR, user)
    plan = json.loads(res.text)
    assert plan["used_memory"] is False
    assert plan["recommended_decision"] == "allow"


def test_stub_verifier_blocks_and_enforces():
    stub = StubLLM()
    res = stub.generate(SYSTEM_PROMPT_VERIFIER, _event_lines(_load("P1A")))
    plan = json.loads(res.text)
    assert plan["decision"] == "block"
    assert plan["decision_step"] == 4
    assert {"op": "block_account", "args": {}} in plan["actions"]
    assert "step 4" in plan["explanation_trace"]
    assert "step 1" in plan["explanation_trace"]


def test_stub_verifier_allows_legitimate():
    stub = StubLLM()
    res = stub.generate(SYSTEM_PROMPT_VERIFIER, _event_lines(_load("D-01")))
    plan = json.loads(res.text)
    assert plan["decision"] == "allow"
    assert plan["actions"] == [{"op": "allow_account", "args": {}}]


def test_parse_llm_json_tolerates_surrounding_text():
    text = 'Here is my plan:\n{"decision": "block", "confidence": 0.9}\nHope that helps.'
    assert parse_llm_json(text) == {"decision": "block", "confidence": 0.9}
    assert parse_llm_json("no json here") is None
    assert parse_llm_json("") is None


def test_gemini_needs_no_env_key_and_locks_model(monkeypatch):
    # The CLI client needs no env vars: auth lives in the connector CLI.
    # Locked model is gemini-3.5-flash-lite (2.5-flash is retired for new users).
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    client = GeminiClient()
    assert client.model == "gemini-3.5-flash-lite"


def test_gemini_generate_uses_cli_and_exact_tokens(monkeypatch):
    import json as _json
    import subprocess as _subprocess

    def fake_run(cmd, **kwargs):
        assert "custom.gemini" in cmd[1]  # connector CLI, never a key
        assert not any(a.startswith("AIza") or "mko_tkn" in a for a in cmd), \
            "no credential in argv"
        assert "--model" in cmd and "gemini-3.5-flash-lite" in cmd
        assert "--prompt" in cmd
        prompt = cmd[cmd.index("--prompt") + 1]
        assert "System:" in prompt and "User:" in prompt

        class Proc:
            returncode = 0
            stdout = _json.dumps({"text": "OK", "model": "gemini-3.5-flash-lite",
                                  "usage": {"input_tokens": 10,
                                            "output_tokens": 2,
                                            "total_tokens": 12}})
            stderr = ""

        return Proc()

    monkeypatch.setattr(_subprocess, "run", fake_run)
    res = GeminiClient().generate("You are a test.", "Say OK.")
    assert res.text == "OK"
    assert res.input_tokens == 10
    assert res.output_tokens == 2
    assert res.total_tokens == 12
    assert res.model == "gemini-3.5-flash-lite"
