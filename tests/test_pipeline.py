"""Fraud pipeline tests: 3 agents run per scenario; BASE hands each agent
the full KB + full history, FRAUD hands each agent only retrieved
snippets; the verifier confirms caught scenarios and flags unresolved
ones; the scale probe (--limit 12) runs 12 scenarios per condition."""

from app.agents import (CONDITION_BASE, CONDITION_FRAUD, AgentContext,
                        VerifierAgent, run_pipeline, sanitize_scenario)
from app.factory import PROJECT_ROOT, build_kb
from app.harness import Harness, load_scenarios
from app.hitl import HITLQueue
from app.llm import StubLLM
from app.meko_client import make_meko_client
from app.mock_fraud import MockFraudWorld
from tests.test_harness_protocol import _run_harness

SCENARIOS = {s["id"]: s for s in
             load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")}


def _pipeline(condition, scenario_id, meko_kind="fake"):
    kb = build_kb()
    meko = make_meko_client(condition, meko_kind, None, kb)
    scenario = SCENARIOS[scenario_id]
    mock = MockFraudWorld()
    mock.reset_for_scenario(scenario)
    ctx = AgentContext(condition=condition, meko=meko, kb=kb, mock=mock,
                       llm=StubLLM(), agent_id="orderloop-triage",
                       conversation_id=f"TEST-{scenario_id}")
    return run_pipeline(sanitize_scenario(scenario), ctx, scenario), ctx


def test_pipeline_runs_three_agents_with_token_breakdown(tmp_path):
    result, ctx = _pipeline("BASE", "P1A", meko_kind="null")
    assert result.llm_calls == 3
    assert set(result.agent_tokens) == {"triage", "investigator", "verifier"}
    total = sum(v["input"] + v["output"]
                for v in result.agent_tokens.values())
    assert result.input_tokens + result.output_tokens == total
    assert result.input_tokens > 0 and result.output_tokens > 0
    assert result.verified is True
    assert result.verifier_verdict == "confirmed"
    assert result.decision == "block"
    assert result.decision_step == 4
    assert result.caught_before_takeover is True
    assert result.steps_early == 3
    assert result.pattern == "P1"
    assert result.investigator_pattern == "P1"
    assert result.explanation_trace  # verifier wrote the trace
    assert result.agent == "pipeline"


def test_pipeline_allows_legitimate_scenario(tmp_path):
    result, _ = _pipeline("BASE", "D-01", meko_kind="null")
    assert result.decision == "allow"
    assert result.verified is True  # allow on legitimate = resolved
    assert result.false_positive is False
    assert result.friction is False
    assert result.verifier_verdict == "confirmed"


def test_base_context_is_full_kb_plus_growing_history(tmp_path):
    kb = build_kb()
    kb_chars = len(kb.full_text())
    assert kb_chars > 5000  # all 12 articles, not a top-3 excerpt
    result, ctx = _pipeline("BASE", "P1A", meko_kind="null")
    # Triage gets the whole KB; later agents get KB + prior outputs.
    assert result.context_chars["triage"] >= kb_chars
    assert result.context_chars["investigator"] > result.context_chars["triage"]
    assert result.context_chars["verifier"] > result.context_chars["investigator"]
    assert result.meko_searches == 0
    assert len(ctx.history) == 3  # one raw output per agent


def test_fraud_context_is_retrieval_only_and_much_smaller(tmp_path):
    base, _ = _pipeline("BASE", "P1A", meko_kind="null")
    fraud, _ = _pipeline("FRAUD", "P1A", meko_kind="fake")
    # FRAUD context per agent is snippets only — far below the full KB.
    for agent_name in ("triage", "investigator", "verifier"):
        assert fraud.context_chars[agent_name] < len(build_kb().full_text())
        assert fraud.context_chars[agent_name] < base.context_chars[agent_name]
    assert fraud.meko_searches == 3
    # Token gap is visible even with the stub's chars/4 estimate.
    assert fraud.input_tokens < base.input_tokens


def test_handoff_events_are_not_duplicated(tmp_path):
    # Regression (Theme 2 spike, 26 Nov 2026): the trace repeated the
    # whole event sequence (ticket_received appeared twice). Each
    # agent's receipt event must appear exactly once.
    _, ctx = _pipeline("BASE", "P1A", meko_kind="null")
    events = [t.get("event") for t in ctx.trace]
    assert events.count("scenario_received") == 1
    assert events.count("investigator_received") == 1
    assert events.count("verifier_received") == 1
    assert events.count("llm_call") == 3
    assert events.count("verified") == 1


def test_verifier_flags_unresolved_scenario(tmp_path):
    # A takeover with no suspicious signals: the stub allows it, the mock
    # verification fails, so the verifier must flag needs_rework.
    kb = build_kb()
    meko = make_meko_client("BASE", "null", None, kb)
    scenario = {
        "id": "X-TEST", "account": {"owner": "Test", "company": "Test Ltd",
                                    "plan": "Growth", "country": "GB",
                                    "usual_city": "London",
                                    "usual_device": "MacBook",
                                    "account_age_months": 12},
        "events": [
            {"step": 1, "channel": "login", "type": "login_success",
             "detail": "Login from the usual device, usual location"},
            {"step": 2, "channel": "device", "type": "device_known",
             "detail": "Known device"},
            {"step": 3, "channel": "transaction", "type": "transaction_large",
             "detail": "Order $1,100 - usual monthly restock"},
        ],
        "ground_truth": {"label": "takeover", "pattern": "P1",
                         "detectable_step": 1, "takeover_step": 3,
                         "expected_decision": "block", "rationale": "test"},
        "memory_key": None,
    }
    mock = MockFraudWorld()
    mock.reset_for_scenario(scenario)
    ctx = AgentContext(condition="BASE", meko=meko, kb=kb, mock=mock,
                       llm=StubLLM(), agent_id="orderloop-triage",
                       conversation_id="TEST-X")
    result = run_pipeline(sanitize_scenario(scenario), ctx, scenario)
    assert result.decision == "allow"
    assert result.verified is False
    assert result.verifier_verdict == "needs_rework"
    assert result.escalated is True


def test_verifier_agent_unit(tmp_path):
    kb = build_kb()
    meko = make_meko_client("BASE", "null", None, kb)
    scenario = SCENARIOS["P1A"]
    mock = MockFraudWorld()
    mock.reset_for_scenario(scenario)
    ctx = AgentContext(condition="BASE", meko=meko, kb=kb, mock=mock,
                       llm=StubLLM(), agent_id="orderloop-verifier",
                       conversation_id="TEST-V")
    agent = VerifierAgent(StubLLM())
    out = agent.handle(sanitize_scenario(scenario), ctx, scenario, {
        "plan": {"pattern": "P1", "pattern_confidence": 0.8,
                 "recommended_decision": "block", "decision_step": 4,
                 "reasoning": "Credential-stuffing burst + new device."},
    })
    assert out["decision"] == "block"
    assert out["decision_step"] == 4
    assert any(a["op"] == "block_account" and a["ok"] for a in out["actions"])
    assert "step 4" in out["explanation_trace"]


def test_scale_probe_limit_12_runs_12_scenarios(tmp_path):
    for condition in ("BASE", "FRAUD"):
        harness, summary = _run_harness(condition, 12, tmp_path)
        assert len(harness.recorder.records) == 12
        assert summary["all"]["n"] == 12
        # First 12 scenarios = P1–P4 seeds + repeats (dataset order).
        assert [r.scenario_id for r in harness.recorder.records][:3] == [
            "P1A", "P1B", "P1C"]
