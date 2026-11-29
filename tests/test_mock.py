"""Mock Fraud World: enforcement ops per scenario, decision verification
(caught-before-takeover, false positives, friction, steps-early)."""

import json
from pathlib import Path

import pytest

from app.mock_fraud import DECISION_OPS, MockFraudWorld

ROOT = Path(__file__).resolve().parent.parent


def load_scenarios():
    return [json.loads(line) for line in
            (ROOT / "data" / "scenarios.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]


SCENARIOS = {s["id"]: s for s in load_scenarios()}


def test_block_before_takeover_resolves_and_counts_steps_early():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    assert mock.execute("block_account", {})["ok"]
    verify = mock.verify_decision(SCENARIOS["P1A"], "block", 4)
    assert verify["resolved"] is True
    assert verify["checks"]["caught_before_takeover"] is True
    assert verify["checks"]["steps_early"] == 3  # takeover 7 - decision 4
    assert verify["checks"]["enforced"] is True
    assert verify["checks"]["max_steps_early"] == 3  # 7 - detectable 4


def test_lock_account_also_enforces_block():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    mock.execute("lock_account", {})
    verify = mock.verify_decision(SCENARIOS["P1A"], "block", 4)
    assert verify["resolved"] is True


def test_step_up_before_takeover_counts_as_caught():
    """A step-up counts as caught: the attacker cannot pass 2FA."""
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    mock.execute("step_up_session", {"step": 3})
    verify = mock.verify_decision(SCENARIOS["P1A"], "step-up", 3)
    assert verify["resolved"] is True
    assert verify["checks"]["caught_before_takeover"] is True
    assert verify["checks"]["steps_early"] == 4


def test_block_after_takeover_does_not_catch():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    mock.execute("block_account", {})
    verify = mock.verify_decision(SCENARIOS["P1A"], "block", 8)
    assert verify["resolved"] is False
    assert verify["checks"]["caught_before_takeover"] is False
    assert verify["checks"]["steps_early"] == 0


def test_decision_only_stated_not_enforced_does_not_count():
    """A decision in text with no matching enforcement op is not resolved."""
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    # No op executed at all — the agent only said "block".
    verify = mock.verify_decision(SCENARIOS["P1A"], "block", 4)
    assert verify["resolved"] is False
    assert verify["checks"]["enforced"] is False


def test_allow_on_legitimate_resolves_without_false_positive():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["D-01"])
    mock.execute("allow_account", {})
    verify = mock.verify_decision(SCENARIOS["D-01"], "allow", 10)
    assert verify["resolved"] is True
    assert verify["checks"]["false_positive"] is False
    assert verify["checks"]["friction"] is False


def test_block_on_legitimate_is_false_positive():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["D-01"])
    mock.execute("block_account", {})
    verify = mock.verify_decision(SCENARIOS["D-01"], "block", 3)
    assert verify["resolved"] is False
    assert verify["checks"]["false_positive"] is True
    assert verify["checks"]["friction"] is False


def test_step_up_on_legitimate_is_friction_not_false_positive():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["D-01"])
    mock.execute("step_up_session", {"step": 3})
    verify = mock.verify_decision(SCENARIOS["D-01"], "step-up", 3)
    assert verify["resolved"] is False
    assert verify["checks"]["false_positive"] is False
    assert verify["checks"]["friction"] is True


def test_unknown_op_fails():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    res = mock.execute("delete_everything", {})
    assert not res["ok"]
    assert res["message"].startswith("Unknown operation")


def test_extra_descriptive_args_are_ignored_not_rejected():
    """Regression (29 Nov 2026, real-model smoke): Gemini called
    lock_account with {"account_id": "maya-chen"} and the mock rejected
    it (TypeError), so a correct block decision did not enforce. Extra
    descriptive args must be ignored; the op still executes."""
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    res = mock.execute("lock_account", {"account_id": "maya-chen"})
    assert res["ok"], res
    assert mock.world.account_locked is True
    res = mock.execute("block_account", {"reason": "credential stuffing",
                                         "account_id": "maya-chen"})
    assert res["ok"], res
    # step_up_session keeps its real argument.
    res = mock.execute("step_up_session", {"step": 4, "reason": "suspicious"})
    assert res["ok"], res
    assert mock.world.step_up_step == 4


def test_check_ops_are_read_only_and_ok():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    assert mock.execute("get_account", {})["ok"]
    assert mock.execute("get_login_history", {})["ok"]
    assert mock.execute("get_device_list", {})["ok"]
    assert mock.execute("get_transaction_history", {})["ok"]
    assert mock.execute("get_support_history", {})["ok"]
    # Check ops do not enforce anything.
    verify = mock.verify_decision(SCENARIOS["P1A"], "block", 4)
    assert verify["checks"]["enforced"] is False


def test_world_resets_between_scenarios():
    mock = MockFraudWorld()
    mock.reset_for_scenario(SCENARIOS["P1A"])
    mock.execute("block_account", {})
    mock.reset_for_scenario(SCENARIOS["D-01"])
    assert mock.world.account_blocked is False
    assert mock.op_log == []
    assert mock.current_scenario["id"] == "D-01"


def test_decision_ops_map():
    assert DECISION_OPS["block"] == {"block_account", "lock_account"}
    assert DECISION_OPS["step-up"] == {"step_up_session"}
    assert DECISION_OPS["allow"] == set()
