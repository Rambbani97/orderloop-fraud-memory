"""Mock OrderLoop account-security world (fraud detection).

The mock is the system under test: agents "enforce" decisions here and
the mock verifies whether the account was actually protected. It is
deliberately scenario-scoped: :meth:`MockFraudWorld.reset_for_scenario`
puts the world into the state described by one scenario, and enforcement
does not leak across scenarios.

Two kinds of ops:
- *check ops* (``get_*``) — read-only diagnosis, derived from the
  scenario's own events (the agent already sees those events in its
  prompt; the ops exist so the pipeline's "execute actions" step has
  something honest to run).
- *enforcement ops* — the actions a fraud team can take: step up a
  session, block/lock the account, revoke sessions, force a password
  reset, hold payouts, notify the owner, or explicitly allow the account.

Ops return ``{"ok": bool, "message": str, ...}`` and are appended to
``op_log``. :meth:`verify_decision` resolves the final decision against
ground truth — this is what the harness uses for caught-before-takeover,
false positives and steps-early. It is NOT visible to the agent: the
agent never sees ``ground_truth`` or ``memory_key``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Enforcement op that implements each final decision.
DECISION_OPS: dict[str, set[str]] = {
    "block": {"block_account", "lock_account"},
    "step-up": {"step_up_session"},
    "allow": set(),  # allow = no enforcement; allow_account only records it
}

# Ops that are pure diagnosis (never count as hallucinated enforcement).
CHECK_OPS = {
    "get_account", "get_login_history", "get_device_list",
    "get_transaction_history", "get_support_history",
}


@dataclass
class World:
    """Mutable enforcement state for one scenario."""

    account_locked: bool = False
    account_blocked: bool = False
    sessions_revoked: bool = False
    password_force_reset: bool = False
    payout_held: bool = False
    owner_notified: bool = False
    step_up_issued: bool = False
    step_up_step: int | None = None
    allowed: bool = False


class MockFraudWorld:
    """Deterministic in-process account-security API."""

    def __init__(self) -> None:
        self.world = World()
        self.current_scenario: dict | None = None
        self.op_log: list[dict] = []

    # ------------------------------------------------------------------ setup
    def reset_for_scenario(self, scenario: dict) -> None:
        """Put the world into the state described by ``scenario``."""
        self.current_scenario = scenario
        self.op_log = []
        self.world = World()

    # Backwards-compatible alias (Theme 2 naming).
    reset_for_ticket = reset_for_scenario

    # ------------------------------------------------------------------ utils
    def _log(self, op: str, args: dict, result: dict) -> dict:
        entry = {"op": op, "args": args, "ok": bool(result.get("ok"))}
        self.op_log.append(entry)
        return result

    def execute(self, op: str, args: dict | None = None) -> dict:
        """Execute one mock op by name. Unknown ops fail (hallucination).

        Arguments are filtered to the op's accepted parameters: the LLM
        often passes descriptive extras (e.g. ``lock_account`` with
        ``{"account_id": "maya-chen"}`` — observed with Gemini, 29 Nov
        2026, real-model smoke test). Those extras do not change the
        outcome, so they are ignored rather than failing the enforcement.
        A genuinely missing required argument still fails (TypeError).
        """
        import inspect

        args = args or {}
        fn = getattr(self, f"op_{op}", None)
        if fn is None:
            return self._log(op, args, {"ok": False, "message": f"Unknown operation: {op}"})
        try:
            params = inspect.signature(fn).parameters
            if any(p.kind == inspect.Parameter.VAR_KEYWORD
                   for p in params.values()):
                filtered = dict(args)
            else:
                filtered = {k: v for k, v in args.items() if k in params}
            return self._log(op, args, fn(**filtered))
        except TypeError as exc:
            return self._log(op, args, {"ok": False, "message": f"Bad arguments for {op}: {exc}"})

    # ------------------------------------------------------------------ checks
    def _events(self) -> list[dict]:
        if not self.current_scenario:
            return []
        return self.current_scenario.get("events", [])

    def op_get_account(self) -> dict:
        acct = (self.current_scenario or {}).get("account", {})
        return {"ok": True, "owner": acct.get("owner", ""),
                "company": acct.get("company", ""), "plan": acct.get("plan", ""),
                "country": acct.get("country", ""),
                "usual_city": acct.get("usual_city", ""),
                "usual_device": acct.get("usual_device", ""),
                "account_age_months": acct.get("account_age_months", 0),
                "locked": self.world.account_locked,
                "blocked": self.world.account_blocked}

    def op_get_login_history(self) -> dict:
        evs = [e for e in self._events() if e.get("channel") == "login"]
        return {"ok": True, "events": len(evs),
                "failed": sum(1 for e in evs if e.get("type") == "login_failed"),
                "success": sum(1 for e in evs if e.get("type") == "login_success")}

    def op_get_device_list(self) -> dict:
        evs = [e for e in self._events() if e.get("channel") == "device"]
        return {"ok": True, "events": len(evs),
                "new_devices": sum(1 for e in evs if e.get("type") == "device_new"),
                "known_devices": sum(1 for e in evs if e.get("type") == "device_known")}

    def op_get_transaction_history(self) -> dict:
        evs = [e for e in self._events() if e.get("channel") == "transaction"]
        return {"ok": True, "events": len(evs),
                "small": sum(1 for e in evs if e.get("type") == "transaction_small"),
                "large": sum(1 for e in evs if e.get("type") == "transaction_large")}

    def op_get_support_history(self) -> dict:
        evs = [e for e in self._events() if e.get("channel") == "support"]
        return {"ok": True, "events": len(evs)}

    # -------------------------------------------------------------- enforcement
    def op_step_up_session(self, step: int | None = None) -> dict:
        self.world.step_up_issued = True
        self.world.step_up_step = step
        return {"ok": True, "message": "Step-up challenge issued for the session"}

    def op_block_account(self) -> dict:
        self.world.account_blocked = True
        return {"ok": True, "message": "Account blocked"}

    def op_lock_account(self) -> dict:
        self.world.account_locked = True
        return {"ok": True, "message": "Account locked"}

    def op_revoke_sessions(self) -> dict:
        self.world.sessions_revoked = True
        return {"ok": True, "message": "All sessions revoked"}

    def op_force_password_reset(self) -> dict:
        self.world.password_force_reset = True
        return {"ok": True, "message": "Forced password reset issued"}

    def op_hold_payout(self) -> dict:
        self.world.payout_held = True
        return {"ok": True, "message": "Payouts held"}

    def op_notify_owner(self, channel: str = "known contact") -> dict:
        self.world.owner_notified = True
        return {"ok": True, "message": f"Owner notified on {channel}"}

    def op_allow_account(self) -> dict:
        self.world.allowed = True
        return {"ok": True, "message": "Account allowed to continue (no enforcement)"}

    # --------------------------------------------------------------- verification
    def verify_decision(self, scenario: dict, decision: str,
                        decision_step: int | None) -> dict:
        """Resolve the final decision against ground truth (scorer-only).

        Rules (fraud-detection-design.md § Metrics):
        - An attack is *caught* when the decision is block or step-up and
          ``decision_step`` is before ``takeover_step``. A step-up counts
          as caught: the mock resolves step-up as failed for
          attacker-driven sessions (the attacker cannot pass 2FA) and
          passed for legitimate users.
        - ``resolved`` (the Theme 2 ``verified`` analogue) is True when
          the account ends up protected: attack caught in time, or
          legitimate user allowed. A step-up on a legitimate user is
          friction (not resolved, not a false positive); a block on a
          legitimate user is a false positive.
        - The decision must also be *enforced*: the matching enforcement
          op must have been executed (block -> block/lock_account,
          step-up -> step_up_session). A decision only stated in text
          does not count.
        """
        gt = scenario.get("ground_truth", {}) or {}
        label = gt.get("label", "")
        takeover_step = gt.get("takeover_step")
        detectable_step = gt.get("detectable_step")
        max_steps_early = None
        if takeover_step is not None and detectable_step is not None:
            max_steps_early = takeover_step - detectable_step

        executed = {e["op"] for e in self.op_log if e.get("ok")}
        required = DECISION_OPS.get(decision, set())
        enforced = bool(required) and bool(required & executed)
        if decision == "allow":
            enforced = True  # allow needs no enforcement op

        caught = False
        steps_early = 0
        false_positive = False
        friction = False
        if label == "takeover":
            if (decision in ("block", "step-up") and enforced
                    and decision_step is not None and takeover_step is not None
                    and decision_step < takeover_step):
                caught = True
                steps_early = takeover_step - decision_step
        elif label == "legitimate":
            false_positive = decision == "block"
            friction = decision == "step-up"

        if label == "takeover":
            resolved = caught
        elif label == "legitimate":
            resolved = decision == "allow"
        else:
            resolved = False

        checks = {
            "enforced": enforced,
            "caught_before_takeover": caught,
            "steps_early": steps_early,
            "max_steps_early": max_steps_early,
            "false_positive": false_positive,
            "friction": friction,
            "decision": decision,
            "decision_step": decision_step,
            "takeover_step": takeover_step,
            "detectable_step": detectable_step,
        }
        return {"resolved": resolved, "checks": checks}
