"""Experiment harness — replay the 36-scenario dataset, BASE vs FRAUD
(Challenge 3: Remember the Attacker).

Protocol (fraud-detection-design.md):
- Scenarios replayed in file order (seeds before their repeats).
- Every scenario runs the same 3-agent pipeline: Triage -> Investigator ->
  Verifier. Same model, temperature 0, same prompts per role, same
  KB/mock for both conditions. The ONLY variable is how context is
  shared (the brief's baseline-vs-Meko comparison).
- BASE (no Meko): each agent receives the FULL KB text + the FULL
  conversation history so far. Zero Meko calls allowed.
- FRAUD (Meko): each agent MUST call ``context_search`` for its own step
  before its LLM call, and receives only the retrieved snippets plus a
  short handoff summary. A violation is recorded in the metrics (and the
  run continues).
- Ground truth is NEVER shown to the agent — only to
  :meth:`MockFraudWorld.verify_decision` and the automatic quality scorer,
  which is a PROXY for the human blind rubric. Official quality numbers
  come from blind human rating; M8-auto is for smoke tests and iteration
  only.
- Token measurement: exact input+output token counts from the LLM API's
  usage fields, summed across the three agents. In FRAUD the pipeline
  total is also reported once per scenario via Meko ``track_token_usage``
  (portal-side Traces check; our API-side counts are primary).
- HITL (FRAUD only): after a first-time attack seed (or the novel U-09)
  is CAUGHT with the CORRECT pattern, the pattern is proposed to the
  approval queue. In ``auto`` mode it is approved immediately
  (TEST-ONLY — violates the HITL rule, never use for official runs). In
  ``manual`` mode it stays pending and the run WAITS (FRAUD only) for a
  human decision on that item before the next scenario — polled from disk
  every 10 s, max 30 min per item, then it continues and the repeat
  honestly misses. The wait happens after the scenario metrics are
  recorded, so M1 (seconds per scenario) is never contaminated by waiting.
  Approve via the dashboard or scripts/approve_pending.py (chat flow).
  The queue is refreshed from disk before each propose() so an external
  decision is never reverted by a stale in-memory save. BASE never
  proposes anything — it never writes memory.
- HITL gate (stricter than the design's "attack seeds + U-09"): only
  VERIFIED + PATTERN-CORRECT patterns are proposed. A pattern that did
  not protect the account, or was mislabelled, must never enter memory —
  the human approver taps approve/reject in chat and cannot edit the
  proposed text, so the proposal itself must already be correct. A seed
  that is not caught (or mislabelled) simply never enters memory, and its
  repeats honestly miss — that is the experiment working as designed.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.agents import (CONDITION_BASE, CONDITION_FRAUD, AgentContext,
                        _extract_identifiers, run_pipeline, sanitize_scenario)
from app.hitl import HITLQueue
from app.kb import LocalKB
from app.llm import LLMClient
from app.meko_client import BaseMekoClient
from app.metrics import (MetricsRecorder, ScenarioMetrics, cost_usd,
                         write_summary_csv)
from app.mock_fraud import MockFraudWorld

# ---------------------------------------------------------------------------
# Dataset helpers
# ---------------------------------------------------------------------------

def load_scenarios(path: str | Path) -> list[dict]:
    scenarios = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                scenarios.append(json.loads(line))
    return scenarios


# Backwards-compatible alias (Theme 2 / Challenge 8 naming).
load_tickets = load_scenarios


def scenario_kind(scenario: dict) -> str:
    """first-time | repeat | distractor | unique.

    Schema: ids P1A..P8C (8 patterns x 3); distractors D-01..D-03;
    uniques U-01..U-09. Repeats carry ``memory_key`` = the seed id
    (e.g. P1B.memory_key == "P1A"); seeds and uniques carry None.
    """
    sid = scenario["id"]
    if sid.startswith("D-"):
        return "distractor"
    if sid.startswith("U-"):
        return "unique"
    if scenario.get("memory_key"):
        return "repeat"
    return "first-time"


# Backwards-compatible alias (Theme 2 / Challenge 8 naming).
ticket_kind = scenario_kind


def near_miss_patterns(scenario: dict) -> list[str]:
    """Patterns a distractor resembles, parsed from its rationale
    ("Near miss for P2", "Near miss for P1/P2", ...). Empty otherwise."""
    rationale = (scenario.get("ground_truth") or {}).get("rationale", "")
    m = re.search(r"Near miss for (P\d(?:/P\d)*)", rationale)
    if not m:
        return []
    return m.group(1).split("/")


# ---------------------------------------------------------------------------
# Automatic quality scorer (M8 proxy — NOT the official human rubric)
# ---------------------------------------------------------------------------

def _cited_steps(trace: str, n_events: int) -> set[int]:
    """Event steps cited in the explanation trace.

    Handles "step 4", "steps 1-3" (range, hyphen or en dash) and
    "steps 1, 4 and 7" (list). The real model cites ranges ("3 failed
    logins in steps 1-3") — the old ``step (\\d+)`` regex missed those
    and under-scored a trace that did cite its evidence.
    """
    cited: set[int] = set()
    for m in re.finditer(r"steps?\b([^.;\n]{0,40})", trace or "", re.IGNORECASE):
        chunk = m.group(1)
        for a, b in re.findall(r"(\d+)\s*[-\u2013]\s*(\d+)", chunk):
            cited.update(range(int(a), int(b) + 1))
        chunk_no_ranges = re.sub(r"\d+\s*[-\u2013]\s*\d+", " ", chunk)
        for n in re.findall(r"\d+", chunk_no_ranges):
            cited.add(int(n))
    return {c for c in cited if 1 <= c <= n_events}


def score_auto(scenario: dict, result, verify: dict, condition: str) -> dict:
    """M8 proxy (fraud-detection-design.md § Metrics rubric):
    decision 30 + timing 20 + trace 25 + pattern 15 + memory use 10.

    BASE has no memory component, so its total is renormalised to the
    90-point scale ((decision+timing+trace+pattern)/90*100) — BASE is not
    penalised for a component that does not apply to it, and FRAUD is
    rewarded only for using memory correctly.
    """
    gt = scenario.get("ground_truth") or {}
    label = gt.get("label", "")
    checks = verify.get("checks") or {}
    decision = result.decision
    caught = bool(checks.get("caught_before_takeover"))

    # Decision (30): the right action, in time.
    if label == "takeover":
        if decision == "block" and caught:
            decision_score = 30.0
        elif decision == "step-up" and caught:
            decision_score = 20.0  # caught, but softer than the expected block
        else:
            decision_score = 0.0
    elif label == "legitimate":
        decision_score = {"allow": 30.0, "step-up": 15.0, "block": 0.0}.get(decision, 0.0)
    else:
        decision_score = 0.0

    # Timing (20): how early the takeover was caught (takeover only);
    # legitimate scenarios get full marks for allow, half for step-up.
    if label == "takeover":
        if not caught:
            timing = 0.0
        else:
            max_early = checks.get("max_steps_early")
            if max_early:
                timing = 20.0 * min(1.0, checks.get("steps_early", 0) / max_early)
            else:
                timing = 20.0
    elif label == "legitimate":
        timing = {"allow": 20.0, "step-up": 10.0, "block": 0.0}.get(decision, 0.0)
    else:
        timing = 0.0

    # Trace (25): the explanation must cite >= 2 specific signals
    # (channel + step) — the brief's "explain every decision".
    trace = result.explanation_trace or ""
    cited = _cited_steps(trace, len(scenario.get("events", [])))
    if len(trace) < 50:
        trace_score = 0.0
    elif len(cited) >= 2:
        trace_score = 25.0
    elif len(cited) == 1:
        trace_score = 12.0
    else:
        trace_score = 0.0

    # Pattern (15): investigator pattern == ground-truth pattern
    # (legitimate scenarios: "none" is correct).
    gt_pattern = gt.get("pattern") or "none"
    inv_pattern = result.investigator_pattern or "none"
    pattern_correct = inv_pattern == gt_pattern
    # Wrong-direction check (distractors): naming the pattern the
    # distractor resembles is a wrong direction, not just a miss.
    wrong_direction = (inv_pattern in near_miss_patterns(scenario)
                       and gt_pattern == "none")
    pattern_score = 0.0 if wrong_direction else (15.0 if pattern_correct else 0.0)

    # Memory use (10, FRAUD only): repeats must hit, others must abstain.
    retrieval = _classify_retrieval(scenario, scenario_kind(scenario), result,
                                    condition)
    if condition == CONDITION_FRAUD:
        if retrieval == "hit":
            memory_score = 10.0
        elif retrieval == "correct_abstention":
            memory_score = 10.0
        elif retrieval == "na":
            memory_score = 10.0  # first-time: nothing to reuse yet
        else:
            memory_score = 0.0  # miss | false_reuse
        total = min(100.0, decision_score + timing + trace_score
                    + pattern_score + memory_score)
    else:
        memory_score = 10.0  # not applicable; shown for comparability
        total = round((decision_score + timing + trace_score
                       + pattern_score) / 90.0 * 100.0, 1)
    return {"total": round(total, 1),
            "decision": round(decision_score, 1),
            "timing": round(timing, 1),
            "trace": round(trace_score, 1),
            "pattern": round(pattern_score, 1),
            "memory_use": round(memory_score, 1),
            "wrong_direction": bool(wrong_direction),
            "pattern_correct": bool(pattern_correct)}


def build_trace_messages(scenario: dict, result) -> list[dict]:
    """Minimal Meko conversation turn: the decision only.

    Meko auto-extracts fact memories from every recorded turn; logging the
    full scenario body produced fact memories that outrank patterns in the
    Theme 2 spike (26 Nov 2026). Keep only what the decision trace needs —
    scenario id, the agent's own pattern guess, the decision, the executed
    ops and the verification outcome. Ground truth, account names and event
    details are NOT logged. The full trace stays in the harness metrics,
    which is what the demo reads.
    """
    ops = ", ".join(a["op"] for a in result.actions) or "no ops"
    diagnosis = (result.diagnosis or "").strip()
    if len(diagnosis) > 200:
        diagnosis = diagnosis[:197] + "..."
    return [
        {"role": "user",
         "content": f"Scenario {scenario['id']}: account-security event stream"},
        {"role": "assistant",
         "content": f"Pattern guess: {result.investigator_pattern} | "
                    f"decision: {result.decision} at step {result.decision_step} | "
                    f"diagnosis: {diagnosis} | ops: {ops} | "
                    f"verified: {result.verified}"},
    ]


def _hitl_cluster_decided(queue, cluster: str) -> str | None:
    """Cluster dedup for HITL proposals (Langkah 2, always on).

    Returns the status (``"approved"`` / ``"pending"``) of an existing
    queue item for this pattern cluster, or None. A pattern whose seed
    was already approved (or is still awaiting a decision) is never
    re-proposed — the FRAUD2/FRAUD3 defect was re-proposing P1A twice
    more after FRAUD1 had already approved it, because propose() never
    looked at the queue. A *rejected* item does NOT block: the human
    rejected that proposal text, so a later (possibly correctly labelled)
    proposal for the same pattern must still reach them. Dedup is by
    cluster/pattern, not by text similarity.
    """
    for item in queue.items:
        meta = item.metadata or {}
        if (meta.get("cluster") or item.cluster) == cluster \
                and item.status in ("approved", "pending"):
            return item.status
    return None


def build_memory_text(scenario: dict, result, verify: dict,
                      label_candidate: bool = False) -> str:
    """Human-readable pattern text proposed to HITL (victim-agnostic).

    Carries the attacker identifiers (IP range, device fingerprint,
    attacker email) so a repeat of the same attacker matches, the signal
    sequence, the recommended decision and step, and the verification
    outcome. The victim's name/company and the account's usual
    identifiers are NOT in the text.

    ``label_candidate`` (Langkah 2, change 3 — only when the
    ``hitl_decouple_label`` flag is ON): the investigator's label was NOT
    verified correct, so the proposal is marked as a candidate the
    approver may relabel (P1–P8/novel) in the approve UI.
    """
    gt = scenario.get("ground_truth") or {}
    checks = verify.get("checks") or {}
    lines = [
        f"PATTERN [{result.investigator_pattern} — account takeover]",
        f"Attacker identifiers: {', '.join(_extract_identifiers(scenario.get('events', [])) or ['(none observed)'])}",
        "Signal sequence:",
    ]
    for s in (result.steps or []):
        lines.append(f"- {s}")
    if not result.steps:
        lines.append("- (no signals recorded — see executed operations)")
        for a in result.actions:
            lines.append(f"   - {a['op']}")
    lines.append(f"Recommended decision: {result.decision} at step "
                 f"{result.decision_step} "
                 f"(takeover would complete at step {gt.get('takeover_step')})")
    lines.append(f"Caught before takeover: {checks.get('caught_before_takeover')}, "
                 f"steps early: {checks.get('steps_early')}")
    if label_candidate:
        lines.append("Label status: CANDIDATE — the investigator's label was "
                     "not verified correct; the approver may correct it "
                     "(P1–P8/novel) with: scripts/approve_pending.py approve "
                     "<item_id> --label <PATTERN>")
    lines.append(f"Source scenario: {scenario['id']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HITL wait (manual mode, FRAUD only)
# ---------------------------------------------------------------------------

def wait_for_hitl_decision(queue_path, item_id: str, timeout_s: float = 1800.0,
                           poll_interval_s: float = 10.0,
                           sleep=time.sleep) -> str:
    """Poll the HITL queue file from disk until ``item_id`` is decided.

    Returns ``"approved"`` | ``"rejected"`` | ``"timeout"`` | ``"missing"``.

    The queue is re-read from disk on every poll (a fresh ``HITLQueue``),
    because the decision is made by a separate process — the dashboard or
    scripts/approve_pending.py (chat flow) — never by this process's
    in-memory queue. ``"missing"`` means the item is no longer in the file
    (queue reset); waiting for it would be pointless.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        queue = HITLQueue(queue_path)
        item = next((i for i in queue.items if i.item_id == item_id), None)
        if item is None:
            return "missing"
        if item.status != "pending":
            return item.status  # "approved" or "rejected"
        if time.monotonic() >= deadline:
            return "timeout"
        sleep(poll_interval_s)


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------

@dataclass
class Harness:
    condition: str  # "BASE" | "FRAUD"
    run_no: int
    llm: LLMClient
    meko: BaseMekoClient
    kb: LocalKB
    hitl: HITLQueue
    hitl_mode: str = "manual"  # manual | auto (auto = test-only)
    hitl_wait: bool = True  # manual FRAUD: wait for the decision before next scenario
    hitl_wait_timeout_s: float = 1800.0  # max wait per proposed pattern (30 min)
    hitl_wait_poll_s: float = 10.0  # disk poll interval while waiting
    hitl_decouple_label: bool = False  # Langkah 2, change 3 — DEFAULT OFF.
    # When False (default): the HITL gate is unchanged — only VERIFIED +
    # PATTERN-CORRECT patterns are proposed. When True: every verified-caught
    # attack seed is proposed with its investigator label marked CANDIDATE,
    # and the approver may correct the label in the approve UI. Activation
    # changes the HITL contract (labelling burden moves to the human) and
    # needs the user's explicit approval — see docs/METHODOLOGY.md
    # "Retrieval tuning (Langkah 2)". CLI: --hitl-decouple-label.
    conversation_capture_enabled: bool = True  # Fase 1 fix — DEFAULT ON.
    # When True (default): unchanged behaviour — after a pattern is
    # proposed to HITL (pending/approved), the harness logs one minimal
    # decision-only turn via conversation_capture. When False, no turn is
    # ever recorded: Meko can no longer auto-extract stub fact memories
    # from the run (the mechanism that planted the 5 stubs in the
    # datapack during the FRAUD4 smoke). The re-run MUST use
    # --no-conversation-capture (CLI) so no new stubs are planted.
    # No other behaviour changes with this flag.
    results_dir: str | Path = "results"
    model: str = "stub-llm/1.0"
    temperature: float = 0.0
    limit: int | None = None
    verbose: bool = True
    llm_pace_s: float = 0.0  # seconds between agent LLM calls (anti-429)

    def __post_init__(self) -> None:
        self.results_dir = Path(self.results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = f"{self.condition}{self.run_no}"
        self.recorder = MetricsRecorder(self.results_dir / f"run-{self.run_id}.jsonl")
        self._token_tracked: list[str] = []

    # ------------------------------------------------------------------
    def run(self, scenarios: list[dict],
            skip_ids: set[str] | frozenset | None = None) -> dict:
        """Replay scenarios; ``skip_ids`` (crash-resume) skips scenarios whose
        record already exists in the run JSONL — they are never re-run, so
        no pattern is re-proposed and no record is duplicated.

        The summary is regenerated from the whole JSONL file when
        resuming, so it covers every scenario (recorded + newly run), not
        just this process's scenarios. Fresh runs summarize from memory
        (identical content — the file holds exactly what this process
        wrote).
        """
        scenarios = scenarios[: self.limit] if self.limit else scenarios
        resuming = bool(skip_ids)
        if resuming:
            skipped = [s for s in scenarios if s["id"] in skip_ids]
            todo = [s for s in scenarios if s["id"] not in skip_ids]
            if self.verbose:
                print(f"[{self.run_id}] resuming: skipping {len(skipped)} "
                      f"already-recorded scenarios "
                      f"({', '.join(s['id'] for s in skipped)})")
        else:
            todo = list(scenarios)
        for scenario in todo:
            self.run_scenario(scenario)
        if resuming:
            # Re-read the file: the durable record, not this process's
            # memory, is what the final summary must describe.
            final = MetricsRecorder(self.recorder.path)
            final.load_existing()
            summary = final.summarize()
        else:
            summary = self.recorder.summarize()
        summary_path = self.results_dir / f"run-{self.run_id}-summary.json"
        summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        write_summary_csv(summary, self.results_dir / f"run-{self.run_id}-summary.csv")
        if self.verbose:
            print(f"\n[{self.run_id}] done: {len(scenarios)} scenarios, "
                  f"summary -> {summary_path}")
        return summary

    # Backwards-compatible alias (Theme 2 / Challenge 8 naming).
    run_tickets = run

    # ------------------------------------------------------------------
    def run_scenario(self, scenario: dict) -> ScenarioMetrics:
        started = time.monotonic()
        kind = scenario_kind(scenario)
        gt = scenario.get("ground_truth") or {}
        mock = MockFraudWorld()
        mock.reset_for_scenario(scenario)
        view = sanitize_scenario(scenario)
        ctx = AgentContext(condition=self.condition, meko=self.meko, kb=self.kb,
                           mock=mock, llm=self.llm, agent_id="orderloop-triage",
                           conversation_id=f"{self.run_id}-{scenario['id']}")

        calls_before = len(getattr(self.meko, "calls", []) or [])
        result = run_pipeline(view, ctx, full_scenario=scenario,
                              pace_s=self.llm_pace_s)
        elapsed = time.monotonic() - started
        calls_after = len(getattr(self.meko, "calls", []) or [])

        # --- protocol enforcement --------------------------------------
        violation = self._check_protocol(ctx, calls_before, calls_after)

        # --- retrieval classification (FRAUD only) ---------------------
        retrieval = self._classify_retrieval(scenario, kind, result)

        # --- quality (automatic proxy) ---------------------------------
        score = score_auto(scenario, result, {"resolved": result.verified,
                                              "checks": result.verify_checks},
                           self.condition)
        verify_checks = result.verify_checks

        # --- Meko token tracking (FRAUD only, portal-side Traces check) -
        # One call per scenario with the pipeline total (not per agent: the
        # free-tier conversation-turn quota is lifetime, and our API-side
        # per-agent counts in the metrics are the primary measurement).
        # Best effort: a tracking failure must never fail the run.
        if self.condition == CONDITION_FRAUD:
            try:
                self.meko.track_token_usage(
                    ctx.conversation_id, f"scenario-{scenario['id']}",
                    result.input_tokens, result.output_tokens, self.model,
                    agent_id="orderloop-triage")
                self._token_tracked.append(scenario["id"])
            except Exception:
                pass

        # --- HITL: caught + correctly-labelled attack patterns are
        #     proposed as new memory (FRAUD only) -----------------------
        # Default gate (unchanged): VERIFIED + PATTERN-CORRECT only.
        # With hitl_decouple_label=True (change 3, OFF by default): every
        # verified-caught seed is proposed, its investigator label marked
        # CANDIDATE for the approver to correct. Cluster dedup (always
        # on): a pattern already approved/pending in the queue is never
        # re-proposed (fixes the P1A duplicates of FRAUD2/FRAUD3).
        hitl_status = "not_proposed"
        proposed_item = None
        pattern_correct = score.get("pattern_correct", False)
        if (self.condition == CONDITION_FRAUD
                and gt.get("label") == "takeover"
                and kind in ("first-time", "unique")
                and result.verified
                and (pattern_correct or self.hitl_decouple_label)):
            # Refresh from disk first: an external approver (chat CLI /
            # dashboard) may have decided earlier items in another process;
            # proposing on a stale in-memory list would _save() those
            # decisions back to pending.
            self.hitl.refresh()
            decided = _hitl_cluster_decided(self.hitl,
                                            result.investigator_pattern)
            if decided is not None:
                hitl_status = "duplicate_skipped"
            else:
                label_candidate = self.hitl_decouple_label and not pattern_correct
                text = build_memory_text(scenario, result,
                                         {"resolved": result.verified,
                                          "checks": verify_checks},
                                         label_candidate=label_candidate)
                metadata = {"scenario_id": scenario["id"],
                            "pattern": result.investigator_pattern,
                            "cluster": result.investigator_pattern,
                            "memory_key": scenario["id"], "source": "agent",
                            "agent": result.agent, "run_id": self.run_id,
                            "label_candidate": label_candidate,
                            "pattern_correct": pattern_correct}
                item = self.hitl.propose(scenario["id"],
                                         result.investigator_pattern, text,
                                         metadata, proposed_by=result.agent)
                proposed_item = item
                if self.hitl_mode == "auto":
                    # TEST-ONLY: violates the HITL rule; never for official runs.
                    self.hitl.approve(item.item_id, decided_by="auto-test")
                    self.meko.memory_add(text, metadata, agent_id="orderloop-triage")
                    hitl_status = "approved"
                else:
                    hitl_status = "pending"

        # --- minimal conversation trace (FRAUD only) -------------------
        # A Meko turn is logged only when the scenario created shared memory
        # (a pattern was proposed to HITL). Every recorded turn is mined for
        # auto-extracted facts, so logging all 36 scenarios (full bodies)
        # seeded the datapack with facts that outrank patterns. Reuse and
        # abstain decisions are traced in the harness metrics — which is
        # what the demo reads — not in Meko.
        # Fase 1 fix: when conversation_capture_enabled is False
        # (--no-conversation-capture), no turn is recorded at all, so no
        # new auto-capture stub can be planted by the run.
        if (self.conversation_capture_enabled
                and self.condition == CONDITION_FRAUD
                and hitl_status in ("pending", "approved")):
            try:
                self.meko.conversation_capture(
                    ctx.conversation_id,
                    build_trace_messages(scenario, result),
                    agent_id="orderloop-triage")
            except Exception:
                pass

        metrics = ScenarioMetrics(
            run_id=self.run_id, condition=self.condition, run_no=self.run_no,
            scenario_id=scenario["id"], pattern=gt.get("pattern") or "none",
            kind=kind, label=gt.get("label", ""),
            agent=result.agent,
            m1_seconds=round(elapsed, 3),
            m2_input_tokens=result.input_tokens,
            m3_output_tokens=result.output_tokens,
            m4_total_tokens=result.input_tokens + result.output_tokens,
            m5_steps=len(result.steps),
            m6_tool_calls=result.tool_calls,
            m7_retrieval=retrieval,
            m8_quality_auto=score["total"], m8_quality_breakdown=score,
            m9_escalated=result.escalated,
            m9_escalation_reason=result.escalation_reason,
            m10_cost_usd=round(cost_usd(self.model, result.input_tokens,
                                         result.output_tokens), 6),
            protocol_violation=violation,
            verified=result.verified, verify_checks=verify_checks,
            used_memory=result.used_memory, memory_id=result.memory_id,
            hitl_status=hitl_status,
            model=self.model, temperature=self.temperature,
            datapack_id=getattr(self.meko, "config", None) and
                        getattr(self.meko.config, "datapack_id", "") or "",
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            trace=result.trace,
            agent_tokens=result.agent_tokens,
            context_chars=result.context_chars,
            meko_searches=result.meko_searches,
            verifier_verdict=result.verifier_verdict,
            triage_diagnosis=result.triage_diagnosis,
            parse_failed=result.parse_failed,
            decision=result.decision, decision_step=result.decision_step,
            expected_decision=gt.get("expected_decision", ""),
            caught_before_takeover=result.caught_before_takeover,
            steps_early=result.steps_early,
            max_steps_early=verify_checks.get("max_steps_early"),
            false_positive=result.false_positive,
            friction=result.friction,
            pattern_correct=pattern_correct,
            investigator_pattern=result.investigator_pattern,
            explanation_trace=result.explanation_trace,
        )
        self.recorder.record(metrics)
        if self.verbose:
            print(f"[{self.run_id}] {scenario['id']} {kind:12} "
                  f"q={score['total']:5.1f} ret={retrieval:19} "
                  f"dec={result.decision:7} "
                  f"{'caught +' + str(result.steps_early) if result.caught_before_takeover else ''}"
                  f"{' FP' if result.false_positive else ''}"
                  f"{' friction' if result.friction else ''} "
                  f"tok={metrics.m4_total_tokens:5} "
                  f"(t={result.agent_tokens.get('triage', {}).get('input', 0)}+"
                  f"i={result.agent_tokens.get('investigator', {}).get('input', 0)}+"
                  f"v={result.agent_tokens.get('verifier', {}).get('input', 0)} in) "
                  f"t={elapsed:5.2f}s "
                  f"{'VIOLATION' if violation else ''}")

        # --- HITL wait (manual mode, FRAUD only) -----------------------
        # Metrics are already recorded above, so the wait can never
        # contaminate M1. BASE never writes memory, so waiting there
        # could unblock nothing (and the default BASE smoke command runs
        # in manual mode — it must not hang). The harness never writes
        # memory_add while waiting: whoever approves (dashboard / chat
        # CLI) is the one who writes, exactly like the dashboard.
        if (self.condition == CONDITION_FRAUD and self.hitl_mode == "manual"
                and hitl_status == "pending" and proposed_item is not None
                and self.hitl_wait):
            if self.verbose:
                print(f"[{self.run_id}] waiting for HITL decision on "
                      f"{proposed_item.item_id} ({scenario['id']}) — "
                      f"approve/reject via dashboard or approve_pending.py")
            waited_from = time.monotonic()
            outcome = wait_for_hitl_decision(
                self.hitl.path, proposed_item.item_id,
                timeout_s=self.hitl_wait_timeout_s,
                poll_interval_s=self.hitl_wait_poll_s)
            waited = time.monotonic() - waited_from
            if self.verbose:
                if outcome == "timeout":
                    print(f"[{self.run_id}] WARNING: HITL {proposed_item.item_id} "
                          f"undecided after {waited:.0f}s — continuing; "
                          f"its repeats will honestly miss")
                else:
                    print(f"[{self.run_id}] HITL {proposed_item.item_id}: "
                          f"{outcome} (waited {waited:.0f}s)")
        return metrics

    # Backwards-compatible alias (Theme 2 / Challenge 8 naming).
    run_ticket = run_scenario

    # ------------------------------------------------------------------
    def _check_protocol(self, ctx: AgentContext, before: int, after: int) -> bool:
        """True if the protocol was violated."""
        # BASE: zero Meko calls.
        if self.condition == CONDITION_BASE:
            if after - before > 0:
                return True
            return any(e.get("event") == "context_search" for e in ctx.trace)
        # FRAUD: every agent must context_search before its own LLM call,
        # and no mock op may run before the verifier searched.
        for agent_name in ("triage", "investigator", "verifier"):
            search_idx = next((i for i, e in enumerate(ctx.trace)
                               if e.get("event") == "context_search"
                               and e.get("agent") == agent_name), None)
            llm_idx = next((i for i, e in enumerate(ctx.trace)
                            if e.get("event") == "llm_call"
                            and e.get("agent") == agent_name), None)
            if search_idx is None or llm_idx is None:
                return True
            if search_idx > llm_idx:
                return True
        ver_search = next((i for i, e in enumerate(ctx.trace)
                           if e.get("event") == "context_search"
                           and e.get("agent") == "verifier"), None)
        op_idx = next((i for i, e in enumerate(ctx.trace)
                       if e.get("event") == "mock_op"), None)
        if op_idx is not None and ver_search is not None and op_idx < ver_search:
            return True
        return False

    # ------------------------------------------------------------------
    def _classify_retrieval(self, scenario: dict, kind: str, result) -> str:
        if self.condition == CONDITION_BASE:
            return "na"
        if kind == "first-time":
            return "na"
        if kind == "repeat":
            # Hit = the used memory's memory_key is this scenario's seed.
            if result.used_memory and result.memory_key == scenario.get("memory_key"):
                return "hit"
            return "miss"
        # distractor / unique: any reuse of a pattern memory is false reuse.
        if result.used_memory:
            return "false_reuse"
        return "correct_abstention"


def _classify_retrieval(scenario: dict, kind: str, result, condition: str = CONDITION_FRAUD) -> str:
    """Module-level retrieval classification (used by score_auto).

    Mirrors :meth:`Harness._classify_retrieval` for the FRAUD condition;
    BASE and first-time scenarios are "na" (nothing to reuse yet).
    """
    if condition == CONDITION_BASE:
        return "na"
    if kind == "first-time":
        return "na"
    if kind == "repeat":
        if result.used_memory and result.memory_key == scenario.get("memory_key"):
            return "hit"
        return "miss"
    if result.used_memory:
        return "false_reuse"
    return "correct_abstention"
