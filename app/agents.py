"""OrderLoop Fraud Memory — 3-agent pipeline (Challenge 3: Remember the Attacker).

Three agents share context through one of two modes (the single variable
of the experiment):

- :class:`TriageAgent` (``orderloop-triage``) — first contact: ingests the
  event stream in order and emits per-event risk signals, each tagged
  with its channel (login / device / transaction / support).
- :class:`InvestigatorAgent` (``orderloop-investigator``) — correlates
  signals across channels, retrieves similar past attacker patterns
  from Meko, names the pattern (or states that none matches), and
  recommends a decision (allow / step-up / block) and the event step at
  which to act.
- :class:`VerifierAgent` (``orderloop-verifier``) — makes the final
  decision against the mock world, enforces it with the mock operations,
  and writes the explanation trace citing the signals and the memories
  retrieved. This is the auditability step the brief demands ("explain
  every decision").

Modes (``AgentContext.condition``):

- ``"BASE"`` — baseline WITHOUT Meko: each agent receives the FULL
  knowledge-base text (all 12 playbook articles) + the FULL conversation
  history so far (every prior agent's output verbatim), the way naive
  multi-agent systems pass context. Zero Meko calls; the harness
  enforces it.
- ``"FRAUD"`` — WITH Meko: each agent performs ``context_search`` for
  its own step and receives only the retrieved snippets (top-k). Patterns
  enter memory only after human HITL approval (same rule as Theme 2 /
  Challenge 8).

Control flow is deterministic code; the LLM only produces structured
JSON. The agent never sees ground truth: :func:`sanitize_scenario`
strips ``ground_truth`` and ``memory_key`` before anything is shown to
the agent or the LLM. The full scenario (with ground truth) is only
passed to :meth:`MockFraudWorld.verify_decision` by the pipeline —
never into a prompt.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from app.kb import LocalKB
from app.llm import LLMClient
from app.meko_client import BaseMekoClient
from app.mock_fraud import MockFraudWorld

CONDITION_BASE = "BASE"
CONDITION_FRAUD = "FRAUD"

PATTERNS = ["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "novel", "none"]
DECISIONS = ["allow", "step-up", "block"]

SYSTEM_PROMPT_TRIAGE = """You are the triage agent for OrderLoop's account-security team. You \
receive one merchant account's event stream (logins, devices, transactions, \
password resets, support contacts) in chronological order. Your job is to \
extract per-event risk signals, each tagged with its channel, and judge the \
overall risk level.

Rules:
- Correlate at least two channels before calling anything high risk. A \
single failed login or a single new device is not an attack.
- A burst of failed logins followed by a success from the same IP range IS \
a signal. A password, email, phone or payout change from a new session is a \
strong signal. A test transaction followed by a large order is a signal.
- 2FA passed on a known device is exonerating. A known device, usual \
location and usual behaviour are exonerating.
- Never invent events, identifiers, or timestamps. Cite step numbers.
- Answer with a single JSON object only, no other text:
{"signals": [{"step": 1, "channel": "login", "signal": "...", \
"severity": "low|medium|high"}], "risk_level": "low|medium|high", \
"pattern_guess": "P1|P2|P3|P4|P5|P6|P7|P8|novel|none", "confidence": 0.0-1.0, \
"summary": "..."}"""

SYSTEM_PROMPT_INVESTIGATOR = """You are the investigator for OrderLoop's account-security team. Triage \
has extracted risk signals from an account's event stream. Your job is to \
correlate the signals across channels, check them against past attacker \
patterns from shared memory (shown in the retrieved context), and name the \
pattern — or state that no known pattern matches.

Rules:
- If a retrieved memory matches (same attacker identifiers — IP range, \
device fingerprint, email or phone), say which memory you used and act \
EARLY: the point is to catch the takeover BEFORE it completes. Repeats \
are detectable earlier than first-time attacks precisely because memory \
holds the attacker identifiers.
- If a memory looks similar but the facts differ (different identifiers, \
different sequence), do NOT use it — say why and judge fresh.
- Recommend a decision and the event step at which to act. A block must \
come before the takeover completes; a step-up is right when the evidence \
is strong but not conclusive; allow when the signals are explained by \
legitimate behaviour (known device, 2FA passed, usual location).
- Never invent events, identifiers, or timestamps. Cite step numbers.
- Answer with a single JSON object only, no other text:
{"pattern": "P1|P2|P3|P4|P5|P6|P7|P8|novel|none", "pattern_confidence": 0.0-1.0, \
"cross_channel_evidence": ["..."], "used_memory": false, "memory_summary": null, \
"recommended_decision": "allow|step-up|block", "decision_step": 1, "reasoning": "..."}"""

SYSTEM_PROMPT_VERIFIER = """You are the verifier for OrderLoop's account-security team. The \
investigator has recommended a decision for an account's event stream. \
Your job is to make the FINAL decision (allow / step-up / block), choose \
the event step to act at, enforce it with the mock operations, and write \
the explanation trace.

Rules:
- Judge the recommendation from the signals and the evidence, not from \
how confident the investigator sounds. If the evidence is thin, downgrade \
block to step-up; if the evidence shows a takeover in progress, do not \
downgrade to allow.
- The explanation trace must cite at least 2 specific signals with channel \
+ step, cite retrieved memory when a repeat exists, and state why the \
alternatives were ruled out.
- Enforce the decision with the mock operations: block_account (or \
lock_account) for block, step_up_session for step-up (args.step = the step \
to act at), allow_account for allow. A decision that is only stated in \
text and never enforced does not count. Operations take no arguments \
except step_up_session (step) and notify_owner (channel) — pass empty \
args {} for the others.
- Never invent events, identifiers, or timestamps.
- Answer with a single JSON object only, no other text:
{"decision": "allow|step-up|block", "decision_step": 1, \
"pattern": "P1|P2|P3|P4|P5|P6|P7|P8|novel|none", \
"explanation_trace": "...", "confidence": 0.0-1.0, \
"actions": [{"op": "...", "args": {...}}]}
Available mock operations (op names): get_account, get_login_history, \
get_device_list, get_transaction_history, get_support_history, \
step_up_session, block_account, lock_account, revoke_sessions, \
force_password_reset, hold_payout, notify_owner, allow_account."""

SYSTEM_PROMPT_MEMORY_SENTENCE = (
    "You have access to shared memory via context_search; search before deciding."
)


def sanitize_scenario(scenario: dict) -> dict:
    """Return the agent-visible view of a scenario (no ground truth)."""
    return {
        "id": scenario["id"],
        "account": scenario["account"],
        "events": scenario["events"],
    }


# Backwards-compatible alias (Theme 2 naming).
sanitize_ticket = sanitize_scenario


def parse_llm_json(text: str) -> dict | None:
    """Extract the first JSON object from LLM output; None on failure."""
    if not text:
        return None
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    return None
    return None


@dataclass
class AgentContext:
    condition: str  # "BASE" | "FRAUD"
    meko: BaseMekoClient
    kb: LocalKB
    mock: MockFraudWorld
    llm: LLMClient
    agent_id: str
    conversation_id: str = ""
    trace: list = field(default_factory=list)
    # Full-history handoff (BASE mode): every prior agent's raw output.
    history: list = field(default_factory=list)
    # Short handoff summaries (FRAUD mode): one line per prior agent.
    handoff: dict = field(default_factory=dict)

    def log(self, event: str, detail: dict | None = None) -> None:
        self.trace.append({"event": event, **(detail or {})})


@dataclass
class AgentResult:
    """Pipeline-level result for one scenario (all three agents ran)."""
    agent: str  # "pipeline"
    diagnosis: str  # investigator's reasoning (drives the quality scorer)
    steps: list  # signals cited (triage signals as text)
    actions: list  # verifier's executed actions [{op, args, ok, message}]
    used_memory: bool
    memory_id: str | None
    memory_cluster: str | None
    confidence: float
    escalated: bool
    escalation_reason: str
    verified: bool
    verify_checks: dict
    final_answer: str  # verifier's explanation trace
    input_tokens: int
    output_tokens: int
    tool_calls: dict
    trace: list
    llm_calls: int
    memory_key: str | None = None
    parse_failed: bool = False
    # Fraud extras
    agent_tokens: dict = field(default_factory=dict)  # per agent {in, out}
    context_chars: dict = field(default_factory=dict)  # per agent context size
    meko_searches: int = 0
    verifier_verdict: str = ""  # confirmed | needs_rework
    verifier_issues: list = field(default_factory=list)
    triage_diagnosis: str = ""
    decision: str = ""  # allow | step-up | block
    decision_step: int | None = None
    pattern: str = ""  # P1..P8 | novel | none
    investigator_pattern: str = ""
    explanation_trace: str = ""
    steps_early: int = 0
    caught_before_takeover: bool = False
    false_positive: bool = False
    friction: bool = False


def _is_pattern_memory(hit: dict) -> bool:
    """True when a memory hit is an agent-stored pattern, not an auto-extracted fact.

    Pattern memories carry metadata.source == "agent" (and a memory_key);
    auto-extracted facts carry empty metadata. A pattern and a fact can
    match the same scenario, and the fact can rank higher — in the Theme 2
    spike (26 Nov 2026) a fact outranked the T-001 fix on T-003 and the
    agent reused the fact instead of the fix.
    """
    meta = hit.get("metadata") or {}
    return meta.get("source") == "agent" or bool(meta.get("memory_key"))


def prefer_pattern_memories(hits: list) -> list:
    """Stable-sort memory hits: agent-stored patterns first, facts after."""
    return sorted(hits, key=lambda h: 0 if _is_pattern_memory(h) else 1)


# Backwards-compatible alias (Theme 2 naming).
prefer_fix_memories = prefer_pattern_memories


def _format_search_results(search: dict) -> str:
    """Render context_search buckets as prompt text for the LLM."""
    buckets = search.get("buckets", {}) if isinstance(search, dict) else {}
    lines = [f"match_quality: {search.get('match_quality', 'unknown')}",
             f"agent_hint: {search.get('agent_hint', '')}"]
    for hit in buckets.get("memory", []) or []:
        meta = hit.get("metadata", {}) or {}
        cluster = meta.get("cluster", "?")
        lines.append(f"MEMORY HIT (cluster {cluster}, id {hit.get('memory_id')}): {hit.get('text', '')}")
    for hit in buckets.get("knowledge_base", []) or []:
        lines.append(f"KB ARTICLE [{hit.get('title', '')}]: {hit.get('excerpt', '')}")
    for hit in buckets.get("conversation", []) or []:
        lines.append(f"PAST CONVERSATION: {hit.get('excerpt', '')}")
    if len(lines) <= 2:
        lines.append("(no relevant memory, knowledge base article, or past conversation found)")
    return "\n".join(lines)


def _execute_actions(actions: list, ctx: AgentContext) -> tuple[list, dict]:
    """Run the LLM plan's mock ops. Returns (executed actions, tool counts)."""
    executed = []
    tool_calls: dict[str, int] = {}
    for action in actions or []:
        op = action.get("op")
        args = action.get("args") or {}
        if not isinstance(op, str):
            continue
        res = ctx.mock.execute(op, args)
        tool_calls[op] = tool_calls.get(op, 0) + 1
        ctx.log("mock_op", {"op": op, "ok": res.get("ok")})
        executed.append({"op": op, "args": args, "ok": bool(res.get("ok")),
                         "message": res.get("message", "")})
    return executed, tool_calls


def _fallback_triage(raw_text: str) -> dict:
    return {"signals": [], "risk_level": "low", "pattern_guess": "none",
            "confidence": 0.2, "summary": raw_text[:300]}


def _fallback_investigator(raw_text: str) -> dict:
    return {"pattern": "none", "pattern_confidence": 0.2,
            "cross_channel_evidence": [], "used_memory": False,
            "memory_summary": None, "recommended_decision": "allow",
            "decision_step": None, "reasoning": raw_text[:300]}


def _fallback_verifier(raw_text: str) -> dict:
    return {"decision": "allow", "decision_step": None, "pattern": "none",
            "explanation_trace": raw_text[:500], "confidence": 0.2,
            "actions": [{"op": "allow_account", "args": {}}]}


def _scenario_header(view: dict) -> str:
    acct = view["account"]
    lines = [
        f"Scenario {view['id']} — account of {acct.get('owner', '')} "
        f"({acct.get('company', '')}, plan {acct.get('plan', '')}, "
        f"{acct.get('country', '')}, usual city {acct.get('usual_city', '')}, "
        f"usual device {acct.get('usual_device', '')}, "
        f"account age {acct.get('account_age_months', '?')} months):",
        "Event stream (chronological):",
    ]
    for e in view["events"]:
        lines.append(f"  step {e['step']} [{e['channel']}] {e['type']}: {e['detail']}")
    lines.append("")
    lines.append("Retrieved context:")
    return "\n".join(lines)


def assemble_context(agent_name: str, agent_id: str, view: dict,
                     ctx: AgentContext, query_extra: str = "") -> tuple[str, dict, dict | None]:
    """Build the shared context for one agent step.

    Returns ``(context_text, stats, memory_hit)`` where ``stats`` holds the
    context size and (FRAUD) the search outcome, and ``memory_hit`` is the
    first pattern-memory hit (or None).

    BASE: the FULL KB text (all 12 playbooks) + the FULL history so far
    (every prior agent's raw output verbatim). No Meko call.
    FRAUD: one ``context_search`` for this agent's step; only the retrieved
    snippets, plus the short handoff summaries of prior agents.
    """
    if ctx.condition == CONDITION_BASE:
        parts = [f"FULL KNOWLEDGE BASE ({len(ctx.kb.docs)} articles):",
                 ctx.kb.full_text()]
        if ctx.history:
            parts.append("FULL CONVERSATION HISTORY SO FAR:")
            for h in ctx.history:
                parts.append(f"--- {h['agent']} output ---\n{h['text']}")
        text = "\n".join(parts)
        ctx.log("full_context", {"agent": agent_name,
                                 "kb_chars": len(ctx.kb.full_text()),
                                 "history_entries": len(ctx.history)})
        return text, {"context_chars": len(text), "mode": "BASE"}, None

    # FRAUD: retrieve only what is relevant for this step.
    query = _scenario_query(view)
    if query_extra:
        query += f"\n{query_extra}"
    search = ctx.meko.context_search(query, limit=5,
                                     conversation_id=ctx.conversation_id,
                                     agent_id=agent_id)
    ctx.log("context_search", {"agent": agent_name,
                               "match_quality": search.get("match_quality")})
    mem_hits = (search.get("buckets") or {}).get("memory", []) or []
    mem_hits = prefer_pattern_memories(mem_hits)
    if isinstance(search.get("buckets"), dict):
        search["buckets"]["memory"] = mem_hits
    memory_hit = mem_hits[0] if mem_hits else None
    lines = []
    if ctx.handoff:
        lines.append("HANDOFF FROM PRIOR AGENTS (short summaries):")
        for name, summary in ctx.handoff.items():
            lines.append(f"- {name}: {summary}")
    lines.append(_format_search_results(search))
    text = "\n".join(lines)
    return text, {"context_chars": len(text), "mode": "FRAUD",
                  "memory_hits": len(mem_hits)}, memory_hit


def _scenario_query(view: dict) -> str:
    """Compact query text for context_search: account + event details."""
    parts = [f"Account {view['account'].get('owner', '')} "
             f"({view['account'].get('company', '')})"]
    for e in view["events"]:
        parts.append(f"step {e['step']} [{e['channel']}] {e['type']}: {e['detail']}")
    return "\n".join(parts)


class TriageAgent:
    """First contact: extract per-event risk signals. No enforcement."""

    def __init__(self, llm: LLMClient, agent_id: str = "orderloop-triage"):
        self.llm = llm
        self.agent_id = agent_id

    def handle(self, view: dict, ctx: AgentContext) -> dict:
        ctx.log("scenario_received", {"scenario_id": view["id"], "agent": "triage"})
        context_text, stats, memory_hit = assemble_context(
            "triage", self.agent_id, view, ctx)
        system = SYSTEM_PROMPT_TRIAGE
        if ctx.condition == CONDITION_FRAUD:
            system += "\n" + SYSTEM_PROMPT_MEMORY_SENTENCE
        user = (_scenario_header(view) + context_text + "\n\n"
                "Extract the risk signals, judge the risk level, and guess "
                "the pattern. Do not enforce anything — the verifier will do "
                "that. Return the JSON plan.")
        result = self.llm.generate(system, user, temperature=0.0)
        ctx.log("llm_call", {"agent": "triage",
                             "input_tokens": result.input_tokens,
                             "output_tokens": result.output_tokens})
        plan = parse_llm_json(result.text)
        parse_failed = plan is None
        if parse_failed:
            plan = _fallback_triage(result.text)
        ctx.history.append({"agent": "triage", "text": result.text})
        signals = plan.get("signals") or []
        sig_text = "; ".join(
            f"step {s.get('step')} [{s.get('channel')}] {s.get('signal', '')}"
            for s in signals if isinstance(s, dict))[:400]
        ctx.handoff["triage"] = (
            f"risk {plan.get('risk_level', '?')}, pattern guess "
            f"{plan.get('pattern_guess', '?')}: {sig_text}")[:400]
        return {"plan": plan, "result": result, "stats": stats,
                "memory_hit": memory_hit, "parse_failed": parse_failed}


class InvestigatorAgent:
    """Correlate signals across channels, name the pattern, recommend."""

    def __init__(self, llm: LLMClient, agent_id: str = "orderloop-investigator"):
        self.llm = llm
        self.agent_id = agent_id

    def handle(self, view: dict, ctx: AgentContext,
               triage_plan: dict) -> dict:
        ctx.log("investigator_received", {"scenario_id": view["id"]})
        context_text, stats, memory_hit = assemble_context(
            "investigator", self.agent_id, view, ctx,
            query_extra=f"Triage: risk {triage_plan.get('risk_level', '?')}, "
                        f"pattern guess {triage_plan.get('pattern_guess', '?')}, "
                        f"summary: {triage_plan.get('summary', '')}")
        system = SYSTEM_PROMPT_INVESTIGATOR
        if ctx.condition == CONDITION_FRAUD:
            system += "\n" + SYSTEM_PROMPT_MEMORY_SENTENCE
        signals = triage_plan.get("signals") or []
        sig_lines = "\n".join(
            f"- step {s.get('step')} [{s.get('channel')}] {s.get('signal', '')} "
            f"({s.get('severity', '')})"
            for s in signals if isinstance(s, dict)) or "(no signals extracted)"
        user = (f"You are the investigator. Triage handed this scenario to you.\n"
                f"Triage risk: {triage_plan.get('risk_level', '?')}, pattern guess: "
                f"{triage_plan.get('pattern_guess', '?')}\n"
                f"Triage signals:\n{sig_lines}\n\n"
                + _scenario_header(view) + context_text + "\n\n"
                "Correlate the signals across channels, name the pattern, "
                "and recommend a decision and the step to act at. "
                "Return the JSON plan.")
        result = self.llm.generate(system, user, temperature=0.0)
        ctx.log("llm_call", {"agent": "investigator",
                             "input_tokens": result.input_tokens,
                             "output_tokens": result.output_tokens})
        plan = parse_llm_json(result.text)
        parse_failed = plan is None
        if parse_failed:
            plan = _fallback_investigator(result.text)
        ctx.history.append({"agent": "investigator", "text": result.text})
        ctx.handoff["investigator"] = (
            f"pattern {plan.get('pattern', '?')} "
            f"(conf {plan.get('pattern_confidence', '?')}), recommend "
            f"{plan.get('recommended_decision', '?')} at step "
            f"{plan.get('decision_step', '?')}: "
            f"{str(plan.get('reasoning', ''))[:200]}")[:400]
        return {"plan": plan, "result": result, "stats": stats,
                "memory_hit": memory_hit, "parse_failed": parse_failed}


class VerifierAgent:
    """Final decision + enforcement + explanation trace."""

    def __init__(self, llm: LLMClient, agent_id: str = "orderloop-verifier"):
        self.llm = llm
        self.agent_id = agent_id

    def handle(self, view: dict, ctx: AgentContext, full_scenario: dict,
               investigator: dict) -> dict:
        ctx.log("verifier_received", {"scenario_id": view["id"]})
        inv_plan = investigator["plan"]
        context_text, stats, memory_hit = assemble_context(
            "verifier", self.agent_id, view, ctx,
            query_extra="Verify the investigator's recommendation.")
        user = (_scenario_header(view) + context_text + "\n\n"
                f"Investigator pattern: {inv_plan.get('pattern', '?')} "
                f"(confidence {inv_plan.get('pattern_confidence', '?')})\n"
                f"Investigator recommended: {inv_plan.get('recommended_decision', '?')} "
                f"at step {inv_plan.get('decision_step', '?')}\n"
                f"Investigator reasoning: {inv_plan.get('reasoning', '')}\n\n"
                "Make the FINAL decision, enforce it with the mock "
                "operations, and write the explanation trace. "
                "Return the JSON verdict.")
        result = self.llm.generate(SYSTEM_PROMPT_VERIFIER, user, temperature=0.0)
        ctx.log("llm_call", {"agent": "verifier",
                             "input_tokens": result.input_tokens,
                             "output_tokens": result.output_tokens})
        plan = parse_llm_json(result.text)
        parse_failed = plan is None
        if parse_failed:
            plan = _fallback_verifier(result.text)
        decision = str(plan.get("decision", "allow")).lower()
        if decision not in DECISIONS:
            decision = "allow"
        step = plan.get("decision_step")
        try:
            step = int(step) if step is not None else None
        except (TypeError, ValueError):
            step = None
        actions, tool_calls = _execute_actions(plan.get("actions") or [], ctx)
        ctx.history.append({"agent": "verifier", "text": result.text})
        return {"plan": plan, "result": result, "stats": stats,
                "memory_hit": memory_hit, "parse_failed": parse_failed,
                "actions": actions, "tool_calls": tool_calls,
                "decision": decision, "decision_step": step,
                "pattern": str(plan.get("pattern", "none")),
                "explanation_trace": str(plan.get("explanation_trace", "")),
                "confidence": float(plan.get("confidence", 0) or 0)}


def run_pipeline(view: dict, ctx: AgentContext, full_scenario: dict,
                 pace_s: float = 0.0) -> AgentResult:
    """Run Triage -> Investigator -> Verifier for one scenario.

    Returns the pipeline-level result (verifier's decision + trace).
    Every agent retrieves its own context first (FRAUD) or receives the
    full KB + full history (BASE). Token counts are summed across the
    three agents — the primary measurement of the experiment.

    ``pace_s``: seconds to wait between agent LLM calls (official runs
    only). The three calls per scenario are ~7K input tokens each; without
    pacing the burst trips the free tier's per-minute token limit (429 on
    BASE1/T-007 in Challenge 8). The stub tests run with pace 0.
    """
    import time as _time

    triage = TriageAgent(ctx.llm)
    investigator = InvestigatorAgent(ctx.llm)
    verifier = VerifierAgent(ctx.llm)

    t = triage.handle(view, ctx)
    if pace_s:
        _time.sleep(pace_s)
    inv = investigator.handle(view, ctx, t["plan"])
    if pace_s:
        _time.sleep(pace_s)
    v = verifier.handle(view, ctx, full_scenario, inv)

    # Memory hit: first pattern hit found across the pipeline (triage first).
    memory_hit = t["memory_hit"] or inv["memory_hit"] or v["memory_hit"]
    # Only the investigator decides whether a retrieved pattern is used:
    # its plan carries the used_memory flag (triage has no such field).
    used_memory = bool(inv["plan"].get("used_memory")) and memory_hit is not None

    # Verify the enforced decision against ground truth (scorer-only).
    verify = ctx.mock.verify_decision(full_scenario, v["decision"], v["decision_step"])
    ctx.log("verified", {"resolved": verify["resolved"], "checks": verify["checks"]})

    tool_calls: dict[str, int] = {}
    for step in (t, inv, v):
        for k, val in step.get("tool_calls", {}).items():
            tool_calls[k] = tool_calls.get(k, 0) + val
    tool_calls["context_search"] = sum(
        1 for e in ctx.trace if e.get("event") == "context_search")
    if ctx.condition == CONDITION_BASE:
        tool_calls.pop("context_search", None)

    agent_tokens = {
        "triage": {"input": t["result"].input_tokens,
                   "output": t["result"].output_tokens},
        "investigator": {"input": inv["result"].input_tokens,
                         "output": inv["result"].output_tokens},
        "verifier": {"input": v["result"].input_tokens,
                     "output": v["result"].output_tokens},
    }
    context_chars = {
        "triage": t["stats"]["context_chars"],
        "investigator": inv["stats"]["context_chars"],
        "verifier": v["stats"]["context_chars"],
    }
    total_in = sum(a["input"] for a in agent_tokens.values())
    total_out = sum(a["output"] for a in agent_tokens.values())
    parse_failed = t["parse_failed"] or inv["parse_failed"] or v["parse_failed"]

    # Verifier verdict: confirmed when the decision was enforced and the
    # mock world is resolved; needs_rework when enforcement failed or the
    # mock says the account is not protected.
    ops_ok = all(a.get("ok") for a in v["actions"])
    if verify["resolved"] and ops_ok:
        verdict = "confirmed"
        escalated = False
        escalation_reason = ""
    else:
        verdict = "needs_rework"
        escalated = True
        escalation_reason = ("verifier: decision not enforced or account "
                             "not protected")

    checks = verify["checks"]
    return AgentResult(
        agent="pipeline",
        diagnosis=str(inv["plan"].get("reasoning", "")),
        steps=[s.get("signal", "") for s in (t["plan"].get("signals") or [])
               if isinstance(s, dict)],
        actions=v["actions"],
        used_memory=used_memory,
        memory_id=(memory_hit or {}).get("memory_id") if memory_hit else None,
        memory_cluster=((memory_hit or {}).get("metadata") or {}).get("cluster"),
        memory_key=((memory_hit or {}).get("metadata") or {}).get("memory_key"),
        confidence=float(v.get("confidence", 0) or 0),
        escalated=escalated, escalation_reason=escalation_reason,
        verified=bool(verify["resolved"]), verify_checks=checks,
        final_answer=v["explanation_trace"],
        input_tokens=total_in, output_tokens=total_out,
        tool_calls=tool_calls, trace=list(ctx.trace), llm_calls=3,
        parse_failed=parse_failed,
        agent_tokens=agent_tokens, context_chars=context_chars,
        meko_searches=tool_calls.get("context_search", 0),
        verifier_verdict=verdict, verifier_issues=[],
        triage_diagnosis=str(t["plan"].get("summary", "")),
        decision=v["decision"], decision_step=v["decision_step"],
        pattern=v["pattern"], investigator_pattern=str(inv["plan"].get("pattern", "")),
        explanation_trace=v["explanation_trace"],
        steps_early=int(checks.get("steps_early", 0) or 0),
        caught_before_takeover=bool(checks.get("caught_before_takeover")),
        false_positive=bool(checks.get("false_positive")),
        friction=bool(checks.get("friction")),
    )
