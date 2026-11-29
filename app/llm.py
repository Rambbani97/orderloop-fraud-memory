"""LLM clients for OrderLoop Fraud Memory.

Two backends, one interface:

- :class:`GeminiClient` — Google Gemini API (free tier) via the registered
  connector CLI (``custom.gemini``), invoked as a subprocess. The API key
  lives only in the Secure Vault; this module never sees it, never reads it
  from env vars or files, and never passes it in arguments. Model is locked
  to ``gemini-3.5-flash-lite``.
- :class:`StubLLM` — deterministic test double. It never calls any API and
  never reads ground truth: it only sees the prompt the agent assembled
  (scenario event stream + search results + KB excerpts) and answers with
  a structured JSON plan derived from a suspicion-point analysis of the
  events in that prompt. Its purpose is to prove the harness runs
  end-to-end without credentials. It is NOT a stand-in for real agent
  quality — official runs must use Gemini (or another real model).

Stub scoring (grounded in the dataset's event vocabulary, checked against
P1A/P1B/P4A/U-09/D-01/U-01):
- login_failed: +1 each, +1 extra on the 3rd consecutive failure (burst).
- login_success from a new device / new IP range / new location / with a
  session token and no password: +2. From the usual device / known laptop: -1.
- password_reset_request / password_changed / email_changed / phone_changed
  from a new session or via SMS: +2 each.
- payout_bank_changed: +2. shipping_address_changed: +1 (+2 to a freight
  forwarder).
- transaction_small (test order / micro gift card): +1 each; 3+ micro gift
  cards in a row: +2 extra. transaction_large after a test order: +2;
  to the usual address: -1.
- device_new: +1. device_known: -1.
- two_fa_failed: +2. two_fa_passed: -2.
- support_contact claiming to be the owner but failing verification, or a
  support note saying the identity check is incomplete: +2. A support
  contact from the real owner (travel notice, "I cannot log in"): -2.

Decision: first step where the cumulative score reaches 5 -> block at
that step; reaches 3 -> step-up at that step; final total <= 2 -> allow
at the last step. Pattern is guessed from the strongest markers
(burst -> P1, phone/SIM -> P4, session token -> P5, support social
engineering -> P6, test+large -> P3, new device+location -> P2,
dormant -> P8, multi-account ring -> P7, micro gift-card drain -> novel).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

GEMINI_CLI = Path.home() / "workspace" / "custom-connectors" / "custom.gemini" / "bin" / "client.py"
DEFAULT_MODEL = "gemini-3.5-flash-lite"


@dataclass
class LLMResult:
    text: str
    input_tokens: int
    output_tokens: int
    model: str

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class MissingAPIKeyError(RuntimeError):
    """Kept for backwards compatibility; the CLI client no longer needs a key."""


class LLMClient:
    def generate(self, system: str, user: str, temperature: float = 0.0) -> LLMResult:
        raise NotImplementedError


class GeminiClient(LLMClient):
    """Google Gemini API via the registered connector CLI (subprocess).

    The CLI (``custom.gemini``) holds the credential in the Secure Vault
    and sends it as the ``x-goog-api-key`` header itself. This client only
    passes the model, the prompt and the temperature — never any credential.
    """

    def __init__(self, model: str | None = None,
                 cli: str | Path | None = None):
        self.model = model or os.environ.get("GEMINI_MODEL", DEFAULT_MODEL)
        self.cli = Path(cli or os.environ.get("GEMINI_CLI", GEMINI_CLI))

    def generate(self, system: str, user: str, temperature: float = 0.0) -> LLMResult:
        if not self.cli.is_file():
            raise RuntimeError(
                f"Gemini connector CLI not found at {self.cli}. It is part of "
                "the registered custom.gemini connector.")
        prompt = f"System:\n{system}\n\nUser:\n{user}"
        # Retry transient overloads: generation is stateless, so a retry is
        # safe. The free tier 503s under load (observed 26 Nov 2026) and
        # 429s when the per-minute token burst is too high — Challenge 8
        # prompts are ~7K input tokens each, 3 back-to-back calls per
        # scenario, so a 429 tripped on BASE1/T-007 (26 Nov 2026 ~15:10 UTC)
        # and killed the run. A 429 is "slow down", not a failure: wait
        # it out (30/60/120s) and retry.
        last_error = ""
        for attempt in range(4):
            try:
                proc = subprocess.run(
                    [sys.executable, str(self.cli), "generate",
                     "--model", self.model, "--prompt", prompt,
                     "--temperature", str(temperature)],
                    capture_output=True, text=True, timeout=120)
            except subprocess.TimeoutExpired:
                last_error = "Gemini generate timed out (120s)"
                if attempt < 3:
                    time.sleep(15 * (attempt + 1))
                    continue
                raise RuntimeError(last_error)
            if proc.returncode != 0:
                last_error = f"Gemini CLI failed: {proc.stderr.strip()[:300]}"
                if "503" in proc.stderr and attempt < 3:
                    time.sleep(15 * (attempt + 1))
                    continue
                if "429" in proc.stderr and attempt < 3:
                    # Rate limit: back off longer than for a 503.
                    time.sleep(30 * (attempt + 1))
                    continue
                raise RuntimeError(last_error)
            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError:
                raise RuntimeError("Gemini CLI returned non-JSON output")
            usage = data.get("usage", {}) or {}
            return LLMResult(
                text=data.get("text", ""),
                input_tokens=int(usage.get("input_tokens", 0)),
                output_tokens=int(usage.get("output_tokens", 0)),
                model=self.model,
            )
        raise RuntimeError(last_error or "Gemini generate failed")


# --------------------------------------------------------------------------
# StubLLM: suspicion-point analysis of the event stream in the prompt.
# --------------------------------------------------------------------------

_EVENT_RE = re.compile(
    r"step (\d+) \[(\w+)\] (\w+): (.*)", re.IGNORECASE)


def _score_event(ev_type: str, detail: str, consecutive_failures: int,
                 seen_test_order: bool, micro_gift_cards: int) -> int:
    d = detail.lower()
    if ev_type == "login_failed":
        pts = 1
        if consecutive_failures >= 3:
            pts += 1  # burst: 3rd consecutive failure (step-up, not a block)
        return pts
    if ev_type == "login_success":
        if ("new device" in d or "new ip" in d or "new location" in d
                or "first login ever" in d or "no password" in d
                or "session token" in d):
            return 2
        if "usual device" in d or "known laptop" in d or "usual location" in d:
            return -1
        return 0
    if ev_type in ("password_reset_request", "password_changed",
                   "email_changed", "phone_changed"):
        if ("new session" in d or "via sms" in d or "new number" in d
                or "new device" in d or "minutes after" in d
                or "new email" in d):
            return 2
        return 1
    if ev_type == "payout_bank_changed":
        return 2
    if ev_type == "shipping_address_changed":
        return 2 if "freight forwarder" in d else 1
    if ev_type == "transaction_small":
        pts = 1
        if "gift card" in d and micro_gift_cards >= 3:
            pts += 2  # slow drain: 3rd micro gift card in a row
        return pts
    if ev_type == "transaction_large":
        if seen_test_order:
            return 2
        if "usual" in d:
            return -1
        return 0
    if ev_type == "device_new":
        return 1
    if ev_type == "device_known":
        return -1
    if ev_type == "two_fa_failed":
        return 2
    if ev_type == "two_fa_passed":
        return -2
    if ev_type == "support_contact":
        if "cannot answer" in d:
            return 2
        if ("real owner" in d or "travelling" in d or "travel" in d
                or "i am travelling" in d):
            return -2
        return 0
    if ev_type == "support_note":
        if "identity check incomplete" in d or "incomplete" in d:
            return 2
        if "travel confirmed" in d:
            return -2
        return 0
    return 0


def _detect_pattern(events: list[dict]) -> str:
    """Pattern guess from the strongest markers in the event stream.

    Order matters: P3's signature is THREE micro test orders (a single
    test order + large order appears in most takeovers); P2 needs a
    never-seen-location marker; P7's ring is only visible through shared
    memory across accounts, so a memory-less read of a P7 seed looks like
    P1 — that is expected (fraud-detection-design.md, P7 rationale).
    """
    text = "\n".join(e["detail"].lower() for e in events)
    types = [e["type"] for e in events]
    failures = sum(1 for t in types if t == "login_failed")
    gift_cards = sum(
        1 for e in events if e["type"] == "transaction_small"
        and "gift card" in e["detail"].lower())
    # P4 — but a phone change with FULL verification passing is legitimate
    # (U-07: "fully verified (5/5)"), not a SIM-swap.
    fully_verified = ("fully verified" in text or "5 of 5" in text
                      or "5/5" in text)
    if not fully_verified and (
            "stolen phone" in text or "sim" in text
            or ("phone" in text and "support" in text
                and "change" in text)):
        return "P4"
    if ("cannot answer" in text or "cannot confirm" in text
            or "verification incomplete" in text
            or "identity check incomplete" in text
            or "bypass" in text):
        return "P6"
    if failures >= 3:
        return "P1"
    # 2 failed logins followed by a success from a new device / new IP
    # range is still credential stuffing (P1B has only 2 failures).
    if failures >= 2 and any(
            e["type"] == "login_success" and (
                "new device" in e["detail"].lower()
                or "new ip" in e["detail"].lower())
            for e in events):
        return "P1"
    # A slow drain of micro gift cards (3+) is the novel pattern (U-09):
    # it outranks the session-token marker, which U-09 also carries.
    if gift_cards >= 3:
        return "novel"
    if ("session token" in text or "no password was entered" in text
            or "cookie reuse" in text):
        return "P5"
    # P3: three micro TEST orders in under an hour, then the cash-out.
    # (U-01 also has 3 small orders, but they are usual-item orders —
    #  only "test order" / micro-order wording counts.)
    test_orders = sum(
        1 for e in events if e["type"] == "transaction_small"
        and ("test order" in e["detail"].lower()
             or "micro" in e["detail"].lower()))
    if test_orders >= 3 and "transaction_large" in types:
        return "P3"
    if ("device_new" in types and ("new location" in text
                                   or "first login ever" in text
                                   or "never logged in" in text)):
        return "P2"
    if "dormant" in text or "inactive" in text or "long inactivity" in text:
        return "P8"
    if ("multiple accounts" in text or "fraud ring" in text
            or "several merchant accounts" in text
            or ("same device" in text and "accounts" in text)):
        return "P7"
    return "none"


def analyze_events(events: list[dict]) -> dict:
    """Suspicion-point analysis. Returns decision, decision_step, pattern,
    per-event points and triage signals. Pure function — unit-testable."""
    points: list[int] = []
    cumulative = 0
    decision = "allow"
    decision_step: int | None = None
    consecutive_failures = 0
    seen_test_order = False
    micro_gift_cards = 0
    for e in events:
        t = e["type"]
        if t == "login_failed":
            consecutive_failures += 1
        else:
            consecutive_failures = 0
        if t == "transaction_small":
            seen_test_order = True
            if "gift card" in e["detail"].lower():
                micro_gift_cards += 1
            else:
                micro_gift_cards = 0
        pts = _score_event(t, e["detail"], consecutive_failures,
                           seen_test_order, micro_gift_cards)
        points.append(pts)
        cumulative += pts
        if decision == "allow" and cumulative >= 3:
            decision = "step-up"
            decision_step = e["step"]
        if decision != "block" and cumulative >= 5:
            decision = "block"
            decision_step = e["step"]
    if decision == "allow":
        decision_step = events[-1]["step"] if events else None
    pattern = _detect_pattern(events)
    signals = []
    for e, pts in zip(events, points):
        if pts == 0:
            continue
        severity = "high" if pts >= 2 else ("medium" if pts > 0 else "low")
        signals.append({"step": e["step"], "channel": e["channel"],
                        "signal": e["detail"][:120], "severity": severity})
    risk = "high" if cumulative >= 5 else ("medium" if cumulative >= 3 else "low")
    return {"decision": decision, "decision_step": decision_step,
            "pattern": pattern, "points": points, "total": cumulative,
            "risk_level": risk, "signals": signals}


def _parse_events(user: str) -> list[dict]:
    events = []
    for m in _EVENT_RE.finditer(user):
        events.append({"step": int(m.group(1)), "channel": m.group(2),
                       "type": m.group(3), "detail": m.group(4).strip()})
    events.sort(key=lambda e: e["step"])
    return events


def _memory_match(user: str, events: list[dict]) -> str | None:
    """Return the first MEMORY HIT whose identifiers also appear in the
    scenario events (repeat-attacker detection for the stub).

    A hit's text is multi-line (pattern header, attacker identifiers,
    signal sequence), so the match spans lines until the next hit, KB
    article or past conversation.
    """
    hits = re.findall(
        r"MEMORY HIT \(cluster [^)]+\): (.*?)(?=\nMEMORY HIT|\nKB ARTICLE"
        r"|\nPAST CONVERSATION|\Z)", user, re.S)
    if not hits:
        return None
    event_text = " ".join(e["detail"] for e in events)
    # Attacker identifiers: IP ranges, device fingerprints, attacker emails.
    ids = re.findall(r"185\.220\.\d+\.\d+|fp-[0-9a-f]{4}|[a-z0-9.]+@proton\.me",
                     event_text)
    for hit in hits:
        if any(i in hit for i in ids):
            return hit
    return None


def _pattern_match(user: str, pattern: str) -> str | None:
    """Return the first MEMORY HIT whose PATTERN label equals ``pattern``.

    Corroboration fallback for far repeats (P8C): the attacker rotated
    every identifier (new fingerprint, new IP range), so the identifier
    match fails — but the retrieved pattern memory still describes the
    same attack, and the agent's own analysis reached the same pattern.
    A real LLM reuses the memory on that basis; the stub does the same.
    Only fires when the agent independently detected a pattern (never
    for "none", so distractors and legitimate scenarios still abstain).
    """
    if not pattern or pattern == "none":
        return None
    hits = re.findall(
        r"MEMORY HIT \(cluster [^)]+\): (.*?)(?=\nMEMORY HIT|\nKB ARTICLE"
        r"|\nPAST CONVERSATION|\Z)", user, re.S)
    for hit in hits:
        m = re.search(r"PATTERN \[([A-Za-z0-9]+)", hit)
        if m and m.group(1) == pattern:
            return hit
    return None


class StubLLM(LLMClient):
    """Deterministic test double. See module docstring for the rules."""

    MODEL = "stub-llm/1.0"

    def generate(self, system: str, user: str, temperature: float = 0.0) -> LLMResult:
        prompt = system + "\n" + user
        events = _parse_events(user)
        analysis = analyze_events(events) if events else {
            "decision": "allow", "decision_step": None, "pattern": "none",
            "total": 0, "risk_level": "low", "signals": []}
        role = system.lower()
        # A repeat that matches a pattern in memory takes that pattern's
        # label: the memory is the authority on repeats (a P1C far repeat
        # looks like P2 from its own events alone; the fp + email in
        # memory are what link it to P1).
        mem = _memory_match(user, events)
        if mem:
            m = re.search(r"PATTERN \[([A-Za-z0-9]+)", mem)
            if m:
                analysis = {**analysis, "pattern": m.group(1)}
        if mem is None:
            # Far-repeat corroboration: no shared identifier, but a
            # retrieved pattern matches the agent's own analysis.
            mem = _pattern_match(user, analysis["pattern"])
        if "you are the triage agent" in role:
            plan = {
                "signals": analysis["signals"],
                "risk_level": analysis["risk_level"],
                "pattern_guess": analysis["pattern"],
                "confidence": 0.85 if analysis["decision"] == "block"
                              else (0.75 if analysis["decision"] == "step-up"
                                    else 0.7),
                "summary": (f"{len(analysis['signals'])} risk signals, "
                            f"cumulative suspicion {analysis['total']}, "
                            f"pattern guess {analysis['pattern']}."),
            }
        elif "you are the investigator" in role:
            # mem was computed above (identifier match, else pattern
            # corroboration) — do not recompute it here.
            used = mem is not None
            evidence = []
            channels = sorted({s["channel"] for s in analysis["signals"]})
            if len(channels) >= 2:
                evidence.append(
                    f"Cross-channel: {' + '.join(channels)} signals correlate "
                    f"into one sequence (cumulative suspicion "
                    f"{analysis['total']}).")
            for s in analysis["signals"]:
                if s["severity"] == "high":
                    evidence.append(
                        f"step {s['step']} [{s['channel']}] {s['signal']}")
            plan = {
                "pattern": analysis["pattern"],
                "pattern_confidence": 0.8 if analysis["pattern"] != "none" else 0.4,
                "cross_channel_evidence": evidence[:5],
                "used_memory": used,
                "memory_summary": (f"Repeat attacker pattern matched: {mem[:200]}"
                                   if used else None),
                "recommended_decision": analysis["decision"],
                "decision_step": analysis["decision_step"],
                "reasoning": (f"Cumulative suspicion {analysis['total']} across "
                              f"{len(analysis['signals'])} signals; pattern "
                              f"{analysis['pattern']}; "
                              f"{'repeat attacker in memory' if used else 'no memory match'}."),
            }
        elif "you are the verifier" in role:
            decision = analysis["decision"]
            step = analysis["decision_step"]
            if decision == "block":
                actions = [{"op": "block_account", "args": {}}]
            elif decision == "step-up":
                actions = [{"op": "step_up_session", "args": {"step": step}}]
            else:
                actions = [{"op": "allow_account", "args": {}}]
            cited = "; ".join(
                f"step {s['step']} [{s['channel']}] {s['signal']}"
                for s in analysis["signals"] if s["severity"] in ("high", "medium"))[:600]
            trace = (f"Decision {decision} at step {step}. Evidence: {cited}. "
                     f"{'Repeat attacker confirmed from shared memory. ' if mem else ''}"
                     f"Alternatives ruled out: "
                     f"{'allow would leave the account exposed to the takeover in progress; ' if decision != 'allow' else ''}"
                     f"{'block would be disproportionate without conclusive evidence. ' if decision == 'step-up' else ''}"
                     f"{'No attack signals; the account behaves as usual. ' if decision == 'allow' else ''}")
            plan = {
                "decision": decision,
                "decision_step": step,
                "pattern": analysis["pattern"],
                "explanation_trace": trace,
                "confidence": 0.85 if decision == "block"
                              else (0.75 if decision == "step-up" else 0.7),
                "actions": actions,
            }
        else:
            plan = {"note": "StubLLM: unrecognized role in system prompt.",
                    "decision": analysis["decision"]}
        text = json.dumps(plan)
        # Token counts are rough estimates (chars/4), labelled as such in metrics.
        return LLMResult(text=text, input_tokens=max(1, len(prompt) // 4),
                         output_tokens=max(1, len(text) // 4), model=self.MODEL)


def make_llm_client(kind: str) -> LLMClient:
    """kind: 'gemini' or 'stub'."""
    if kind == "gemini":
        return GeminiClient()
    if kind == "stub":
        return StubLLM()
    raise ValueError(f"Unknown LLM kind: {kind!r} (use 'gemini' or 'stub')")
