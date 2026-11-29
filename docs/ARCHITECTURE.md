# Architecture

OrderLoop Fraud Memory — ContextCon Challenge 3: Remember the Attacker.

> "Account takeover leaves a trail. Make sure your agents share it."

## What it is

A multi-agent fraud-detection system for **OrderLoop**, a fictional SaaS
for order, inventory and fulfilment management — here on the
account-security side: merchant accounts, logins, devices, transactions,
password resets, payout changes, support contacts. Three detection agents
share one Meko datapack as collective memory. The experiment is a
controlled comparison: Baseline (no memory) vs Fraud-memory (retrieve-only
Meko). One variable: how context is shared.

## Components

```
                    ┌──────────────────────┐
                    │  Demo (static site)  │
                    │  static/index.html   │  HF Static Space
                    │  dataset · results   │
                    └──────────┬───────────┘
                               │ presents (no server)
                    ┌──────────▼───────────┐
                    │  Harness             │  replay in file order
                    │  - protocol checks   │  BASE: zero Meko calls
                    │  - M1–M10 metrics    │  FRAUD: 3 searches/scenario
                    │  - HITL proposals    │  ground truth never to agent
                    └──────┬───────────────┘
              ┌────────────┼──────────────┐
       ┌──────▼───┐ ┌─────▼──────┐ ┌─────▼───────┐
       │ Triage   │ │Investigator│ │  Verifier   │
       │ agent    │ │  agent     │ │  agent      │
       └────┬─────┘ └─────┬──────┘ └──────┬──────┘
            │  search (FRAUD) │ search (FRAUD) │ search (FRAUD)
       ┌────▼────────────────▼────────────────▼────┐
       │  Meko datapack orderloop-fraud-1          │
       │  + local KB (12 playbooks)                │
       └───────────────────────────────────────────┘
              ┌────────────┴────────────┐
       ┌──────▼──────┐          ┌───────▼───────┐
       │ Mock Fraud  │          │ HITL queue    │
       │ world       │          │ (manual only) │
       └─────────────┘          └───────────────┘
```

There is no `app.server`: the demo is a static site
(`static/index.html`, served from Hugging Face Static Space) and the
experiment runs from the CLI (`scripts/run_experiment.py`). This
submission has no Render deployment — `render.yaml` was removed for
that reason (it referenced `app.server`, which does not exist).

## Agents — deterministic loop, LLM only plans

Control flow is plain code, not an agent framework:

1. **Triage** (`orderloop-triage`) receives the sanitised scenario view
   — the account summary and the events so far, with ground truth
   removed. It emits per-event risk signals, each tagged with its
   channel (login / device / transaction / support). Condition FRAUD:
   exactly one `context_search` (query = the scenario's signals) before
   acting. Condition BASE: no Meko calls at all.
2. The LLM returns a **structured JSON plan** — signals, diagnosis,
   actions, confidence. It does not call tools itself. If the plan
   cannot be parsed, a deterministic fallback (`_fallback_triage` etc.)
   produces a conservative plan rather than failing the scenario.
3. **Investigator** (`orderloop-investigator`) correlates the signals
   across channels, retrieves similar past attacker patterns from Meko,
   and names the pattern — or states that no known pattern matches.
   Pattern memories are preferred over generic hits
   (`prefer_pattern_memories`).
4. **Verifier** (`orderloop-verifier`) makes the final decision
   (allow / step-up / block) against the mock world, and writes the
   explanation trace citing the signals and the memories retrieved.
   The Verifier is the auditability step the brief demands ("explain
   every decision").
5. Actions run against the in-process mock (`app/mock_fraud.py`):
   `get_account`, `get_login_history`, `get_device_list`,
   `get_transaction_history`, `get_support_history`, `step_up_session`,
   `block_account`, `lock_account`, `revoke_sessions`,
   `force_password_reset`, `hold_payout`, `notify_owner`. Every
   decision is scored by the harness (`score_auto` in
   `app/harness.py`) against ground truth — verification is
   scorer-only, never shown to the agent.

The LLM is Google Gemini `gemini-3.5-flash-lite` (free tier,
temperature 0). `StubLLM` is a deterministic test double used for
smoke tests; it builds plans from prompt keywords only and never reads
ground truth.

## Memory — the part that matters

- **ONE datapack for all FRAUD runs:** `orderloop-fraud-1`
  (`961f006c-cc70-4060-bf7e-bb658895534f`) — the last Meko FREE
  lifetime slot (10/10; deleting a datapack does not return the slot).
  Baseline runs never touch Meko; FRAUD runs 1–3 share the one
  datapack sequentially, so memory accumulates across runs.
  Consequence, stated honestly: FRAUD runs are **not** independent
  replicates — run-to-run change is memory maturation, reported as
  such. Significance testing uses the paired per-scenario comparison
  Baseline vs FRAUD-run-1 (the cleanest FRAUD run); runs 2–3 are
  descriptive.
- **One `context_search` per agent per scenario** in condition FRAUD
  (3 searches per scenario, 324 total across the official FRAUD runs),
  enforced by the harness. No separate `memory_search` /
  `knowledgebase_search` calls. Only risk signals and confirmed
  patterns are saved as memories — never raw event dumps.
- **Only human-approved patterns become memory.** After a scenario, a
  confirmed new pattern is proposed to the HITL queue (`app/hitl.py`,
  JSON-backed with an audit log). A human approves or rejects with a
  reason (too_specific / duplicate / wrong_fix / sensitive / other).
  Agents never approve their own patterns. In the official runs there
  were 3 proposals, all for the same pattern (P1, scenario P1A): 1
  approved (FRAUD run 1), 2 rejected as duplicate (FRAUD runs 2–3).
- Memory text is the pattern record (attacker identifiers, signal
  sequence, recommended decision, source scenario), with metadata
  `scenario_id`, `pattern`, `memory_key` (the seed scenario id),
  `source`, `agent`.
- **Retrieval hit** = the Investigator's retrieval returned the seed
  pattern for a B/C repeat, measured from retrieval logs, not from the
  agent's self-report. Official repeat-hit rate: **0.125** — only P1
  ever entered memory (see `METHODOLOGY.md`).

## Mock Fraud world

In-process deterministic world (`app/mock_fraud.py`): account, login
history, devices, transactions, support contacts. A step-up on an
attacker-driven session fails; on a legitimate session it passes. The
mock is scorer-only knowledge: the agent sees op names and results,
never the ground truth (label, `detectable_step`, `takeover_step`,
`expected_decision`).

## Demo

Static site (`static/index.html`) on Hugging Face Static Space — no
server process. It presents the dataset, the pooled results table and
the method. The experiment itself runs from the CLI
(`scripts/run_experiment.py`).

## Lineage

This submission reuses the 3-role pipeline structure of the earlier
ContextCon entries (Theme 2 and Challenge 8) and re-applies it to
fraud detection: same Triage → Investigator → Verifier shape, same
Meko retrieve-only discipline, same manual-HITL rule — new domain
(account takeover), new dataset, new metrics.

## Tech choices

Python 3.12, hand-rolled loop (no agent framework — the flow is small
enough that a framework would hide the protocol), `mcp` package for
the Meko client, pytest for tests. Public repo:
`Rambbani97/orderloop-fraud-memory`.

## What is NOT in scope

- No real customer data, no real OrderLoop — everything is synthetic.
- No autonomous memory writes, no bulk approve, no memory dedup by the
  agent (duplicates are a HITL rejection reason).
- No paid LLM calls in official runs (Gemini free tier); no Meko quota
  beyond the free tier (see `docs/MEKO_USAGE.md`).
