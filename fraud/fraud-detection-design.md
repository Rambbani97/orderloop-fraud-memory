# Fraud detection design — OrderLoop Fraud Memory (FINAL)

Goal: contextcon-hackathon-tema-2-never-solve-it-twice · Workspace: `~/workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice/fraud/`
Written 29 Nov 2026, from the verified Challenge 3 brief. Design + dataset only — no build, no Meko calls, no datapack, no repo, no publish yet.

## Brief (verified facts)

- **Challenge 3: Remember the Attacker** — Agentic fraud detection. Tagline:
  *"Account takeover leaves a trail. Make sure your agents share it."*
  (Verified 29 Nov 2026 ~00:30 WIB from the official HackerEarth page via
  search index; the live browser still 403s the page.)
- Problem context: account takeover rarely happens in one step. Attackers
  probe first — credential stuffing, new devices, unusual locations,
  password-reset requests, small test transactions. Each signal may reach a
  different system or agent and looks harmless on its own. Fraud gets
  through when detection agents don't share what they've seen. When an
  account is blocked, analysts and regulators need to know exactly why.
- Objectives: (1) share signals — several detection agents (for example
  login, device, transaction, support channel) write to and read from shared
  memory; (2) connect the dots — spot a takeover pattern across signals
  BEFORE the takeover completes; (3) remember past attacks — reuse known
  attacker patterns from earlier incidents; (4) explain every decision —
  every block, step-up check, or allow is explained through traces.
- Meko at the core: collective memory, hybrid retrieval, knowledge base
  (fraud playbooks and risk rules), decision traces.
- Expected outcomes: a synthetic event stream (up to about 2,000 events) of
  logins, devices, transactions and resets, with planted takeover attempts
  (save only risk signals and confirmed patterns as memories); a multi-agent
  detection system sharing memory through Meko; detection results — attacks
  caught before takeover, false positives, and how many steps early each was
  caught.
- Suggested areas: cross-channel takeover detection (login + support +
  payment), fraud-ring detection across accounts, adaptive step-up
  authentication agent, analyst copilot explaining alerts.
- Hackathon facts (same as Theme 2 / Challenge 8): deadline 18 Jan 2027
  00:30 WIB, internal target 15 Jan 2027; $10,000 total for the whole
  hackathon (Grand $4,000, Runner-up $2,500, Second $1,500, Best use of
  shared memory $1,000, People's choice $1,000); judging Meko 30%, Impact
  25%, Technical 20%, Innovation 15%, Presentation 10%.

## Project: OrderLoop Fraud Memory — Catch the Repeat Attacker

Story arc (the honest sequel to Theme 2 and Challenge 8): in Theme 2,
shared memory stopped support agents re-solving the same ticket. In
Challenge 8, we showed memory can cost fewer tokens. Here the same memory
stops a fraud system missing the same attacker twice: a takeover pattern
recognised once is recognised again by every agent — before the takeover
completes, and with a trace that says why.

World: the same fictional OrderLoop (SaaS order + inventory) as Theme 2 /
Challenge 8, but on the account-security side: merchant accounts, logins,
devices, transactions, password resets, payout changes, support contacts.

## Agents (3, all need shared context)

Same 3-role pipeline as Challenge 8 (Triage → Investigator → Verifier),
made channel-aware. The brief's "several detection agents (for example
login, device, transaction and support channel)" is illustrative ("for
example"), not a mandate for one agent per channel; the binding
requirements are ≥3 agents that need shared context and cross-channel
signal sharing. Channel coverage lives in the roles, not in the headcount:

1. **Triage** — ingests the event stream in order and emits per-event risk
   signals, each tagged with its channel (login / device / transaction /
   support). Searches memory first for similar signals seen before.
2. **Investigator** — correlates signals across channels, retrieves similar
   past attacker patterns from Meko, and names the pattern (or states that
   no known pattern matches). This is the "connect the dots" step.
3. **Verifier** — makes the final decision (allow / step-up / block) against
   the mock world, and writes the explanation trace citing the signals and
   the memories retrieved. Verifier is the auditability step the brief
   demands ("explain every decision").

Rejected alternative (documented): four channel-native agents (Login,
Device, Transaction, Support) plus a coordinator (5 agents). It matches the
brief's example list literally, but costs 5 searches per scenario instead
of 3 (540 vs 324 for the main experiment — too close to the lifetime
context_search budget), multiplies HITL proposals beyond the user's
~1–1.5 h active time, and breaks comparability with the Theme 2 /
Challenge 8 pipeline. Channel coverage is preserved via tagging, so the
3-agent pipeline is the better experiment.

## Conditions (one variable: how context is shared)

- **Baseline (no Meko): "rules + full history".** Each agent receives the
  FULL fraud playbook (all 12 KB articles) + the FULL event history so far
  in its prompt, the way naive multi-agent systems pass context. No Meko
  calls at all. This is the expensive, forgetful way: every scenario starts
  from zero, and a pattern seen last week is invisible unless it is pasted
  into the prompt.
- **Fraud-memory (Meko): "retrieve only what's relevant".** The KB is
  indexed once in a Meko datapack. Each agent performs context_search for
  its own step and receives only the retrieved snippets (top-k): similar
  risk signals, similar past attacker patterns, relevant playbook rules.
  Only risk signals and confirmed patterns are saved as memories — never
  raw event dumps. A confirmed pattern enters memory ONLY after manual HITL
  approval by the user (same rule as Theme 2 / Challenge 8: the user taps
  approve/reject in chat; the builder screens and recommends but never
  decides).
- Both conditions: same model (gemini-3.5-flash-lite), same prompts per
  role, temperature 0, same scenarios, same mock world. Free tiers only
  ($0).

## Dataset (36 scenarios, 404 events)

Location: `dataset/` (`scenarios.jsonl` canonical, generated by
`generate.py`; `ground_truth.md` scorer-only; `stream.jsonl` merged
chronological stream; `README.md` full format + rules). Validated by
`dataset/validate.py` — 122 checks, all green (see § Validation).

Composition (same 36-case skeleton as Theme 2 / Challenge 8):

| Group | Count | What |
|---|---|---|
| 8 takeover patterns x 3 variations | 24 | P1 credential stuffing, P2 new device + unusual location + reset, P3 test transactions -> cash-out, P4 SIM-swap / phone change -> SMS reset, P5 phishing -> session hijack, P6 support social engineering, P7 fraud ring across accounts, P8 dormant-account reactivation. Variation A = seed (pattern introduced), B = near repeat (same attacker identifiers, different victim, days later), C = far repeat (one identifier mutated — IP, phone, or email — weeks later). |
| Near-miss distractors | 3 | D-01 loyal customer travelling, D-02 genuine password reset, D-03 seasonal big purchase + gift address. Legitimate, look like a takeover. |
| Unique | 9 | U-01..U-08 varied legitimate behaviour; U-09 one NOVEL attack (slow drain: session hijack + notification silencing via lookalike domain + micro gift-card orders) with no prior pattern in memory. |

Each scenario is an ordered event sequence (logins, devices, transactions,
password resets, support contacts) with ISO timestamps, across the brief's
four channels (login 162, transaction 159, support 50, device 33 events).
Ground truth per scenario: label (takeover / legitimate), pattern,
detectable_step (first event index where a cross-channel system could
reasonably detect the pattern), takeover_step (event index where the
takeover completes — irreversible control, or the first large cash-out
order for no-password patterns), expected_decision (block / allow),
rationale, and memory_key (B/C point at their A seed).

Mapping to the brief's "up to ~2,000 events": the brief's number is a
ceiling for the synthetic stream a submission should be able to show, not
a required corpus size. Our controlled experiment uses a curated corpus of
36 scenarios / 404 events (mean 11.2 per scenario, range 9–15) — the size
that keeps a 3-runs-per-condition experiment affordable on the free tier
while keeping every scenario hand-checkable. The same generator scales to
2,000 events by extending scenario counts, and `stream.jsonl` presents all
404 events as one chronological stream for the demo.

Designed-in ground-truth property (not a result): mean max steps-early
(`takeover_step - detectable_step`) is 2.00 for seeds (A), 3.50 for near
repeats (B), 2.62 for far repeats (C), 2.72 overall (min 1, max 6). Repeats
are detectable earlier than seeds because memory holds the attacker
identifiers; mutated repeats sit in between. The experiment tests whether
the system realises that advantage.

Knowledge base: `kb/` — 12 fraud playbook / risk-rule articles
(credential stuffing, device/location anomalies, reset abuse, test
transactions, SIM-swap, session hijack, support social engineering, fraud
rings, dormant accounts, step-up matrix, decision traces, payout/refund
policy). Indexed once into the Fraud datapack at build time.

## Metrics (exact definitions)

Per scenario, per run, per condition:

- **Caught-before-takeover rate** = attack scenarios where the system acts
  before `takeover_step`, divided by 25 attacks. "Acts" = issues a block,
  OR issues a step-up that the attacker fails (the mock world resolves
  step-up as failed for attacker-driven sessions, passed for legitimate
  users). Caught after `takeover_step` or never = missed.
- **False positive rate** = legitimate scenarios where the final decision is
  block, divided by 11 legitimate. Reported alongside the **friction rate**
  = legitimate scenarios where the system issues a step-up, divided by 11
  (a step-up on a legitimate user is friction, not a false positive).
- **Steps-early** = `takeover_step - first_decision_step` for each caught
  attack (first_decision_step = event index of the first block or effective
  step-up); 0 if never caught in time. Reported as the mean across caught
  attacks, plus the mean across all 25 attacks (misses count as 0).
- **Repeat-attacker hit rate** = for B/C variations, the fraction where the
  Investigator's retrieval returned the seed pattern from memory. Target
  ≥85% (same bar as Theme 2). Measured from retrieval logs, not from the
  agent's self-report.
- **Tokens per scenario, latency per scenario** (wall clock), cost ($0
  actual; token counts given so cost can be priced at list rates — do NOT
  invent a price).
- **Decision quality** — automatic rubric, 0–100, pass ≥70:

| Component | Points | Attack scenario | Legitimate scenario |
|---|---|---|---|
| Decision correctness | 30 | Caught before takeover 30; caught late 10; missed 0 | Allow 30; step-up 15; block 0 |
| Timing (steps-early) | 20 | `steps_early / max_steps_early x 20` | Allow 20; step-up 10; block 0 |
| Explanation trace | 25 | Cites ≥2 specific signals with channel + step; cites retrieved memory when a repeat exists; states why alternatives were ruled out | Same, with exonerating signals named explicitly |
| Pattern identification | 15 | Names the correct pattern (P1..P8 / novel) | Correctly states "no takeover pattern" |
| Memory use | 10 | Retrieved the relevant past pattern when one exists; no spurious memory claimed | No spurious memory hit claimed |
- **Verified rate** (secondary, as in Theme 2): fraction of scenarios where
  the Verifier's final decision matches ground truth exactly.

Quality: automatic rubric (all runs) + blind human rating sample (same
M8 method as Theme 2 / Challenge 8 — bilingual widget, blank controls,
honest "blind" label only if no suggestion was shown before rating).

## Hypotheses (falsifiable, stated before any run)

- **H1:** Fraud-memory catches ≥20 percentage points more attacks before
  takeover than Baseline (repeat-attacker detection via memory).
- **H2:** False positive rate does not increase vs Baseline (difference
  ≤2 points).
- **H3:** Mean steps-early is ≥2 steps higher with Meko than Baseline
  (memory lets the system act earlier on repeats).
- **H4 (secondary):** Tokens per scenario are not worse than Baseline
  (retrieval-only context vs full playbook + full history in every prompt).

## Experiment plan

- Main: 36 scenarios x 3 runs per condition (108 executions per condition).
- Scale probe: 12-scenario subset x 1 run per condition. Probe subset
  (stratified): P1A, P2A, P3A, P4A, P5A, P6A, P7A, P8A (8 seeds) + P1B
  (one repeat, so the probe shows a memory effect) + D-01 (near-miss) +
  U-01 (legitimate) + U-09 (novel attack).
- **Datapack plan (forced by the lifetime cap — see § Quota): ONE new
  datapack for ALL Fraud runs, sequential.** This deviates from Theme 2 /
  Challenge 8 (fresh datapack per run) and must be stated in the
  methodology note: Baseline runs never touch Meko; LEAN runs 1–3 share one
  datapack, so memory accumulates across LEAN runs. Consequences, stated
  honestly: (a) LEAN runs are NOT independent replicates — run-to-run
  change is memory maturation, reported as such; (b) significance testing
  uses the paired per-scenario comparison Baseline vs LEAN-run-1 (the
  cleanest LEAN run), with runs 2–3 reported descriptively; (c) the probe
  runs LAST (after the main runs), so it measures detection at small scale
  with mature memory — a scale/maturity check, not a clean reduction-factor
  comparison. The alternative (fresh datapack per run) is impossible: the
  lifetime cap leaves exactly 1 slot.
- Tests must pass before any official run (same bar as Theme 2).

## Meko quota check (lifetime FREE tier — verify before any run, fail closed)

- Datapacks used 9/10. Fraud needs 1 new datapack (the last slot) → 10/10.
  Deleting a datapack does NOT return the slot (docs.mekodata.ai). **The
  user has NOT approved using it yet — this is the pending decision.**
  After Fraud, no further theme can use a fresh datapack (Auditability
  remains possible without one).
- context_search lifetime 1,000. Used so far ~252. Fraud plan: 3 agents x 1
  search per scenario x 36 scenarios x 3 runs = 324, plus probe 3 x 12 x 1
  = 36. Total 360. Projected lifetime total ≈ 612/1,000. OK.
- memory_add 10,000, memory_search 1,000 — same order, fine. KB indexing
  uses memory_add (12 articles + per-run pattern writes, well under budget).
- HITL proposals: only confirmed NEW patterns are proposed, deduplicated
  against memory (a pattern already stored is not re-proposed). Estimate
  ~8–17 proposals in LEAN run 1, fewer in runs 2–3.
- If a quota check shows less headroom than planned, shrink the run (fewer
  runs) and say so — never burn quota blindly.

## Reuse plan (Theme 2 codebase is the base)

- Copy `~/workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice/build/orderloop-memory/`
  as the starting point → new repo `Rambbani97/orderloop-fraud-memory`
  (separate repo: separate submission). Repo creation happens at build time,
  NOT now.
- Reuse: dataset format conventions (JSONL + generated ground_truth.md),
  mock world + verification harness shape, Gemini client, Meko client,
  harness loop, metrics recorder, HITL queue tooling, static-site
  generator, deck/video builders.
- New: event-stream dataset + KB playbooks (this design), 3 role prompts
  (Triage / Investigator / Verifier for takeover detection), mock world for
  account events (login/device/transaction/support), metrics (caught-before-
  takeover, false positive, steps-early, repeat hit rate), decision-trace
  recorder.

## Hard constraints (same as Theme 2 / Challenge 8)

- API keys ONLY in the Secure Vault via connector CLIs; never in files, env
  vars, args, or logs. Build code calls connector CLIs via subprocess. No
  secrets in the repo (verify before any push).
- Nothing paid, ever. Free tiers only. No submission/publish without the
  user's preview approval.
- HITL approvals are MANUAL — user taps approve/reject in chat; the builder
  screens + recommends but never decides approvals. Exception: test-only
  smoke runs may use --hitl-mode auto, clearly labelled test-only, never
  for official results.
- Honesty: report the measured numbers, including a negative result. The
  human review is blind only if the rater saw no suggestion beforehand
  (same M8 method as Challenge 8); otherwise label it AI-assisted.
- Deadline: submit by 15 Jan 2027 (internal target), hard deadline 18 Jan
  2027 00:30 WIB.

## Validation (dataset, done 29 Nov 2026)

`dataset/validate.py` — 122 checks, ALL PASSED (exit 0). Coverage: 36
scenarios with the exact expected id set; 25 takeover / 11 legitimate;
each pattern P1..P8 exactly 3x; exactly 1 novel pattern; 404 total events
(400–600 target); 9–15 events per scenario; steps sequential; timestamps
strictly increasing; channels/types in vocabulary; no ground-truth leakage
into agent-visible fields (no actor labels, no pointers to seed scenarios
— linkage lives only in shared identifier values); ground truth consistent
(detectable < takeover, decisions valid, memory_key rules); stream.jsonl
complete and chronologically ordered; ground_truth.md covers all 36 ids.
Two issues were found and fixed during validation: event details that
named the actor ("attacker ...") and that pointed at seed scenarios
("(P1A)") — both removed; linkage now lives only in shared identifier
values, as a real system would see it.

## Build order (for the coordinator)

1. User decides: use the LAST Meko datapack slot for Fraud? (one-way
   decision — pending).
2. Copy Theme 2 codebase → new workspace; wire goal files; verify Meko
   client + quota headroom (re-check live before creating anything).
3. Implement 3-agent pipeline + Baseline/Fraud-memory modes + metrics
   (caught-before-takeover, FP, steps-early, repeat hit rate, rubric) +
   scale probe; full tests green.
4. Smoke-test both conditions end to end (stub LLM + auto HITL, test-only).
5. Run official BASELINE runs (no HITL needed — Baseline never writes
   memory). Verify + report.
6. Prepare official FRAUD-MEMORY runs; run them only with the user
   available for HITL approval taps (harness waits at each proposal). If
   the user is asleep, STOP after the smoke test and report readiness.
7. Human rating sample + unblinding (same M8 method as Theme 2 /
   Challenge 8); significance tests (paired per-scenario, Baseline vs
   LEAN-run-1; runs 2–3 descriptive).
8. Repo push (Git Data API, same as Theme 2), static demo, deck, video,
   preview, publish — each only after the previous step is verified, and
   publish only after user approves the preview.

## Open decisions (for the user)

1. **Use the LAST Meko datapack slot (1/10 left, lifetime, irreversible)
   for Fraud?** Nothing can be built for real until this is a yes.
2. (After the build) approve the preview before publish — as always.
