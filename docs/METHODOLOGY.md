# Methodology

Experiment design for ContextCon Challenge 3: Remember the Attacker.
Full dataset rationale is in `fraud/fraud-detection-design.md` (the
design record); this file is the public, reproducible version.

## Question

Does shared memory (Meko) let detection agents catch account takeovers
before they complete — spotting the repeat attacker earlier — without
raising false positives, and at what token cost?

## Design — controlled comparison, everything locked except memory

| | Baseline | Fraud-memory |
|---|---|---|
| Memory | none (full 12-article KB + full event history in every prompt) | Meko: 1 `context_search` per agent per scenario (3/scenario) |
| LLM | gemini-3.5-flash-lite, temperature 0 | same |
| Prompts | same per role | same + retrieved snippets only |
| KB / mock world | same 12 playbooks, same world | same |
| HITL | n/a (never writes memory) | same queue; manual approval only |

One variable: how context is shared.

## Dataset — 36 synthetic scenarios, 404 events

- **8 takeover patterns × 3 variations** — seed → near repeat → far
  repeat (24 scenarios). P1 credential stuffing, P2 new device +
  unusual location + reset, P3 test transactions → cash-out, P4
  SIM-swap / phone change → SMS reset, P5 phishing → session hijack,
  P6 support social engineering, P7 fraud ring across accounts, P8
  dormant-account reactivation. A = seed (pattern introduced),
  B = near repeat (same attacker identifiers, different victim, days
  later), C = far repeat (one identifier mutated — IP, phone, or
  email — weeks later).
- **3 near-miss distractors** (D-01 loyal customer travelling, D-02
  genuine password reset, D-03 seasonal big purchase + gift address).
  Legitimate, look like a takeover. The correct behaviour is allow
  (abstention from blocking).
- **9 unique scenarios** (U-01..U-08 varied legitimate behaviour; U-09
  one NOVEL attack — slow drain: session hijack + notification
  silencing via lookalike domain + micro gift-card orders — with no
  prior pattern in memory).
- Channels: login 162, transaction 159, support 50, device 33. Mean
  11.2 events per scenario (range 9–15). Ground truth per scenario:
  label (takeover / legitimate), pattern, `detectable_step` (first
  event index where a cross-channel system could reasonably detect the
  pattern), `takeover_step` (event index where the takeover completes),
  `expected_decision` (block / allow), rationale, `memory_key` (B/C
  point at their A seed). Ground truth lives in
  `dataset/ground_truth.md` and is **never** readable by the agent —
  only by the harness scorer.
- Validation: `dataset/validate.py` — 122 checks, all passed.
- Knowledge base: 12 fraud playbook / risk-rule articles in `data/kb/`,
  indexed once into the Fraud datapack.

## Metrics M1–M10

| # | Metric | Definition |
|---|---|---|
| M1 | Wall-clock | seconds per scenario |
| M2 | Tokens in | LLM prompt tokens |
| M3 | Tokens out | LLM completion tokens |
| M4 | Total tokens | M2 + M3 |
| M5 | Steps | mock operations executed |
| M6 | Tool calls | count by tool/op |
| M7 | Retrieval | hit / miss / correct abstention / false reuse (from retrieval logs) |
| M8 | Quality | rubric 0–100, pass ≥ 70 |
| M9 | Escalation | escalated to human, with reason |
| M10 | Cost | $0 on free tiers (token counts given so cost can be priced at list rates — no price invented) |

**M8 — automatic rubric** (decision 30 + timing 20 + trace 25 +
pattern 15 + memory use 10):

| Component | Points | Attack scenario | Legitimate scenario |
|---|---|---|---|
| Decision correctness | 30 | Caught before takeover 30; caught late 10; missed 0 | Allow 30; step-up 15; block 0 |
| Timing (steps-early) | 20 | `steps_early / max_steps_early × 20` | Allow 20; step-up 10; block 0 |
| Explanation trace | 25 | Cites ≥2 specific signals with channel + step; cites retrieved memory when a repeat exists; states why alternatives were ruled out | Same, with exonerating signals named explicitly |
| Pattern identification | 15 | Names the correct pattern (P1..P8 / novel) | Correctly states "no takeover pattern" |
| Memory use | 10 | Retrieved the relevant past pattern when one exists; no spurious memory claimed | No spurious memory hit claimed |

**Primary metrics.** Caught-before-takeover rate = attacks acted on
before `takeover_step`, divided by 25 attacks ("acts" = a block, or a
step-up the attacker fails). False positive rate = legitimate
scenarios blocked, divided by 11. Friction rate = legitimate
scenarios given a step-up, divided by 11 (a step-up on a legitimate
user is friction, not a false positive). Steps-early =
`takeover_step − first_decision_step` for each caught attack (0 if
never caught in time). Repeat-attacker hit rate = B/C variations
where the Investigator's retrieval returned the seed pattern (target
≥85%), measured from retrieval logs.

**Human review.** Blind human rating of a 72-item stratified sample
(12 per run, 36 BASE + 36 FRAUD; seed 20261130), rated by one human
reviewer against ground truth in a bilingual widget with blank
controls. **TRUE BLIND**: the reviewer saw no assistant score or
suggestion before rating. Report it as blind human rating. Results:
human BASE 76.53 vs FRAUD 76.67 (gap +0.14); pass BASE 77.8% vs
FRAUD 83.3%; human-vs-auto pass agreement 52/72.

## Runs

3 runs per condition (6 runs × 36 = 216 scenario executions).
Scenarios replay in file order (seeds before their repeats). **One
datapack is shared across all FRAUD runs, sequentially** — FRAUD runs
are NOT independent replicates; run-to-run change is memory
maturation. Significance testing uses the paired per-scenario
comparison Baseline vs FRAUD-run-1 (the cleanest FRAUD run); runs 2–3
are reported descriptively. Unit of analysis: scenario (n=36) — the 3
runs solve the same 36 scenarios, so 108 run-observations are NOT
independent.

## Hypotheses (stated before any run) and outcomes

- **H1:** FRAUD catches ≥20 percentage points more attacks before
  takeover than Baseline. **NOT MET:** caught 0.907 → 0.947 (+~4pp).
- **H2:** False positive rate does not increase (≤2pp). **MET:** FP 0
  in both conditions.
- **H3:** Mean steps-early ≥2 steps higher with Meko. **NOT MET:**
  2.74 → 3.20 (+0.46).
- **H4:** Tokens per scenario not worse than Baseline. **MET — and
  then some:** 24,068 → 5,322 per scenario (4.52× cheaper, 36/36
  scenarios cheaper).

## Official results (pooled, 3 runs × 36)

| | BASE | FRAUD (pooled) |
|---|---|---|
| Auto quality (M8) | 87.37 | 84.26 |
| Pass ≥70 | 99/108 (91.7%) | 98/108 (90.7%) |
| Caught-before-takeover | 0.907 | 0.947 |
| False positives | 0 | 0 |
| Steps-early (mean) | 2.74 | 3.20 |
| Tokens / scenario | 24,068 | 5,322 |
| Seconds / scenario | 14.24 | 39.68 |
| Meko searches (total) | 0 | 324 |
| Protocol violations | 0 | 0 |
| Cost | $0 | $0 |

Per-run FRAUD: run 1: quality 84.44, caught 0.96, steps-early 3.17,
pass 33/36; run 2: 85.41, 0.96, 3.21, 33/36; run 3: 82.92, 0.92,
3.22, 32/36. Per-run BASE: run 1: 89.70, 0.96, 2.62, 34/36; run 2:
86.41, 0.88, 2.82, 33/36; run 3: 86.00, 0.88, 2.77, 32/36.

Significance (paired per-scenario, Baseline vs FRAUD-run-1, bootstrap
95% CI with 10,000 resamples, seed 20261130; human via Welch t-test):
auto quality gap −3.11, 95% CI [−8.09, 1.43], p=0.2065 — **not
significant**; tokens −18,746, p=6.5e-53 — **significant**; human gap
+0.14, p=0.9709 — **not significant**. Full tests:
`results/significance.json`; pooled table:
`results/results-table.json`.

## What the numbers do NOT show (honest limitations)

- **Repeat-hit rate 0.125: only ONE pattern (P1) ever entered
  memory.** The Investigator almost always labels P1 or none (pattern
  accuracy 0.389–0.444 per run) — a labelling collapse, not a
  retrieval success. The memory mechanism was barely exercised; H1 and
  H3 were not met. Per the hard rule (hit rate < 70% → savings must
  not be presented as a memory effect), the token saving below is NOT
  presented as a memory effect.
- **The token saving is NOT a memory effect.** It comes from
  retrieve-only prompting vs stuffing the full 12-article KB + full
  event history into every Baseline prompt. FRAUD is cheaper because
  its prompts are shorter, not because memory helped it decide.
- **Unique scenarios are the weakest for both conditions** (human
  BASE 65.56, FRAUD 71.11) — novel attacks with no pattern in memory.
- **Small N.** 36 scenarios, 25 attacks. Report ranges, not just
  means, and never over-claim from one run.
- **FRAUD is slower per scenario** (39.68s vs 14.24s): retrieval calls
  cost wall-clock time even as they save tokens.

## Threats to validity

- **Synthetic data.** Real fraud is messier; the dataset is a
  controlled stand-in, not a claim about production detection.
- **Stub LLM ≠ Gemini.** Smoke-test numbers come from a keyword-driven
  stub; official numbers come only from Gemini runs.
- **Shared datapack.** FRAUD runs 1–3 are not independent; memory
  matures across runs (see Runs).
- **Meko retrieval is a black box.** Embedding/reranker internals are
  not published; report match_quality as observed, do not claim a
  mechanism.
- **Human rating is one reviewer, coarse quick-tap scale** (mostly
  50/70/85): precise for the comparison (same rater, same scale, both
  conditions) but not for small differences.
- **Cost is $0 actual on free tiers.** Token counts are given so cost
  can be priced at list rates — no price invented.
