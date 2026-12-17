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

## Retrieval tuning — Langkah 2 (11 Dec 2026, after the official runs)

DRAFT — implemented in code, validated only on an 8-seed live smoke (see
below). Not yet applied to a full re-run. Root cause (diagnosis, Langkah
1): the memory was nearly empty — only P1 ever passed the HITL gate — so
the Investigator's top-5 retrieval was dominated by the single P1 memory
and the agent anchored on it (FRAUD labelled the attack pattern correctly
on only 11/75 attacks, 0.147, vs BASE 0.427, which received all 12 KB
articles). The gate required verified + pattern-correct, so P2–P8 never
reached the approver at all.

**Change 1 — identifier-gated memory display + split investigator
retrieval** (`app/agents.py`: `_extract_identifiers`,
`gate_memory_hits`, `_assemble_investigator_context`). The
Investigator's Meko query now carries ONLY the attacker identifiers
(IP, device fingerprint, email, phone — phone extraction is new), and a
pattern memory is displayed ONLY when ≥1 identifier matches it exactly
(a shared /24 or a similar-looking email does NOT count; P1C still
matches via its unchanged fingerprint and attacker email after its IP
rotated). The KB comes from a separate LOCAL lookup (`LocalKB.search`,
no Meko call) queried by triage-signal order. Still exactly one Meko
`context_search` per agent per scenario (3/scenario) — protocol check
and quota math unchanged. Triage/verifier keep the single full-scenario
query: residual anchoring path (triage's `pattern_guess` still reaches
the Investigator via the handoff) is known and documented in code.

**Change 2 — closed-set pattern cards** (`app/agents.py`:
`PATTERN_CARDS`, appended to every Investigator prompt in BOTH
conditions so the comparison stays fair). One line per pattern (P1–P8,
plus `novel`/`none`), distilled from `kb/` playbooks 01–09; labelling
becomes classification over 8 known classes, and a retrieved memory
corroborates a label but never decides it. Cost: the cards are ~2.2K
chars (~500–600 tokens by chars/4); the exact per-scenario Investigator
input-token delta is measured in the smoke below.

**Change 3 — HITL proposals decoupled from the investigator label
(DEFAULT OFF, behind `--hitl-decouple-label`)** (`app/harness.py`,
`app/hitl.py`, `scripts/approve_pending.py`). OFF by default: the gate
is unchanged (verified + pattern-correct only). When ON: every
verified-caught attack seed is proposed with its label marked CANDIDATE,
and the approver may correct it (`approve_pending.py approve <item>
--label P1..P8|novel`; the corrected label — not the agent's guess — is
what is written to Meko; the correction is audit-logged; `list` prints
the pattern cards so the correction is judged against the same
definitions). **Cluster dedup is always on, independent of the flag:**
a pattern already approved/pending in the queue is never re-proposed
(fixes the P1A duplicates of FRAUD2/FRAUD3; a *rejected* item does not
block a later proposal). Activation changes the HITL contract — the
labelling burden moves from the agent to the human approver — and needs
the user's explicit approval; it is NOT activated by this change.

**Known recall cost of the gate:** of the 16 repeats, 15 share ≥1
identifier with their seed and still gate through; P8C (far repeat:
attacker rotated fingerprint AND IP) shares none and is now a miss BY
DESIGN. Repeat-hit ceiling under the gate is therefore 15/16 (0.9375)
on retrieval, before labelling is even considered.

**Quota limitation (lifetime FREE tier).** `context_search` stood at
~810/1,000 before this tuning (reconstructed from logs; the ~252 figure
in the design doc is stale). The 8-seed live smoke cost 24 searches
(8 scenarios × 3), leaving ~166. One full FRAUD re-run costs 108
searches and fits exactly once; a second full run, or a BASE+FRAUD pair
(BASE costs 0), does not fit alongside it. Any re-run plan must pick
ONE full FRAUD run (plus optional repeats, which cost the same 108
each and do not fit) and say so in the report. No new datapack may be
created (10/10 used, lifetime).

**Live smoke (8 seeds, Gemini gemini-3.5-flash-lite + real Meko,
11 Dec 2026, run FRAUD4, `results/smoke-tuning2/`).** Command:
`MEKO_DATAPACK_ID=961f006c-cc70-4060-bf7e-bb658895534f ./.venv/bin/python
scripts/run_experiment.py --condition FRAUD --run 4 --llm gemini --meko
real --llm-pace 2 --hitl-mode manual --no-hitl-wait --only-ids
P1A,P2A,P3A,P4A,P5A,P6A,P7A,P8A --results-dir results/smoke-tuning2`.
Seed-pattern correct: **6/8** (P1A, P3A, P4A, P5A, P6A, P8A), up from
1/8 in FRAUD run 1 (target was ≥3/8 — met). Still wrong: P2A→P1 and
P7A→P1 (both fall back to P1 — residual anchoring, most plausibly via
triage's `pattern_guess` reaching the Investigator in the handoff; the
Investigator's own memory was gated out for both, so the P1 came from
elsewhere). Caught-before-takeover 8/8, steps-early mean 3.12 (range
1–5), auto quality mean 96.25, 0 protocol violations. Investigator
input tokens mean 2,259/scenario vs 1,670 in FRAUD run 1 seeds (+589 —
inside the 500–800 estimate; P1A highest at 2,886 because its P1 memory
was correctly shown). Total tokens mean 6,553/scenario vs 5,570 in
FRAUD run 1 seeds (+983). `context_search` used: **24/24 budget**
(8 scenarios × 3, one per agent — the split added zero Meko searches).
HITL: 6 proposals left PENDING in `results/smoke-tuning2/hitl_queue.json`
(P1A, P3A–P6A, P8A; all pattern-correct, none candidate); P2A/P7A were
not proposed (gate OFF, mislabelled — as designed). **Nothing was
written to the datapack as memory: 0 `memory_add` calls** (manual mode
never writes; the official `results/hitl_queue.json` is untouched).
The harness did log 6 minimal decision-only conversation turns (one per
proposed seed, pre-existing behaviour) plus 8 `track_token_usage` calls
— no pattern memory was created. The smoke queue must be left pending,
not approved: approving from it would pre-seed P3–P8 into the datapack
and change the conditions of any later full re-run.

## Retrieval fix — Fase 1 (11 Dec 2026, after the Langkah 2 smoke)

DISCLOSURE — 5 auto-captured stub memories in the datapack. The smoke
above also planted 5 stub memories in `orderloop-fraud-1` (verified by
read-only `memory_get_all`, 11 Dec 2026 — the datapack still holds
exactly 6 memories: P1 + the 5 stubs, nothing added or removed). The
mechanism: the harness logs one minimal decision-only conversation turn
per HITL proposal (`conversation_capture`), and Meko auto-extracts a
fact memory from every recorded turn. Each stub is an empty shell —
no pattern label, no attacker identifiers, no signal sequence — just
the auto-extraction phrasing "referenced a topic titled 'Scenario
P?A: account-security event stream'". One of them (P4A,
`f05be254-d025-4d53-b111-e9eb382d164a`) even fabricates a link that
never happened: "this appears related to the previously mentioned
'Scenario P3A'". The 5 stubs, by scenario and id:

| Scenario | Stub memory id |
|---|---|
| P3A | `5d44a22b-c292-4ecf-b1ed-262c1924e9fb` |
| P4A | `f05be254-d025-4d53-b111-e9eb382d164a` (fabricated "related to P3A") |
| P5A | `9848d165-ea02-483b-bd04-b80ba9c2dab9` |
| P6A | `b7de8cc1-d03b-4f6f-97d7-937b729672e0` |
| P8A | `4a905cff-c53f-424b-bc9c-3d373c86972c` |

P1 (`b17df3a8-716b-41e7-8d30-e0fb6926604b`, HITL-approved, FRAUD1) is
unaffected and must stay intact. The stubs are NOT deleted: deletion
is irreversible, does not refund quota, and would destroy the audit
trail. They are filtered at retrieval instead.

**Fix 1 — stub denylist + text filter** (`app/meko_client.py`:
`BLOCKED_STUB_MEMORY_IDS`, `is_blocked_memory_hit`,
`filter_blocked_memory_hits` — the single canonical definition).
Applied at the retrieval-normalisation layer every real-client path
funnels through (`MekoCLIClient._normalize_memory_hits`, used by both
`context_search` and `memory_search`), mirrored in the
`FakeMekoClient` test double, and re-applied as defence-in-depth in
`app/agents.py` at prompt assembly (general Triage/Verifier path and
the Investigator path, before the identifier gate — a stub doctored
to contain an identifier would otherwise pass the gate). A hit is
dropped when its id is one of the 5 stub UUIDs OR its text matches
"referenced a topic titled 'Scenario" (case-insensitive), so a future
stub with a new id is still caught. `memory_get_all` is deliberately
NOT filtered — it is the admin/audit read path used to verify the
datapack contents. Tests: `tests/test_stub_denylist.py` (20 tests,
offline, 0 Meko quota; full suite 137 passed, 117 pre-existing + 20
new).

**Fix 2 — conversation capture kill-switch** (`app/harness.py`:
`Harness.conversation_capture_enabled`, default `True`;
`scripts/run_experiment.py`: `--no-conversation-capture`). When the
flag is on, the harness records no conversation turn at all, so Meko
cannot auto-extract new stubs from the run. Default behaviour is
unchanged. **The re-run MUST use `--no-conversation-capture`.**

**Pre-launch state (11 Dec 2026, verified read-only, 0
`context_search` spent in this phase):** datapack exactly 6 memories
(P1 + 5 stubs); smoke queue `results/smoke-tuning2/hitl_queue.json`
still 6 items pending, untouched; `--hitl-decouple-label` flag still
present and default OFF; `context_search` quota could NOT be verified
live — no usage/quota tool exists in the Meko MCP surface or the
connector's allow-list (`project_stats` is server-side but blocked by
the connector and must not be enabled for this), so the ~166
remaining figure from the Langkah 2 section stands as a
reconstruction, not a live reading. No `context_search` was spent
while preparing this fix, so the reconstruction is unchanged.

## FRAUD5 re-run — 11 Dec 2026 (tuning + decouple-label ON)

One full 36-scenario re-run after the tuning above, with change 3
activated by explicit user approval (`--hitl-decouple-label`) and
`--no-conversation-capture` on. Same datapack `orderloop-fraud-1`
(no new datapack), same model (Gemini `gemini-3.5-flash-lite`,
temperature 0), manual HITL. The run executed in segments across the
day (paused/resumed around human approvals; `--resume` appends to the
same JSONL, no scenario re-run). Data: `results/run-FRAUD5.jsonl` +
`run-FRAUD5-summary.{json,csv}`. Cost: 108 `context_search`
(36 × 3), $0.

HITL approvals during the run (all by the human approver):
P3A, P4A, P5A (label corrected to P5), P6A, P8A, and U-09 (label
corrected to `novel`, after the final scenario). P2A and P7A were
never proposed — the Investigator anchored on P1 for both
(`duplicate_skipped`), so P2/P7 memory was never planted. Datapack
after the run: P1, P3, P4, P5, P6, P8, novel U-09 (+ the 5 filtered
stubs, still present, still denylisted; capture-off produced no new
stubs).

| Metric | FRAUD1–3 pooled | FRAUD5 |
|---|---|---|
| Repeat-hit rate | 0.125 | **0.250** (4/16: P1B, P1C, P6B, P6C) |
| Caught-before-takeover | 0.947 | 0.800 (20/25) |
| False-positive rate | 0 | 0 (0/11 legitimate) |
| Friction | 0 | 0 |
| Pattern accuracy | 0.407 | 0.722 (26/36) |
| Quality-auto mean | 84.26 | 82.7 |
| Tokens / scenario | 5,322 | 7,104 |
| Meko searches | 324 (3 runs) | 108 |
| Protocol violations | 0 | 0 |

Per-pattern repeat outcomes (16 repeats): P1B/P1C caught, retrieval
hit, memory used. P2B/P2C caught on signals, retrieval miss, no
memory. P3B/P3C caught, retrieval miss (pattern cards). P4B/P4C
**missed** (allow) — they ran before the P4 approval landed, i.e.
approval timing, not retrieval failure. P5B/P5C caught, memory used
(retrieval miss by the `m7` definition). P6B caught, retrieval hit,
memory used; P6C retrieval hit but decision allow — **missed despite
the memory being found**. P7B/P7C **missed**, no memory (anchoring).
P8B/P8C caught, retrieval miss (pattern cards/signals).

Honest reading: repeat-hit doubled (0.125 → 0.250) and pattern
accuracy rose (0.407 → 0.722), so the labelling bottleneck that
starved the memory loop in FRAUD1–3 is partly fixed — six patterns
plus one novel now live in memory instead of one. But the caught
rate went **down** vs the pooled FRAUD1–3 figure (0.800 vs 0.947;
single run vs pooled three, and five misses are individually
explained above), and several repeat catches came from pattern
cards/signals rather than retrieval hits, so the gain cannot be
credited to memory alone. Hypothesis H1 (+20 pp caught vs BASE)
remains unmet and is structurally capped: BASE caught is already
0.907, leaving at most +9.3 pp. What FRAUD5 establishes is narrower:
with a working labeller and approver-corrected labels, the memory
loop actually runs — repeats after approval (P5B/C, P6B) were caught
using planted memory — while anchoring on P1 (P2, P7) and
memory-found-but-not-acted-on (P6C) are the remaining failure modes.

## FRAUD6 replication — 18 Dec 2026

One replication of the FRAUD5 configuration (`--hitl-decouple-label`,
`--no-conversation-capture`, manual HITL, same datapack
`orderloop-fraud-1`, Gemini `gemini-3.5-flash-lite`, temperature 0).
The datapack started with the seven FRAUD5 patterns (P1, P3–P6, P8,
novel U-09) plus the five denylisted stubs. The run was interrupted
by a service restart at scenario 30/36 and finished with `--resume`
(no scenario re-run; 108 `context_search` total, $0). Data:
`results/run-FRAUD6.jsonl` + `run-FRAUD6-summary.{json,csv}`.

Approver decisions (human approver, judged against the pattern
cards and the signal sequence): P1A, P3A, P4A, P5A, P6A, P8A and
U-09 rejected as duplicates (the pattern was already in memory from
FRAUD5; U-09's candidate label `none` was judged wrong on the
signals — session-cookie reuse + support-domain email change +
gift-card drain is the novel U-09 pattern, already planted).
P7A approved with label corrected P1 → P7: the investigator
anchored on P1, but identifiers fp-77c2 / 103.152.118.44/.51 recur
across P7A–C, which is the fraud-ring card. P7 was planted for the
first time. P2 was never proposed (P2A labelled `none`; P2B/C
anchored on P1/P3).

| Metric | FRAUD1–3 pooled | FRAUD5 | FRAUD6 |
|---|---|---|---|
| Repeat-hit rate | 0.125 | 0.250 (4/16) | 0.000 (0/16) |
| Caught-before-takeover | 0.947 | 0.800 (20/25) | 0.800 (20/25) |
| Repeat scenarios caught | — | 11/16 | 12/16 |
| False positives | 0 | 0/11 | 0/11 |
| Pattern accuracy | 0.407 | 0.722 | 0.806 |
| Quality-auto mean | 84.26 | 82.7 | 85.3 |
| Tokens / scenario | 5,322 | 7,104 | 4,788 |

Paired per-scenario tests FRAUD5 vs FRAUD6 (exact McNemar):
caught-before-takeover discordant 3 vs 3, p = 1.0; repeat-hit
discordant 4 vs 0, p = 0.125. Combined FRAUD5+6 repeat-hit is
4/32 = 0.125 — identical to FRAUD1–3 pooled.

Diagnosis of the zero repeat-hit: the hit metric requires the
seed memory to be returned by retrieval, displayed under the
identifier gate, and self-reported as used by the Investigator
(`used_memory` in its plan). In FRAUD6, 15/16 repeats have
`memory_id` null (seed memory never returned/displayed) and 1/16
(P1B) returned the P1 memory (`b17df3a8…`, the same memory that
produced a hit in FRAUD5) but the Investigator did not claim use.
The four FRAUD5 hits (P1B, P1C, P6B, P6C) all missed in FRAUD6.
Retrieval ranking and the use-attribution step are therefore the
unstable link; labelling (0.722 → 0.806) and planting (8 patterns)
replicated, and repeat catches held (11/16 → 12/16) on pattern
cards and signals alone. Tokens fell because less memory context
was surfaced. Conclusion: the FRAUD5 claim narrows further —
"with a working labeller, patterns get planted" replicates;
"planted patterns get retrieved and used on repeats" does not.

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
