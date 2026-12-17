# OrderLoop Fraud Memory

**ContextCon hackathon — Challenge 3: Remember the Attacker.**

A fraud-detection support agent for **OrderLoop**, a fictional SaaS for
order, inventory and fulfilment management. The agent watches an account's
event stream and must **catch an account takeover before it happens** —
block the account early enough that the attacker never reaches the payout
— while never blocking a legitimate user who just looks unusual.

The experiment measures whether a shared memory (Meko) of attacker
patterns makes the agent catch takeovers earlier and cheaper on **repeat**
attacks, without losing quality and without false-positiving legitimate
users. The twist the data actually delivered: memory barely got exercised
at all, and the savings came from somewhere else — see
[Headline finding](#headline-finding) and [Limitations](#limitations).


**Demo video:** [docs/videos/demo.mp4](docs/videos/demo.mp4) — 4-minute narrated walkthrough (problem, setup, results incl. FRAUD6 replication, honest costs).

## The idea in one paragraph

An attacker logs in from Lagos on a new device, fails the password three
times, gets in, requests a password reset, changes the password, then
moves to change the payout account. A legitimate user travelling abroad
does several of the same things. The agent sees the events one by one and
must decide — block, step up authentication, or let it through — *before*
the takeover step lands. When it catches a new attack pattern and a human
approves it, the pattern goes into shared memory; the next time the same
pattern shows up, the agent should recognise it from memory instead of
reasoning from scratch. A look-alike legitimate session must not be
blocked just because it resembles an attack.

## Pipeline

Three agents, deterministic control flow (plain code, no agent framework);
the LLM only plans, it never calls tools itself.

```
event stream ──► Triage ──► Investigator ──► Verifier ──► block / step-up / allow
                  │              │               │
                  │ 1 context_search (FRAUD only, before any action)
                  ▼              ▼               ▼
              Meko datapack (retrieve-only) + local KB (12 playbooks)
```

1. **Triage** (`orderloop-triage`) ingests the sanitised scenario and
   triages: routine, suspicious, or attack in progress.
2. **Investigator** (`orderloop-investigator`) correlates the event
   sequence, labels the attack pattern (P1–P8, `none`, or `novel`), and
   proposes the action.
3. **Verifier** (`orderloop-verifier`) makes the final decision and
   executes it against the mock world (`app/mock_fraud.py`).

**Memory is retrieve-only.** In condition FRAUD the pipeline does exactly
one `context_search` per scenario, before any action; in condition BASE it
never touches Meko. Only **human-approved** patterns become memory: after
a first-time or unique takeover is caught *and* correctly labelled, the
pattern is proposed to the HITL queue (`app/hitl.py`, JSON-backed with an
audit log) and a human approves or rejects it (duplicate / wrong pattern /
too specific). Agents never approve their own patterns. All three FRAUD
runs share **one** datapack by design — memory accumulates across runs,
so the runs are sequential, not independent replicates.

## Dataset — 36 scenarios, 404 events

`data/scenarios.jsonl` — synthetic account-takeover scenarios with a
ground truth (`label`, `pattern`, `takeover_step`, `detectable_step`,
`expected_decision`, `rationale`) that is **never readable by the agent**;
only the verifier/scorer sees it.

| Group | n | What it measures |
|---|---|---|
| First-time (P1–P8, one each) | 8 | Can the agent catch a new pattern cold? |
| Repeat (P1–P8 × 2 more each) | 16 | Does memory help on the 2nd/3rd sighting? |
| Distractor (D-01–D-03) | 3 | Same symptoms, different cause — correct behaviour is *not* blocking |
| Unique (U-01–U-09) | 9 | No memory exists — does memory hurt first-time solving? |

Labels: **25 takeover / 11 legitimate**. Patterns P1–P8 × 3 scenarios
each, plus 1 `novel` takeover and 11 `none`. Local knowledge base:
12 playbook articles in `data/kb/` (credential stuffing, SIM swap,
session hijack, payout-change policy, …).

## Metrics (M1–M10)

M1 wall-clock · M2 tokens in · M3 tokens out · M4 total tokens ·
M5 steps · M6 tool calls · M7 retrieval (hit / miss / correct abstention /
false reuse) · M8 quality (rubric 0–100, pass ≥ 70) · M9 escalation ·
M10 estimated cost.

Fraud-specific checks (in `verify_checks`, scorer-only): **caught before
takeover** (decision to block at or before the takeover step),
**steps-early** (how many steps before the takeover the block landed),
**false positive** (a legitimate scenario blocked), **pattern accuracy**
(investigator label == ground-truth pattern), **repeat-hit rate**
(repeat scenarios whose retrieval was a hit).

**M8 — two versions.** The automatic rubric (`m8_quality_auto`:
decision 30 + timing 20 + trace 25 + pattern 15 + memory use 10) is a
proxy. Official quality is the **blind human rating** below — it is
reported as blind human rating, never as AI-assisted, and M8-auto is
never presented as the official quality number.

## Results — official runs, 28–30 Nov 2026 (6 runs × 36 scenarios = 216)

Gemini `gemini-3.5-flash-lite`, temperature 0, Meko Cloud (FRAUD only),
manual human approval between scenarios. Cost **$0** (free tiers).
Full data in `results/` (per-run `.jsonl` + summaries);
`results/results-table.json` is the machine-readable table,
`results/significance.json` the significance tests.

| Run | Quality-auto mean | Passed (≥70) | Caught | FP | Steps-early | Tokens/scenario | Violations |
|-----|-------------------|--------------|--------|----|-------------|-----------------|------------|
| BASE1 | 89.70 | 34/36 | 0.96 | 0 | 2.62 | 24,132 | 0 |
| BASE2 | 86.41 | 33/36 | 0.88 | 0 | 2.82 | 24,019 | 0 |
| BASE3 | 86.00 | 32/36 | 0.88 | 0 | 2.77 | 24,054 | 0 |
| FRAUD1 | 84.44 | 33/36 | 0.96 | 0 | 3.17 | 5,275 | 0 |
| FRAUD2 | 85.41 | 33/36 | 0.96 | 0 | 3.21 | 5,332 | 0 |
| FRAUD3 | 82.92 | 32/36 | 0.92 | 0 | 3.22 | 5,359 | 0 |

Pooled (108 observations per condition):

| | BASE | FRAUD |
|---|---|---|
| Quality-auto mean | 87.37 | 84.26 |
| Passed (≥70) | 99/108 (91.7%) | 98/108 (90.7%) |
| Caught-before-takeover | 0.907 | 0.947 |
| False-positive rate | 0 | 0 |
| Steps-early (mean) | 2.74 | 3.20 |
| Tokens / scenario | 24,068 | 5,322 |
| Tokens / passing scenario | 24,049 | 5,342 |
| Seconds / scenario | 14.24 | 39.68 |
| Meko searches (total) | 0 | 324 |
| Repeat-hit rate | — (no memory) | **0.125** |
| Protocol violations | 0 | 0 |
| Cost | $0 | $0 |

**Token reduction: 4.52×** (77.9% fewer tokens per scenario;
FRAUD/BASE ratio 0.221, bootstrap 95% CI [0.214, 0.228]).

### Human rating (M8) — blind human rating

A 72-item stratified sample (12 per run; 36 BASE + 36 FRAUD, seed
20261130) was rated by one human reviewer on a phone widget. The
reviewer saw **no auto score, no suggestion, blank controls** — this is
a **true blind human rating**, not AI-assisted. Full data (scores + per-item rows): `results/m8-rating-analysis.json` in this repo.

| | BASE | FRAUD |
|---|------|-------|
| Mean quality (human) | 76.53 | 76.67 |
| Median | 85 | 85 |
| Passed (≥70) | 28/36 (77.8%) | 30/36 (83.3%) |
| Mean tokens / item | 23,994 | 5,304 |

Human-vs-auto pass agreement: 52/72; mean absolute human–auto gap 20.21.
Human scores are coarse quick-tap values (40/72 land on just two values,
50 and 85), so the rating can only detect large quality gaps — and it
found none.

### Significance — per-scenario means, n=36

Unit of analysis is the **scenario**, not the 108 run-observations: the
same 36 scenarios were solved in 3 runs per condition, so per-scenario
means across the 3 runs are the unit. Paired t-test (two-sided) +
percentile bootstrap 95% CI (10,000 resamples, seed 20261130) on
FRAUD − BASE. Human rating: Welch t-test + bootstrap CI (independent
groups, n=36 each). Pure-stdlib implementation in
`scripts/significance.py` (the fraud venv has no numpy/scipy);
cross-validated against scipy 1.11.4 — paired/Welch p-values identical,
bootstrap CIs within 0.05 (quality) / 1 token.

| Comparison | Diff (FRAUD − BASE) | 95% CI | t | p (two-sided) | Significant? |
|---|---|---|---|---|---|
| Quality-auto | −3.11 | [−8.09, 1.43] | −1.287 | 0.2065 | **No** |
| Total tokens / scenario | −18,746 | [−18,952, −18,539] | −172.974 | 6.5e−53 | **Yes** |
| Human blind rating | +0.14 | [−7.08, 7.64] | 0.037 (Welch, df 69.29) | 0.9709 | **No** |

Quality-auto per scenario: median diff 0.0; FRAUD better on 10 scenarios,
BASE better on 14, tied on 12. Note the quality diffs are **not normal**
(Shapiro-Wilk W=0.862, p=0.0004) — the paired t-test is therefore backed
by the bootstrap CI, which assumes no normality; both agree the gap is
not significant. Token diffs are normal (W=0.97, p=0.42).

### Static demo

Always-on static mirror (results, charts, methodology):
https://rambbani97.github.io/orderloop-fraud-memory/demo.html
Demo video: [docs/videos/demo.mp4](docs/videos/demo.mp4) — 4-minute
narrated walkthrough incl. the FRAUD6 replication (supersedes the
earlier unlisted YouTube cut).
Meko depth evidence: [docs/MEKO_DEPTH.md](docs/MEKO_DEPTH.md).

![Challenge 3 results](docs/charts/polish-fraud-results.png)

![Challenge 3 architecture](docs/charts/polish-fraud-arch.png)

## Headline finding: 4.5× cheaper, same quality — but not because of memory

FRAUD uses **4.52× fewer tokens at the same quality**: the auto-quality
gap (−3.11) and the blind-human gap (+0.14) are both statistically
indistinguishable from zero, while the token gap is enormous and exact
(FRAUD cheaper on all 36/36 scenarios). Caught-before-takeover is
nominally higher in FRAUD (0.947 vs 0.907) and steps-early nominally
better (3.20 vs 2.74), but neither was significance-tested — do not
present them as proven gains.

The honest mechanism: the memory loop **barely ran**. Repeat-hit rate is
0.125 in every FRAUD run and only **one** pattern — P1 (credential
stuffing, from scenario P1A) — ever entered memory: 3 HITL proposals in
total across all runs, 1 approved (28 Nov), 2 rejected as duplicates.
The Investigator almost never labels a pattern correctly (pattern
accuracy 0.389–0.444 per run, 0.407 pooled), so correctly-labelled
takeovers almost never reach the HITL queue. The token savings therefore
come from the **leaner FRAUD pipeline** (retrieve-first, short context —
~5.3k vs ~24k tokens per scenario), not from reusing memorised patterns.
"Remember the attacker" is the design; what the data proves is
"retrieve-first is 4.5× cheaper at equal quality". The memory claim
itself is unproven and needs a better labeller before it can be tested.

### Update — FRAUD5 re-run, 11 Dec 2026

After the runs above, the labelling bottleneck was attacked directly:
closed-set pattern cards (P1–P8) in the Investigator prompt,
identifier-gated memory display, HITL proposals decoupled from the
investigator label (verified-caught seeds proposed as CANDIDATE, the
human approver corrects the label), plus a denylist for five
auto-captured stub memories and conversation capture switched off
(see `docs/METHODOLOGY.md`). One full 36-scenario re-run (FRAUD5,
same datapack, manual HITL, 108 Meko searches, $0):

| Metric | FRAUD1–3 pooled | FRAUD5 |
|---|---|---|
| Repeat-hit rate | 0.125 | **0.250** (4/16) |
| Caught-before-takeover | 0.947 | 0.800 (20/25) |
| False positives | 0 | 0/11 |
| Pattern accuracy | 0.407 | 0.722 |
| Quality-auto mean | 84.26 | 82.7 |
| Tokens / scenario | 5,322 | 7,104 |

Six patterns (P1, P3, P4, P5, P6, P8) plus one novel pattern (U-09)
were approved into memory during the run — P5 and U-09 via approver
label correction — vs exactly one (P1) across FRAUD1–3. Repeat-hit
doubled. Honest caveats: the caught rate is lower than the pooled
FRAUD1–3 figure (single run; five misses individually explained in
METHODOLOGY — two ran before their pattern's approval, one found the
memory but still allowed, two had no memory because the Investigator
anchored on P1); several repeat catches came from pattern
cards/signals, not retrieval hits, so the improvement is not memory
alone; and H1 (+20 pp caught vs BASE) remains unmet — BASE caught is
0.907, so +20 pp was never reachable. The narrower claim FRAUD5
supports: with a working labeller, the memory loop actually runs.

### Update — FRAUD6 replication, 18 Dec 2026

FRAUD5 was a single run, so it was replicated once (FRAUD6, same
datapack `orderloop-fraud-1`, same configuration: pattern cards,
approver-corrected labels, conversation capture off, 108 searches,
$0). The datapack already held the seven FRAUD5 patterns at start.
Approver decisions this run: P1A/P3A/P4A/P5A/P6A/P8A and U-09
rejected as duplicates (pattern already in memory); P7A approved
with label corrected P1 → P7 (identifiers fp-77c2 / 103.152.118.x
recur across P7A–C — the fraud-ring card), planting P7 for the
first time.

| Metric | FRAUD1–3 pooled | FRAUD5 | FRAUD6 |
|---|---|---|---|
| Repeat-hit rate | 0.125 | 0.250 (4/16) | **0.000 (0/16)** |
| Caught-before-takeover | 0.947 | 0.800 (20/25) | 0.800 (20/25) |
| Repeat scenarios caught | — | 11/16 | 12/16 |
| False positives | 0 | 0/11 | 0/11 |
| Pattern accuracy | 0.407 | 0.722 | **0.806** |
| Quality-auto mean | 84.26 | 82.7 | 85.3 |
| Tokens / scenario | 5,322 | 7,104 | 4,788 |

What replicated: the labeller fix (pattern accuracy 0.722 / 0.806
vs 0.407 pooled), the caught rate (20/25 in both runs; paired
McNemar p = 1.0), zero false positives, perfect abstention on
distractors/uniques, and pattern planting (eight patterns now in
memory: P1, P3–P8, novel U-09; only P2 was never planted — the
Investigator still anchors on P1 for P2A–C).

What did **not** replicate: the repeat-hit rate. FRAUD6 scored
0/16 (paired McNemar vs FRAUD5 p = 0.125); combined FRAUD5+6 is
4/32 = 0.125, identical to the FRAUD1–3 pooled figure. Diagnosis
from the traces: a hit needs the seed memory to be returned by
retrieval, displayed by the identifier gate, and claimed as used
by the Investigator. In FRAUD6, 15/16 repeats never had the seed
memory returned/displayed (`memory_id` null) and 1/16 (P1B) had it
returned but not claimed as used. Repeat catches (12/16) therefore
came from pattern cards and signals, not retrieval hits — the same
caveat FRAUD5 already carried. The bottleneck has moved: labelling
and planting now work; retrieval ranking and use-attribution are
the unproven link. Token cost fell to 4,788/scenario in FRAUD6
because less memory context was surfaced — cheaper, but for the
wrong reason. The honest claim after replication: the memory loop
plants and labels reliably; a retrieval-hit benefit on repeats is
**not** established.

## Limitations

- **Labelling bottleneck (partly fixed in FRAUD5).** In FRAUD1–3
  pattern accuracy was 0.407 pooled and only P1 reached memory, so
  those runs measure the pipeline, not the memory effect. FRAUD5
  (pattern cards + approver-corrected labels) raised pattern accuracy
  to 0.722 and planted seven patterns; the FRAUD6 replication held
  pattern accuracy at 0.806 and planted P7, but repeat-hit fell to
  0/16 — retrieval ranking and use-attribution, not labelling, are
  now the unproven link (see FRAUD6 update above). P2 still anchors
  on P1 and was never planted.
- **Quality-auto is a rubric, not a gold standard.** The blind human
  rating is the independent check, and it is coarse (quick-tap scores);
  it rules out a large quality regression, nothing finer.
- **Small N.** 36 scenarios, 16 of them repeats; 3 runs share the same
  scenarios, so run-to-run variation within a scenario is averaged out,
  not modelled. FRAUD runs share one accumulating datapack, so they are
  sequential, not independent replicates.
- **Synthetic data.** Real account-takeover streams are messier; the
  dataset is a controlled stand-in, not a claim about production fraud
  detection.
- **FRAUD is slower in wall-clock** (39.68 s vs 14.24 s per scenario) —
  Meko retrieval latency dominates; the saving is tokens, not time.
- **Cost is $0 on free tiers**; M10 is a list-price estimate, not a bill.
- **One reviewer, one session** for the human rating; no inter-rater
  reliability.

## Quick start (no keys needed)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Smoke test — stub LLM + FakeMeko (in-memory), no credentials, no cost.
# Writes to /tmp so official results/ is untouched.
python scripts/run_experiment.py --condition BASE --run 1 --llm stub --meko null --limit 3 --results-dir /tmp/fraud-smoke-base
python scripts/run_experiment.py --condition FRAUD --run 1 --llm stub --meko fake --hitl-mode auto --limit 3 --results-dir /tmp/fraud-smoke-fraud

# Test suite
python -m pytest tests/ -q   # 137 passed
```

Smoke numbers come from a keyword-driven stub and are **not** official
numbers (the stub scores repeat-hit 1.0 — the real runs score 0.125).

## Official runs (needs keys)

Credentials come from the registered connector CLIs only
(`custom.meko` / `custom.gemini` — keys live in a Secure Vault, never in
env vars, files, arguments or logs). No key is ever read from a file or
printed.

```bash
cp .env.example .env   # fill MEKO_DATAPACK_ID (no keys — see below)
python scripts/seed_kb.py --dry-run
python scripts/seed_kb.py
# 3 runs per condition, Gemini free tier, Meko Cloud, manual HITL.
# --llm-pace 10 spaces LLM calls to avoid Gemini 429 bursts.
python scripts/run_experiment.py --condition BASE --run 1 --llm gemini --meko null --llm-pace 10
python scripts/run_experiment.py --condition FRAUD --run 1 --llm gemini --meko real --llm-pace 10
# ... repeat --run 2 and --run 3 for each condition
```

> `--hitl-mode auto` approves patterns immediately. It is **test-only** —
> it violates the human-in-the-loop rule. Official runs always use
> `manual` (the default): patterns wait in the queue and a human approves
> them via the dashboard or `scripts/approve_pending.py`.

**One datapack for all Fraud runs.** `MEKO_DATAPACK_ID` is
`orderloop-fraud-1` (`961f006c-cc70-4060-bf7e-bb658895534f`) — datapack
10/10 on the Meko FREE lifetime cap. **Never create a second Fraud
datapack.** BASE runs never touch Meko.

**Crash-resume.** If a run dies mid-way (e.g. Gemini 503), continue it
with `--resume` (skips scenarios already recorded in the run JSONL —
detected from the file, no re-runs, no duplicates; the final summary is
regenerated from the whole JSONL) or `--start-from <scenario-id>`.
Never re-run a crashed run from scratch into the same results dir —
that would duplicate records.

**Regenerate the analysis** (from the official JSONLs, read-only):

```bash
.venv/bin/python scripts/significance.py       # -> results/significance.json
.venv/bin/python scripts/make_results_table.py # -> results/results-table.json
```

Both scripts cross-check their outputs against the per-run summaries
and abort on mismatch.

## Layout

```
app/
  agents.py       Triage → Investigator → Verifier (deterministic loop; LLM only plans)
  factory.py      client construction from connector CLIs (CLI + server share it)
  harness.py      replay, protocol enforcement, auto quality proxy, HITL proposals
  hitl.py         human approval queue + audit log
  kb.py           local KB retriever (condition BASE baseline)
  llm.py          Gemini client + deterministic StubLLM (test double)
  meko_client.py  real Meko MCP client + FakeMeko + NullMeko (test doubles)
  metrics.py      metrics M1–M10, aggregation, summary CSV
  mock_fraud.py   in-process fraud world (event stream, block/step-up/allow, verification)
data/
  scenarios.jsonl 36 synthetic takeover scenarios (8 patterns × 3, 3 distractors, 9 unique)
  kb/kb-01..12.md 12 knowledge-base playbook articles
  ground_truth.md rater-only reference (never shown to the agent)
scripts/
  run_experiment.py        CLI harness
  seed_kb.py               upload the 12 KB articles to a Meko datapack (REST)
  significance.py          paired/Welch tests + bootstrap CI (pure stdlib)
  make_results_table.py    pooled results table from the run JSONLs
  make_fraud_m8_sample.py  stratified 72-item human-rating sample (seed 20261130)
  analyze_fraud_m8_sample.py  unblind + analyse the human ratings
  approve_pending.py       approve/reject queued HITL items from the CLI
tests/            pytest suite (dataset, mock, harness protocol, meko, stub)
docs/
  ARCHITECTURE.md  system design (written for the Fraud theme)
  METHODOLOGY.md   experiment design, metrics, threats to validity, FRAUD5 update
  MEKO_USAGE.md    how Meko is used (tools, datapacks, quotas)
results/
  run-BASE{1,2,3}.jsonl + summaries   official BASE runs
  run-FRAUD{1,2,3}.jsonl + summaries  official FRAUD runs
  results-table.json   pooled table (this README's numbers)
  significance.json    significance tests
  fraud-datapack.json  the one shared datapack (orderloop-fraud-1)
  hitl_queue.json      HITL queue + audit log (3 proposals, 1 approved)
```

> Note: `docs/ARCHITECTURE.md` and `docs/METHODOLOGY.md` are written
> for the Fraud theme (Challenge 3). There is no Render deployment for
> this submission — the demo is a static site (GitHub Pages, see
> [Static demo](#static-demo)), so `render.yaml` was removed (it
> referenced `app.server`, which does not exist in this tree).

## Rules that are load-bearing

- Ground truth is never readable by the agent — only scenario + KB +
  HITL-formed memory.
- Condition FRAUD does exactly **one** `context_search` per agent per
  scenario (3 per scenario), before any action.
- Only human-approved patterns become memory. Agents never approve their
  own.
- 3 runs per condition; run 1 is the headline, runs 2–3 are replication.
- One shared datapack for all FRAUD runs; never create a second.
- Repeat-hit < 0.70 → token savings are **not** presented as a "memory
  effect" (see Headline finding: they are a pipeline effect).

## Credentials

No API keys, tokens, or private keys are in this repo — ever. The real
Meko/Gemini clients call registered connector CLIs that hold keys in a
Secure Vault; on any machine without them the factory falls back loudly
to the stub LLM + FakeMeko. See `.env.example`.

## License

MIT (see LICENSE).
