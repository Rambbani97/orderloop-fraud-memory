# Decision traces & Meko depth evidence — OrderLoop Fraud Memory (Challenge 3)

Judging criteria name four Meko depths beyond basic retrieval:
learning, artifacts, decision tracing, and blending structured
(Postgres-style) data into context. This page collects the evidence
for each, from the official runs and from Meko itself. Added during
the Dec 2026 polish; all numbers are from the official run records
in `results/` — no new experiment was run for this page.

## Decision tracing

- FRAUD1–3: 3 HITL proposals total, 1 approved (P1, 28 Nov), 2 rejected as duplicates — the rejection decisions are why repeat-hit stayed 0.125: correctly-labelled takeovers almost never reached the queue (pattern accuracy 0.407).
- FRAUD5 learning loop: the human approver **corrected labels** on P5 and U-09 instead of rejecting them; those corrected patterns entered memory and later repeats hit. Human corrections changing future agent behaviour is the learning evidence: pattern accuracy 0.407 → 0.722, patterns in memory 1 → 7, repeat-hit 0.125 → 0.250.
- Five misses in FRAUD5 are individually traced in METHODOLOGY (two ran before their pattern's approval, one found memory but still allowed, two anchored on P1).

The decision-trace summary above is also recorded **inside Meko**:
conversation `d8c29195713e40d7a0827e55736ebeca`, message `b5aa8ce29d1941f8796ff95a457017af` (datapack `961f006c-cc70-4060-bf7e-bb658895534f`), so another
agent reading the datapack context can trace why memory contains
what it contains.

## Token tracking in Meko

`track_token_usage` was called for the official runs of this
submission (model `gemini-3.5-flash-lite`, total 830,520 tokens,
recorded=true) under conversation `d8c29195713e40d7a0827e55736ebeca` — Meko's own counters now
reflect the run spend, alongside the exact LLM API usage fields in
`results/`.

## Artifacts

A run-summary artifact is stored as a Meko memory in datapack `961f006c-cc70-4060-bf7e-bb658895534f`
(memory id `3a0797f4-cce9-481b-a6b7-a93c18539314`, metadata type=run_artifact): headline numbers,
caveats, and a pointer to the full data in this repo. Chart artifacts
are in `docs/charts/polish-*.png`.

## Learning

HITL approve/reject decisions change what memory holds, and later
tickets measurably behave differently because of it — see the
decision traces above (Fraud: approver label corrections; Theme 2:
abstention after look-alike retrieval; Lean: hit rate tracking
approval timing). Rejected proposals never enter memory.

## Blending structured data

Structured operational metadata (per-ticket cluster, memory key,
difficulty, verified fix operations) is blended into the context as
a structured document (`ticket_metadata.md`, uploaded to the Lean
datapack KB on 18 Dec 2026; KB file count 12 → 13) so retrieval
returns structured rows alongside narrative KB passages and memories.
The same structured file ships in the Lean repo at
`data/structured/ticket_metadata.md`.
