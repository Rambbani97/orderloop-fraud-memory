# Meko usage — OrderLoop Fraud Memory (Challenge 3)

How this submission uses Meko (cloud.mekodata.ai) as its shared context
layer. Meko is the context engine / data layer — it is **not** an LLM.
This document describes the Fraud setup specifically; it replaces an
earlier copy that still described the Theme 2 datapacks.

## Connection

- Single MCP endpoint: `https://mcp.mekodata.ai/mcp` (Streamable HTTP).
- Auth: `Authorization: Bearer <mko_tkn_…>` + a mandatory `User-Agent`
  header. The key lives only in a Secure Vault; the app never sees it.
  Every tool call goes through the registered connector CLI
  (`custom.meko`), invoked as a subprocess by `app/meko_client.py`
  (`MekoCLIClient`). No key is ever in an env var, a file, an argument
  or a log.
- The Meko REST API is not used. Knowledge-base upload uses the MCP
  tool `knowledgebase_upload_document` (`scripts/seed_kb.py`).

## The one datapack

All Fraud runs share **one** datapack by design — memory accumulates
across runs, so FRAUD1–3 and FRAUD5 are sequential, not independent
replicates:

- `orderloop-fraud-1` (`961f006c-cc70-4060-bf7e-bb658895534f`) — created
  28 Nov 2026; datapack 10/10 on the Meko FREE lifetime cap.
  **Never create a second Fraud datapack.**
- Seeded with the 12 fraud playbooks in `data/kb/` via
  `scripts/seed_kb.py`.
- BASE runs never touch Meko (`--meko null`).

Live datapack status (checked 18 Dec 2026 via `datapack_describe`):
status `active`, 12 memories, 12 learnings, 12 KB documents (66 chunks).

## Tools actually used

| Tool | When | Notes |
|---|---|---|
| `context_search` | 3× per scenario in condition FRAUD (one per agent: Triage, Investigator, Verifier), before any action | the whole retrieval budget; BASE never calls it |
| `memory_add` | only after a human approves a caught pattern in the HITL queue | metadata carries pattern, scenario and approver; agents never approve their own patterns |
| `conversation_capture` | FRAUD1–3 only | switched **off** for FRAUD5 (auto-captured stub memories polluted retrieval; see `docs/METHODOLOGY.md`) |
| `knowledgebase_upload_document` | seeding the 12 playbooks | two-step MCP upload (presigned S3 POST, then poll status) |
| `track_token_usage` | not called by the harness yet | client method exists; token usage is reported from harness metrics (exact LLM API usage fields) instead |

`memory_search` / `knowledgebase_search` are deliberately not called by
agents — retrieval goes through the `context_search` buckets (memory,
knowledge base, conversation) so every agent sees the same shared
context.

## Retrieval discipline (FRAUD5)

- **Identifier-gated memory display:** a retrieved pattern memory is
  only shown to the Investigator when its identifiers match the current
  scenario's signal set; otherwise it is withheld, so look-alike
  legitimate sessions are not blocked by a similar-looking attack
  memory.
- **Stub denylist:** five auto-captured stub memories from the
  FRAUD1–3 conversation captures are denylisted by id so they can no
  longer outrank real pattern memories.
- **Closed-set pattern cards:** the Investigator labels from P1–P8
  cards, which raised pattern accuracy from 0.407 (FRAUD1–3) to 0.722
  (FRAUD5) and let seven patterns reach memory instead of one.

## Free-tier quotas (lifetime, never reset)

1,000 `context_search` · 1,000 `memory_search` · 1,000 KB search ·
10,000 `memory_add` · 1,000 conversation turns · 10 datapacks ·
100 MB storage. Quota exceeded → error `free_tier_limit_reached`.
Deleting data does **not** restore quota.

**Fraud consumption so far:** FRAUD1–3 = 324 `context_search`
(3 agents × 36 scenarios × 3 runs); FRAUD5 = 108. Across all three
OrderLoop submissions the recorded total is ≈864 of 1,000, so any
further Fraud run (108 searches) must be budgeted against the
remaining ≈136 — see the replication note in `docs/METHODOLOGY.md`.
Smoke tests use `FakeMekoClient` (in-memory, zero quota).

## Known Meko behaviours this submission depends on

1. **Cross-agent reuse works without `memory_promote`.** A pattern
   written by one agent is readable by the others via `context_search`
   (verified in the Theme 2 spike, 26 Nov 2026).
2. **Meko auto-extracts fact memories from conversation turns.** In
   FRAUD1–3 those auto-captured stubs outranked real patterns; FRAUD5
   therefore disables conversation capture and denylists the five
   known stubs.
3. **Response shapes differ from the MCP schema docs** (`results`
   buckets, `conversation_id` required, refusals arrive as normal
   results with an `"error"` key). `MekoCLIClient._normalize_search`
   converts them; without the normalizer every repeat classifies as a
   miss.

## Local vs Cloud

- **Meko Cloud** for official runs (the hackathon requires the cloud
  product; quotas above apply).
- **FakeMeko / stub LLM** for smoke tests and the static demo — zero
  quota, no credentials.
