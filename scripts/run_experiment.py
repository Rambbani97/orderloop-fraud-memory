#!/usr/bin/env python3
"""Run the OrderLoop Fraud Memory experiment (Challenge 3: Remember the Attacker).

Usage (from the repo root):

    python scripts/run_experiment.py --condition BASE --run 1 --llm stub --meko null
    python scripts/run_experiment.py --condition FRAUD --run 1 --llm stub --meko fake --hitl-mode auto
    python scripts/run_experiment.py --condition FRAUD --run 1 --llm gemini --meko real
    python scripts/run_experiment.py --condition BASE --run 1 --llm gemini --meko null

Scale probe (12 scenarios, one run per condition, separate results dir):

    python scripts/run_experiment.py --condition BASE --run 1 --llm gemini --meko null --limit 12 --results-dir results/probe
    python scripts/run_experiment.py --condition FRAUD --run 1 --llm gemini --meko real --limit 12 --results-dir results/probe --hitl-mode auto

Credentials come from the registered connector CLIs only
(``custom.meko`` / ``custom.gemini`` — keys live in the Secure Vault, never
in env vars, files, arguments or logs). No key is ever read from a file or printed.

--hitl-mode auto approves every proposed pattern immediately. It is TEST-ONLY
(it violates the human-in-the-loop rule) — never use it for official runs.
Official FRAUD runs use --hitl-mode manual: patterns wait in the queue and a
human approves them via the dashboard (or scripts/approve_pending.py).

--hitl-decouple-label (Langkah 2, change 3 — DEFAULT OFF): propose every
verified-caught attack seed, with the investigator label marked CANDIDATE,
instead of only verified + pattern-correct ones. The approver corrects the
label with ``approve_pending.py approve <item> --label P1..P8|novel``.
OFF by default: activation changes the HITL contract (labelling burden
moves to the human) and needs the user's explicit approval — see
docs/METHODOLOGY.md "Retrieval tuning (Langkah 2)". A pattern already
approved/pending in the queue is never re-proposed (cluster dedup,
always on — fixes the P1A duplicates of FRAUD2/FRAUD3).

--only-ids P1A,P2A,... runs only those scenarios (dataset order); used for
the 8-seed smoke (Langkah 2) so a --limit prefix is not needed.
--no-hitl-wait skips the manual-mode wait after a proposal (smoke only:
nothing is decided, nothing is written to Meko — proposals stay pending).

--no-conversation-capture (Fase 1 fix, 11 Dec 2026): disables the
harness's conversation_capture call for the whole run, so Meko cannot
auto-extract new stub fact memories from the run's turns (the mechanism
that planted the 5 stubs in the datapack during the FRAUD4 smoke).
The re-run MUST use this flag. Default (flag absent) is unchanged
behaviour: one minimal decision-only turn is logged per HITL proposal.

FRAUD runs use ONE datapack for all runs (MEKO_DATAPACK_ID env, KB seeded
with scripts/seed_kb.py) — the runs are sequential, not independent
replicates: memory accumulates across runs by design. BASE runs never
touch Meko. NEVER create a second Fraud datapack: the Meko FREE tier has
a lifetime cap of 10 datapacks and 9 are already used.

Crash-resume: if a run dies mid-way (e.g. Gemini 503), continue it with
--resume (skips scenarios already recorded in the run JSONL — detected from
the file, no re-runs, no duplicates; the final summary is regenerated
from the whole JSONL) or --start-from <scenario-id> (skips all earlier
scenarios in dataset order). Never re-run a crashed run from scratch into
the same results dir — that would duplicate records.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.factory import PROJECT_ROOT, build_kb, build_llm, build_meko, describe_setup
from app.harness import Harness, load_scenarios
from app.hitl import HITLQueue
from app.metrics import write_summary_csv


def _check_resume_rows(harness, parser) -> None:
    """Refuse to resume if the loaded JSONL rows belong to another run."""
    bad = sorted({r.scenario_id for r in harness.recorder.records
                  if r.run_id != harness.run_id})
    if bad:
        parser.error(
            f"JSONL rows belong to another run (run_id != "
            f"{harness.run_id}): {bad} — refusing to resume into the "
            f"wrong results dir")


def main() -> int:
    parser = argparse.ArgumentParser(description="OrderLoop Fraud Memory experiment harness")
    parser.add_argument("--condition", required=True, choices=["BASE", "FRAUD"])
    parser.add_argument("--run", type=int, default=1)
    parser.add_argument("--llm", default="auto", choices=["auto", "gemini", "stub"])
    parser.add_argument("--meko", default="auto",
                        choices=["auto", "real", "fake", "null"])
    parser.add_argument("--hitl-mode", default="manual", choices=["manual", "auto"])
    parser.add_argument("--hitl-decouple-label", action="store_true",
                        help="change 3 (DEFAULT OFF): propose every "
                             "verified-caught seed with a CANDIDATE label "
                             "instead of only verified + pattern-correct "
                             "ones — needs user approval to activate")
    parser.add_argument("--no-hitl-wait", action="store_true",
                        help="smoke only: skip the manual-mode wait after a "
                             "proposal (proposals stay pending, nothing is "
                             "written to Meko)")
    parser.add_argument("--no-conversation-capture", action="store_true",
                        help="Fase 1 fix: disable conversation_capture for "
                             "the whole run so Meko cannot auto-extract new "
                             "stub memories from the run's turns (required "
                             "for the re-run; default is unchanged "
                             "behaviour: one minimal turn per HITL proposal)")
    parser.add_argument("--only-ids", default=None,
                        help="comma-separated scenario ids to run "
                             "(dataset order, e.g. P1A,P2A,P3A)")
    parser.add_argument("--limit", type=int, default=None,
                        help="run only the first N scenarios (smoke tests)")
    parser.add_argument("--llm-pace", type=float, default=0.0,
                        help="seconds to wait between agent LLM calls "
                             "(official runs: 2, avoids Gemini 429 bursts)")
    parser.add_argument("--resume", action="store_true",
                        help="resume a crashed run: skip scenarios already "
                             "recorded in the run JSONL (detected from the "
                             "file); the final summary covers the whole file")
    parser.add_argument("--start-from", default=None, metavar="SCENARIO_ID",
                        help="resume from this scenario id: skip all earlier "
                             "scenarios in dataset order")
    parser.add_argument("--results-dir", default=str(PROJECT_ROOT / "results"))
    args = parser.parse_args()

    if args.condition == "BASE" and args.meko in ("real", "fake"):
        parser.error("condition BASE never touches Meko — use --meko null (or auto)")
    if args.condition == "FRAUD" and args.meko == "null":
        parser.error("condition FRAUD needs Meko — use --meko fake (test) or real")
    if args.resume and args.start_from:
        parser.error("--resume and --start-from are mutually exclusive")
    if (args.resume or args.start_from) and args.limit is not None:
        parser.error("cannot combine --limit with --resume/--start-from")
    if args.only_ids and (args.resume or args.start_from or args.limit is not None):
        parser.error("cannot combine --only-ids with --resume/--start-from/--limit")

    kb = build_kb()
    llm = build_llm(args.llm)
    meko = build_meko(args.condition, args.meko, kb)
    print("SETUP:", json.dumps(describe_setup(llm, meko)))
    if args.hitl_mode == "auto":
        print("WARNING: --hitl-mode auto is TEST-ONLY (auto-approves patterns). "
              "Never use for official runs.")
    if args.hitl_decouple_label:
        print("WARNING: --hitl-decouple-label is ON: every verified-caught "
              "seed is proposed with a CANDIDATE label (change 3). The "
              "approver must correct labels in the approve UI.")
    if args.no_conversation_capture:
        print("NOTE: --no-conversation-capture is ON: no conversation turn "
              "will be recorded, so no new stub memories can be planted "
              "(Fase 1 fix).")

    scenarios = load_scenarios(PROJECT_ROOT / "data" / "scenarios.jsonl")
    if args.only_ids:
        wanted = [s.strip() for s in args.only_ids.split(",") if s.strip()]
        known = {s["id"] for s in scenarios}
        unknown = [s for s in wanted if s not in known]
        if unknown:
            parser.error(f"--only-ids has unknown scenario ids: {unknown}")
        scenarios = [s for s in scenarios if s["id"] in set(wanted)]
    hitl = HITLQueue(Path(args.results_dir) / "hitl_queue.json")
    harness = Harness(condition=args.condition, run_no=args.run, llm=llm,
                      meko=meko, kb=kb, hitl=hitl, hitl_mode=args.hitl_mode,
                      hitl_wait=not args.no_hitl_wait,
                      hitl_decouple_label=args.hitl_decouple_label,
                      conversation_capture_enabled=not args.no_conversation_capture,
                      results_dir=args.results_dir,
                      model=getattr(llm, "model", "stub-llm/1.0"),
                      limit=args.limit, llm_pace_s=args.llm_pace)
    # --- crash-resume: compute which scenarios are already recorded ----
    # A crashed run always completes a prefix of the dataset in order, so
    # --resume requires exactly that; anything else means the JSONL does
    # not belong to this run (or the dataset changed) — refuse rather
    # than risk duplicates or a silently wrong summary.
    skip_ids: set[str] = set()
    if args.resume:
        completed = harness.recorder.load_existing()
        if not completed:
            parser.error(f"nothing to resume: {harness.recorder.path} "
                         f"has no records")
        _check_resume_rows(harness, parser)
        order = [s["id"] for s in scenarios]
        if set(order[:len(completed)]) != completed:
            parser.error(
                f"recorded scenarios are not a prefix of the dataset "
                f"(found {sorted(completed)}) — refusing to resume; "
                f"check that the results dir belongs to this run")
        skip_ids = completed
        print(f"RESUME: skipping {len(skip_ids)} already-recorded scenarios")
    elif args.start_from:
        ids = [s["id"] for s in scenarios]
        if args.start_from not in ids:
            parser.error(f"--start-from {args.start_from} is not a scenario id")
        cut = ids.index(args.start_from)
        skip_ids = set(ids[:cut])
        existing = harness.recorder.load_existing()
        _check_resume_rows(harness, parser)
        overlap = existing - skip_ids
        if overlap:
            parser.error(
                f"JSONL already contains scenarios that would be re-run "
                f"({sorted(overlap)}) — refusing to duplicate records")
        print(f"RESUME: skipping {len(skip_ids)} scenarios before "
              f"{args.start_from}")
    summary = harness.run(scenarios, skip_ids=skip_ids or None)
    write_summary_csv(summary,
                      Path(args.results_dir) / f"run-{harness.run_id}-summary.csv")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
