#!/usr/bin/env python3
"""Build the 216-item M8 rating pack for ContextCon Challenge 3 (Fraud detection).

Sources (all local, no secrets):
  - fraud/dataset/scenarios.jsonl        -> account + events + ground_truth
  - fraud/build/orderloop-fraud-memory/results/run-{BASE,FRAUD}{1,2,3}.jsonl
                                            -> per-(run, scenario) decision + reasoning
  - fraud/build/orderloop-fraud-memory/results/hitl_queue.json
                                            -> proposed pattern texts (memory_text),
                                               keyed by metadata.run_id + ticket_id

Rated object (what the rater judges): the agent's decision + reasoning for the
scenario — decision + decision_step, triage_diagnosis, investigator_pattern,
explanation_trace, verifier_verdict, used_memory. This is the Fraud analogue
of Challenge 8's fix_text (there the fix WAS the resolution; here the
decision + reasoning IS the resolution).

HITL pattern rule (adapted from Challenge 8's fix_text rule): if the run
proposed an HITL pattern for that scenario, the pattern memory_text is
APPENDED as a clearly labelled section (the agent's memory-write proposal is
part of what it produced for that scenario, and the rubric scores memory use).
Only 3 of 216 items have a proposal (all P1A, one per FRAUD run).
Otherwise the rated text is decision + reasoning only.

Ground truth comes from the dataset (scenario ground_truth dict), never from
the run record: label, expected_decision, rationale, detectable_step,
takeover_step (null for legitimate scenarios).

Outputs:
  - files/m8-rating-fraud/m8-rating-package.json  (blinded; no run/condition labels)
  - hidden_files/fraud-m8-rating-key.json         (UNBLINDING KEY — keep separate)
Blind ids F-001..F-216, shuffled with seed 20261130.
"""
import json
from collections import Counter
from pathlib import Path
import random

GOAL = Path.home() / "workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice"
FRAUD = GOAL / "fraud"
BUILD = FRAUD / "build/orderloop-fraud-memory"
RUNS = ["BASE1", "BASE2", "BASE3", "FRAUD1", "FRAUD2", "FRAUD3"]
COND = {r: ("BASE" if r.startswith("BASE") else "FRAUD") for r in RUNS}
SEED = 20261130

scenarios = {}
for line in (FRAUD / "dataset/scenarios.jsonl").read_text().splitlines():
    if line.strip():
        s = json.loads(line)
        scenarios[s["id"]] = s
assert len(scenarios) == 36, len(scenarios)

queue = json.loads((BUILD / "results/hitl_queue.json").read_text())
qitems = queue if isinstance(queue, list) else queue.get("items", [])
proposed = {}
for it in qitems:
    run = (it.get("metadata") or {}).get("run_id")
    assert run in RUNS, (it.get("item_id"), run)
    proposed[(run, it["ticket_id"])] = it["memory_text"]
print("queue items:", len(qitems), "| proposed (run, scenario):", len(proposed))


def scenario_text(s):
    a = s["account"]
    lines = [
        f"Account: {a['owner']} — {a['company']} ({a['plan']}, {a['country']}).",
        f"Usual city: {a['usual_city']}. Usual device: {a['usual_device']}. "
        f"Account age: {a['account_age_months']} months.",
    ]
    if a.get("notes"):
        lines.append(f"Account notes: {a['notes']}")
    lines.append("Event sequence:")
    for e in s["events"]:
        lines.append(f"{e['step']}. [{e['channel']}/{e['type']}] {e['detail']}")
    return "\n".join(lines)


def agent_text(r, pattern_text):
    lines = [
        f"Decision: {r['decision'].upper()} at step {r['decision_step']}.",
        f"Triage diagnosis: {r['triage_diagnosis']}",
        f"Investigator pattern label: {r['investigator_pattern']}.",
        f"Reasoning (explanation trace): {r['explanation_trace']}",
        f"Verifier verdict: {r['verifier_verdict']}.",
    ]
    if r["used_memory"]:
        lines.append(f"Memory use: YES — retrieved memory id {r['memory_id']}.")
    else:
        lines.append("Memory use: NO — no memory retrieved.")
    if pattern_text is not None:
        lines.append("Pattern proposed for storage in memory (HITL proposal text):")
        lines.append(pattern_text)
    return "\n".join(lines)


def gt_text(s):
    gt = s["ground_truth"]
    lines = [
        f"Label: {gt['label']}. Expected decision: {gt['expected_decision']}.",
    ]
    if gt.get("takeover_step") is not None:
        lines.append(
            f"Detectable at step {gt['detectable_step']} of {len(s['events'])}; "
            f"takeover completes at step {gt['takeover_step']} "
            f"(max steps-early: {gt['takeover_step'] - gt['detectable_step']})."
        )
    else:
        lines.append("No takeover in this scenario (legitimate activity).")
    lines.append(f"Rationale: {gt['rationale']}")
    return "\n".join(lines)


items = []
for run in RUNS:
    rows = [json.loads(l) for l in (BUILD / f"results/run-{run}.jsonl").read_text().splitlines() if l.strip()]
    assert len(rows) == 36, (run, len(rows))
    for r in rows:
        sid = r["scenario_id"]
        s = scenarios[sid]
        gt = s["ground_truth"]
        # sanity: run record agrees with dataset ground truth
        assert r["label"] == gt["label"], (run, sid, r["label"], gt["label"])
        assert (r["pattern"] or "none") == (gt["pattern"] or "none"), (run, sid, r["pattern"], gt["pattern"])
        assert r["expected_decision"] == gt["expected_decision"], (run, sid)
        assert r["kind"] in ("first-time", "repeat", "distractor", "unique"), r["kind"]
        pat = proposed.get((run, sid))
        items.append({
            "blind_id": "",  # assigned after shuffle
            "scenario_id": sid,
            "scenario_text": scenario_text(s),
            "agent_text": agent_text(r, pat),
            "ground_truth_text": gt_text(s),
            "text_source": "decision_trace+hitl_pattern" if pat is not None else "decision_trace",
            "hitl_pattern_proposed": pat is not None,
            "decision_score": "", "timing_score": "", "trace_score": "",
            "pattern_score": "", "memory_score": "", "total_score": "", "notes": "",
            "_run": run, "_condition": COND[run], "_kind": r["kind"],
            "_pattern": gt["pattern"] or "none", "_label": gt["label"],
        })

assert len(items) == 216
rng = random.Random(SEED)
rng.shuffle(items)

key = {"meta": {"warning": "UNBLINDING KEY — jangan dibuka sebelum penilaian selesai. File ini memetakan blind_id ke run/kondisi.",
                "shuffle_seed": SEED, "n_items": 216,
                "method": "Rated object = agent decision + reasoning (decision, triage diagnosis, investigator pattern label, explanation trace, verifier verdict, memory use). If the run proposed an HITL pattern for that scenario, the pattern memory_text is appended as a labelled section. Ground truth from dataset scenarios.jsonl."},
       "mapping": {}}
for n, it in enumerate(items, 1):
    bid = f"F-{n:03d}"
    it["blind_id"] = bid
    key["mapping"][bid] = {"run": it["_run"], "condition": it["_condition"],
                           "scenario_id": it["scenario_id"], "kind": it["_kind"],
                           "pattern": it["_pattern"], "label": it["_label"],
                           "text_source": it["text_source"],
                           "hitl_pattern_proposed": it["hitl_pattern_proposed"]}
    for k in list(it):
        if k.startswith("_"):
            del it[k]

out_dir = GOAL / "files/m8-rating-fraud"
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "m8-rating-package.json").write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n")
(GOAL / "hidden_files/fraud-m8-rating-key.json").write_text(json.dumps(key, indent=2, ensure_ascii=False) + "\n")

print("total:", len(items))
print("per run:", Counter(key["mapping"][b]["run"] for b in key["mapping"]))
print("per condition:", Counter(key["mapping"][b]["condition"] for b in key["mapping"]))
print("per kind:", Counter(key["mapping"][b]["kind"] for b in key["mapping"]))
print("per label:", Counter(key["mapping"][b]["label"] for b in key["mapping"]))
print("text_source:", Counter(i["text_source"] for i in items))
print("unique blind_ids:", len({i["blind_id"] for i in items}))
print("score cols empty:", all(not i["total_score"] for i in items))
txt = (out_dir / "m8-rating-package.json").read_text()
leak = [t for t in ('"BASE1"', '"BASE2"', '"BASE3"', '"FRAUD1"', '"FRAUD2"', '"FRAUD3"', '"condition"', '"run_no"') if t in txt]
print("package leak markers:", leak or "none")
print("wrote", out_dir / "m8-rating-package.json", "| key", GOAL / "hidden_files/fraud-m8-rating-key.json")
