#!/usr/bin/env python3
"""Build stratified 72-item blind sample from the 216-item Fraud M8 pack.

Strata (per run, 12 items -> 72 total):
  - patterns P1..P8: exactly 1 scenario per pattern (8) — 4 patterns contribute
    their first-time variation (A), the other 4 contribute one repeat
    variation (B or C, chosen at random). So per run: first-time 4,
    repeat 4, and every pattern P1..P8 is covered exactly once.
  - distractor: 1 of D-01..D-03 (1)
  - unique: 3 of U-01..U-09 (3)
Balanced BASE/FRAUD by construction (12 per run x 6 runs = 36 BASE + 36 FRAUD).
New blind ids S-001..S-072, shuffled. No run/condition labels in outputs.
Sample key (S-* -> run/condition + original blind_id) goes to a SEPARATE
hidden file, never into the sample files.
"""
import json, random, csv
from collections import Counter
from pathlib import Path

GOAL = Path.home() / "workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice"
PKG = GOAL / "files/m8-rating-fraud/m8-rating-package.json"
KEY = GOAL / "hidden_files/fraud-m8-rating-key.json"
SEED = 20261130
RUNS = ["BASE1", "BASE2", "BASE3", "FRAUD1", "FRAUD2", "FRAUD3"]

pkg = json.loads(PKG.read_text())
key = json.loads(KEY.read_text())
mapping = key["mapping"]

by_run = {}
for it in pkg:
    m = mapping[it["blind_id"]]
    it = dict(it)
    it["_run"] = m["run"]
    it["_condition"] = m["condition"]
    it["_kind"] = m["kind"]
    it["_pattern"] = m["pattern"]
    it["_label"] = m["label"]
    by_run.setdefault(m["run"], []).append(it)

rng = random.Random(SEED)
sample = []
for run in RUNS:
    pool = by_run[run]
    assert len(pool) == 36, (run, len(pool))
    patterns = [f"P{n}" for n in range(1, 9)]
    first_patterns = rng.sample(patterns, 4)
    repeat_patterns = [p for p in patterns if p not in first_patterns]
    picked = []
    for p in first_patterns:
        cands = [i for i in pool if i["_pattern"] == p and i["_kind"] == "first-time"]
        assert len(cands) == 1, (run, p, len(cands))
        picked.append(cands[0])
    for p in repeat_patterns:
        cands = [i for i in pool if i["_pattern"] == p and i["_kind"] == "repeat"]
        assert len(cands) == 2, (run, p, len(cands))
        picked.append(rng.choice(cands))
    distractors = [i for i in pool if i["_kind"] == "distractor"]
    uniques = [i for i in pool if i["_kind"] == "unique"]
    assert len(distractors) == 3 and len(uniques) == 9, (run, len(distractors), len(uniques))
    picked.append(rng.choice(distractors))
    picked.extend(rng.sample(uniques, 3))
    assert len(picked) == 12, (run, len(picked))
    # per-run kind balance check
    kc = Counter(i["_kind"] for i in picked)
    assert kc == {"first-time": 4, "repeat": 4, "distractor": 1, "unique": 3}, (run, kc)
    sample.extend(picked)

assert len(sample) == 72
rng.shuffle(sample)

out_items = []
sample_key = {"meta": {"warning": "UNBLINDING KEY SAMPEL 72 — jangan dibuka sebelum penilaian selesai.",
                       "shuffle_seed": SEED, "n_items": 72,
                       "design": "12 per run (BASE1/BASE2/BASE3/FRAUD1/FRAUD2/FRAUD3); per run: 1 skenario per pattern P1-P8 (4 first-time + 4 repeat), 1 distractor, 3 unique"},
              "mapping": {}}
for n, it in enumerate(sample, 1):
    sid = f"S-{n:03d}"
    sample_key["mapping"][sid] = {"run": it["_run"], "condition": it["_condition"],
                                  "scenario_id": it["scenario_id"], "kind": it["_kind"],
                                  "pattern": it["_pattern"], "label": it["_label"],
                                  "original_blind_id": it["blind_id"]}
    clean = {k: v for k, v in it.items() if not k.startswith("_")}
    clean["blind_id"] = sid
    for col in ("decision_score", "timing_score", "trace_score", "pattern_score",
                "memory_score", "total_score", "notes"):
        clean[col] = ""
    out_items.append(clean)

out_dir = GOAL / "files/m8-rating-fraud"
(out_dir / "m8-rating-sample-72.json").write_text(json.dumps(out_items, indent=2, ensure_ascii=False) + "\n")
with open(out_dir / "m8-rating-sample-72.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(out_items[0].keys()))
    w.writeheader()
    w.writerows(out_items)
(GOAL / "hidden_files/fraud-m8-rating-sample-key.json").write_text(
    json.dumps(sample_key, indent=2, ensure_ascii=False) + "\n")

print("total:", len(out_items))
print("per run:", Counter(sample_key["mapping"][s]["run"] for s in sample_key["mapping"]))
print("per condition:", Counter(sample_key["mapping"][s]["condition"] for s in sample_key["mapping"]))
print("per kind:", Counter(sample_key["mapping"][s]["kind"] for s in sample_key["mapping"]))
print("per pattern:", Counter(sample_key["mapping"][s]["pattern"] for s in sample_key["mapping"]))
print("per label:", Counter(sample_key["mapping"][s]["label"] for s in sample_key["mapping"]))
print("unique blind_ids:", len({i['blind_id'] for i in out_items}))
print("score cols empty:", all(not i["total_score"] for i in out_items))
for p in ("m8-rating-sample-72.csv", "m8-rating-sample-72.json"):
    txt = (out_dir / p).read_text()
    leak = [t for t in ('"BASE1"', '"BASE2"', '"BASE3"', '"FRAUD1"', '"FRAUD2"', '"FRAUD3"', '"condition"') if t in txt]
    print(p, "leak markers:", leak or "none")
print("text_source:", Counter(i["text_source"] for i in out_items))
print("hitl_pattern_proposed in sample:", sum(1 for i in out_items if i["hitl_pattern_proposed"]))
print("wrote sample + key")
