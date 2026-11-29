#!/usr/bin/env python3
"""INDEPENDENT verification of the Fraud M8 rating pack (not the builders).

Checks, all from the written files only:
  (a) no leak markers (run ids, condition labels, auto scores, suggestions)
      in package / sample / sample-id / widget;
  (b) package 216 items (36/run, 108 BASE + 108 FRAUD via key), sample 72
      (12/run, 36+36, kinds 24/24/18/6, patterns P1..P8 x6);
  (c) score columns empty everywhere;
  (d) unblinding keys live ONLY in hidden_files, never inside the four
      user-facing files;
  (e) widget: <1MB, 72 embedded items with exactly the allowed keys,
      Indonesian primary != English original, blank-start logic present,
      no run/condition/saran/auto-score markers.
Exits non-zero on any failure.
"""
import json, re, sys
from collections import Counter
from pathlib import Path

GOAL = Path.home() / "workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice"
FILES = GOAL / "files/m8-rating-fraud"
HID = GOAL / "hidden_files"
fail = []

def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail else ""))
    if not cond:
        fail.append(name)

LEAK_MARKERS = ['"BASE1"', '"BASE2"', '"BASE3"', '"FRAUD1"', '"FRAUD2"', '"FRAUD3"',
                '"condition"', '"run":', '"saran"', "m8_quality_auto", "Saran Jarvis",
                "add_m8_saran"]
for p in ["m8-rating-package.json", "m8-rating-sample-72.json", "m8-rating-sample-72.csv",
          "m8-rating-sample-72-id.json"]:
    txt = (FILES / p).read_text()
    hits = [m for m in LEAK_MARKERS if m in txt]
    check(f"no leak markers in {p}", not hits, str(hits) or "none")

pkg = json.loads((FILES / "m8-rating-package.json").read_text())
key = json.loads((HID / "fraud-m8-rating-key.json").read_text())
check("package has 216 items", len(pkg) == 216, str(len(pkg)))
check("package blind_ids F-001..F-216 unique",
      {i["blind_id"] for i in pkg} == {f"F-{n:03d}" for n in range(1, 217)})
check("package per-run 36 via key",
      Counter(key["mapping"][b]["run"] for b in key["mapping"]) ==
      Counter({"BASE1": 36, "BASE2": 36, "BASE3": 36, "FRAUD1": 36, "FRAUD2": 36, "FRAUD3": 36}))
check("package per-condition 108+108",
      Counter(key["mapping"][b]["condition"] for b in key["mapping"]) == Counter({"BASE": 108, "FRAUD": 108}))
SCORE_COLS = ["decision_score", "timing_score", "trace_score", "pattern_score",
              "memory_score", "total_score", "notes"]
check("package score cols empty",
      all(all(not i[c] for c in SCORE_COLS) for i in pkg))
check("package fields complete",
      all(i["scenario_text"].strip() and i["agent_text"].strip() and i["ground_truth_text"].strip()
          for i in pkg))
check("package text_source values sane",
      Counter(i["text_source"] for i in pkg) == Counter({"decision_trace": 213, "decision_trace+hitl_pattern": 3}))

sample = json.loads((FILES / "m8-rating-sample-72.json").read_text())
skey = json.loads((HID / "fraud-m8-rating-sample-key.json").read_text())
check("sample has 72 items", len(sample) == 72, str(len(sample)))
check("sample blind_ids S-001..S-072 unique",
      {i["blind_id"] for i in sample} == {f"S-{n:03d}" for n in range(1, 73)})
check("sample per-run 12 via key",
      Counter(skey["mapping"][s]["run"] for s in skey["mapping"]) ==
      Counter({"BASE1": 12, "BASE2": 12, "BASE3": 12, "FRAUD1": 12, "FRAUD2": 12, "FRAUD3": 12}))
check("sample per-condition 36+36",
      Counter(skey["mapping"][s]["condition"] for s in skey["mapping"]) == Counter({"BASE": 36, "FRAUD": 36}))
check("sample kinds 24/24/18/6",
      Counter(skey["mapping"][s]["kind"] for s in skey["mapping"]) ==
      Counter({"first-time": 24, "repeat": 24, "unique": 18, "distractor": 6}))
check("sample patterns P1..P8 x6 each",
      all(Counter(skey["mapping"][s]["pattern"] for s in skey["mapping"])[f"P{n}"] == 6 for n in range(1, 9)))
check("sample score cols empty",
      all(all(not i[c] for c in SCORE_COLS) for i in sample))
check("sample original_blind_id links to package",
      all(skey["mapping"][s]["original_blind_id"] in key["mapping"] for s in skey["mapping"]))
check("sample scenario_ids match package blind_ids",
      all(next(i for i in pkg if i["blind_id"] == skey["mapping"][s]["original_blind_id"])["scenario_id"]
          == skey["mapping"][s]["scenario_id"] for s in skey["mapping"]))

id_items = json.loads((FILES / "m8-rating-sample-72-id.json").read_text())
check("id file 72 items, same order as sample",
      len(id_items) == 72 and [x["blind_id"] for x in id_items] == [x["blind_id"] for x in sample])
check("id fields non-empty",
      all(x["scenario_text"].strip() and x["agent_text"].strip() and x["ground_truth_text"].strip()
          for x in id_items))
check("id differs from English (real translation)",
      sum(1 for a, b in zip(id_items, sample) if a["scenario_text"] != b["scenario_text"]) >= 70)

# keys must not be embedded in user-facing files
for p in ["m8-rating-package.json", "m8-rating-sample-72.json", "m8-rating-sample-72.csv",
          "m8-rating-sample-72-id.json"]:
    txt = (FILES / p).read_text()
    check(f"key content absent from {p}",
          '"original_blind_id": "F-' not in txt and '"run": "BASE' not in txt and '"run": "FRAUD' not in txt)
check("key files exist only in hidden_files",
      (HID / "fraud-m8-rating-key.json").exists() and (HID / "fraud-m8-rating-sample-key.json").exists()
      and not (FILES / "fraud-m8-rating-key.json").exists()
      and not (FILES / "fraud-m8-rating-sample-key.json").exists())

widget = (HID / "fraud-m8-rating-widget.html").read_text()
check("widget <1MB", len(widget.encode()) < 1_000_000, f"{len(widget.encode())} bytes")
for m in LEAK_MARKERS:
    check(f"widget: no marker {m}", m not in widget)
check("widget: no uppercase BASE/FRAUD word",
      not re.search(r"\b(BASE|FRAUD)\b", widget))
m = re.search(r"const ITEMS = (\[.*?\]);\nconst SEED", widget, re.S)
check("widget embeds ITEMS array", m is not None)
if m:
    wdata = json.loads(m.group(1))
    check("widget embeds 72 items", len(wdata) == 72, str(len(wdata)))
    check("widget item keys exactly as allowed",
          all(set(d) == {"blind_id", "scenario", "agent", "gt", "scenario_en", "agent_en",
                         "gt_en", "text_source", "hitl"} for d in wdata))
    check("widget ID != EN per item (>=70)",
          sum(1 for d in wdata if d["scenario"] != d["scenario_en"]) >= 70)
    check("widget blind_ids S-001..S-072",
          {d["blind_id"] for d in wdata} == {f"S-{n:03d}" for n in range(1, 73)})
check("widget blank-start logic present",
      "range.className='unset'" in widget and "cur = (saved!=null) ? saved : null" in widget
      and "Belum dipilih" in widget and "saveBtn.disabled" in widget)
check("widget rubric is Fraud rubric",
      "Keputusan benar 30" in widget and "Label pattern 15" in widget and "Pemakaian memori 10" in widget
      and "lulus ≥ 70" in widget)
check("widget bilingual labels present",
      "Teks asli (Inggris)" in widget and "Ground truth (pembanding)" in widget)

print()
if fail:
    print(f"FAILED: {len(fail)} checks: {fail}")
    sys.exit(1)
print("ALL CHECKS PASSED")
