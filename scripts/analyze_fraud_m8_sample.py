#!/usr/bin/env python3
"""Unblind + analyze the Fraud 72-item M8 sample ratings (widget state).

Inputs: widget scores (read 30 Nov ~03:23, all 72), sample key,
run JSONLs (auto scores + token counts).
Outputs: hidden_files/fraud-m8-rating-scores.json (raw scores),
hidden_files/fraud-m8-rating-analysis.json + printed summary.
Method: blind human rating (TRUE BLIND: no suggestions, blank controls).
"""
import json, statistics
from collections import Counter, defaultdict
from pathlib import Path

BASE = Path.home() / "workspace/goals/contextcon-hackathon-tema-2-never-solve-it-twice"
RES = BASE / "fraud/build/orderloop-fraud-memory/results"
HF = BASE / "hidden_files"

SCORES = {"S-001":75,"S-002":70,"S-003":100,"S-004":70,"S-005":85,"S-006":50,"S-007":80,"S-008":100,"S-009":70,"S-010":85,"S-011":85,"S-012":70,"S-013":85,"S-014":70,"S-015":90,"S-016":50,"S-017":70,"S-018":85,"S-019":50,"S-020":50,"S-021":50,"S-022":70,"S-023":85,"S-024":85,"S-025":70,"S-026":85,"S-027":100,"S-028":85,"S-029":70,"S-030":50,"S-031":70,"S-032":85,"S-033":100,"S-034":50,"S-035":85,"S-036":50,"S-037":100,"S-038":50,"S-039":85,"S-040":85,"S-041":70,"S-042":90,"S-043":85,"S-044":50,"S-045":70,"S-046":85,"S-047":100,"S-048":100,"S-049":85,"S-050":70,"S-051":85,"S-052":85,"S-053":85,"S-054":100,"S-055":85,"S-056":100,"S-057":90,"S-058":85,"S-059":70,"S-060":50,"S-061":85,"S-062":85,"S-063":90,"S-064":50,"S-065":85,"S-066":50,"S-067":85,"S-068":85,"S-069":70,"S-070":50,"S-071":70,"S-072":70}
assert len(SCORES) == 72

(HF / "fraud-m8-rating-scores.json").write_text(json.dumps(SCORES, indent=2, sort_keys=True) + "\n")

skey = json.loads((HF / "fraud-m8-rating-sample-key.json").read_text())["mapping"]

auto, tokens = {}, {}
for run in ["BASE1", "BASE2", "BASE3", "FRAUD1", "FRAUD2", "FRAUD3"]:
    for line in (RES / f"run-{run}.jsonl").read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            auto[(run, r["scenario_id"])] = r["m8_quality_auto"]
            tokens[(run, r["scenario_id"])] = r["m4_total_tokens"]

rows = []
for sid, score in SCORES.items():
    m = skey[sid]
    q = auto[(m["run"], m["scenario_id"])]
    rows.append({"blind_id": sid, "run": m["run"], "condition": m["condition"],
                 "scenario_id": m["scenario_id"], "kind": m["kind"],
                 "pattern": m["pattern"], "label": m["label"],
                 "human": score, "auto": q,
                 "tokens": tokens[(m["run"], m["scenario_id"])]})
rows.sort(key=lambda r: (r["condition"], r["run"], r["scenario_id"]))

def stats(rs):
    h = [r["human"] for r in rs]
    return {"n": len(rs), "mean": round(statistics.mean(h), 2),
            "median": statistics.median(h),
            "pass_n": sum(1 for v in h if v >= 70),
            "pass_rate": round(sum(1 for v in h if v >= 70) / len(h), 3) if h else None,
            "mean_tokens": round(statistics.mean([r["tokens"] for r in rs]), 1) if rs else None}

out = {"n": 72, "method": "blind human rating (TRUE BLIND: no assistant score/suggestion, blank controls)",
       "by_condition": {c: stats([r for r in rows if r["condition"] == c]) for c in ["BASE", "FRAUD"]},
       "by_run": {run: stats([r for r in rows if r["run"] == run])
                  for run in ["BASE1", "BASE2", "BASE3", "FRAUD1", "FRAUD2", "FRAUD3"]},
       "by_kind_condition": {}, "by_label_condition": {},
       "distribution": {}, "agreement": {}, "rows": rows}

for k in sorted({r["kind"] for r in rows}):
    for c in ["BASE", "FRAUD"]:
        rs = [r for r in rows if r["kind"] == k and r["condition"] == c]
        if rs:
            out["by_kind_condition"][f"{k}/{c}"] = stats(rs)
for lb in sorted({r["label"] for r in rows}):
    for c in ["BASE", "FRAUD"]:
        rs = [r for r in rows if r["label"] == lb and r["condition"] == c]
        if rs:
            out["by_label_condition"][f"{lb}/{c}"] = stats(rs)

dist = Counter(r["human"] for r in rows)
out["distribution"] = {"counts": dict(sorted(dist.items())),
                       "mean": round(statistics.mean([r["human"] for r in rows]), 2)}
diffs = [abs(r["human"] - r["auto"]) for r in rows]
agree_pass = sum(1 for r in rows if (r["human"] >= 70) == (r["auto"] >= 70))
out["agreement"] = {"mean_abs_diff_human_auto": round(statistics.mean(diffs), 2),
                    "pass_agreement_with_auto": f"{agree_pass}/72",
                    "exact_match": sum(1 for r in rows if r["human"] == r["auto"])}

# Welch t-test on human scores BASE vs FRAUD (if scipy available)
try:
    from scipy import stats as _st
    hb = [r["human"] for r in rows if r["condition"] == "BASE"]
    hf_ = [r["human"] for r in rows if r["condition"] == "FRAUD"]
    t, p = _st.ttest_ind(hf_, hb, equal_var=False)
    out["welch_human_fraud_minus_base"] = {"t": round(float(t), 2), "p": round(float(p), 4),
                                           "gap": round(statistics.mean(hf_) - statistics.mean(hb), 2)}
except Exception as e:
    out["welch_human_fraud_minus_base"] = {"error": f"scipy unavailable: {e}"}

(HF / "fraud-m8-rating-analysis.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
print(json.dumps({k: v for k, v in out.items() if k != "rows"}, indent=2, ensure_ascii=False))
