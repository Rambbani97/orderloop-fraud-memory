#!/usr/bin/env python3
"""Build results/results-table.json for OrderLoop Fraud Memory (Challenge 3).

Aggregates the 6 official run JSONLs (3 BASE + 3 FRAUD, 36 scenarios each)
and embeds results/significance.json. Cross-checks every aggregate against
the per-run summary JSONs; aborts on any mismatch > tolerance.

Definitions (computed from the JSONL rows, not copied from summaries):
  - quality_mean: mean m8_quality_auto over all 108 observations.
  - n_passed_quality: m8_quality_auto >= 70.
  - caught_rate: verify_checks.caught_before_takeover over takeover
    scenarios (25 per run).
  - false_positive_rate: verify_checks.false_positive over legitimate
    scenarios (11 per run).
  - steps_early: mean verify_checks.steps_early over caught takeovers.
  - repeat_hit_rate: fraction of repeat scenarios (16 per run) whose
    retrieval was a hit (m7_retrieval == "hit"), per app/metrics.py;
    BASE has no memory, so null.
  - protocol_violations: rows with protocol_violation true.
  - meko_searches_total: sum of context_search tool calls (m6_tool_calls).
  - cost_usd_total: sum m10_cost_usd.
"""
import json
import os
import statistics

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(ROOT, "results")


def load_run(condition, run):
    path = os.path.join(RESULTS, f"run-{condition}{run}.jsonl")
    return [json.loads(l) for l in open(path) if l.strip()]


def aggregate(condition):
    rows = []
    for run in (1, 2, 3):
        rows.extend(load_run(condition, run))
    assert len(rows) == 108, (condition, len(rows))

    tokens = [r["m4_total_tokens"] for r in rows]
    quality = [r["m8_quality_auto"] for r in rows]
    seconds = [r["m1_seconds"] for r in rows]
    n_pass = sum(1 for q in quality if q >= 70)

    takeover = [r for r in rows if r["label"] == "takeover"]
    legit = [r for r in rows if r["label"] == "legitimate"]
    assert len(takeover) == 75 and len(legit) == 33, (
        len(takeover), len(legit))
    caught = [r for r in takeover
              if r["verify_checks"]["caught_before_takeover"]]
    caught_rate = len(caught) / len(takeover)
    fp_rate = (sum(1 for r in legit if r["verify_checks"]["false_positive"])
               / len(legit))
    steps_early = statistics.fmean(
        [r["verify_checks"]["steps_early"] for r in caught])

    repeats = [r for r in rows if r["kind"] == "repeat"]
    assert len(repeats) == 48
    repeat_hit = None
    if condition == "FRAUD":
        repeat_hit = round(statistics.fmean(
            [1.0 if r["m7_retrieval"] == "hit" else 0.0
             for r in repeats]), 3)

    meko = sum(r["m6_tool_calls"].get("context_search", 0) for r in rows)
    violations = sum(1 for r in rows if r["protocol_violation"])
    cost = round(sum(r["m10_cost_usd"] for r in rows), 2)

    out = {
        "n_runs": 3,
        "n_scenarios": 108,
        "total_tokens": sum(tokens),
        "tokens_per_scenario": round(statistics.fmean(tokens), 1),
        "tokens_per_passing_scenario": round(
            statistics.fmean([r["m4_total_tokens"] for r in rows
                              if r["m8_quality_auto"] >= 70]), 1),
        "seconds_per_scenario": round(statistics.fmean(seconds), 2),
        "cost_usd_total": cost,
        "quality_mean": round(statistics.fmean(quality), 2),
        "n_passed_quality": n_pass,
        "pass_rate": round(n_pass / len(rows), 3),
        "caught_rate": round(caught_rate, 3),
        "false_positive_rate": round(fp_rate, 3),
        "steps_early": round(steps_early, 2),
        "repeat_hit_rate": repeat_hit,
        "protocol_violations": violations,
        "meko_searches_total": meko,
    }
    return out, rows


def cross_check(condition, agg):
    """Verify aggregates against the per-run summary 'all' blocks."""
    for run in (1, 2, 3):
        s = json.load(open(os.path.join(
            RESULTS, f"run-{condition}{run}-summary.json")))["all"]
        rows = load_run(condition, run)
        assert abs(statistics.fmean([r["m8_quality_auto"] for r in rows])
                   - s["m8_quality_auto"]["mean"]) < 0.01, (condition, run)
        assert abs(statistics.fmean([r["m4_total_tokens"] for r in rows])
                   - s["m4_total_tokens"]["mean"]) < 0.01, (condition, run)
        assert sum(1 for r in rows if r["m8_quality_auto"] >= 70) \
            == s["n_passed_quality"], (condition, run)
        assert s["protocol_violations"] == 0
    # Pooled values must match the mean of the 3 run summaries.
    summaries = [json.load(open(os.path.join(
        RESULTS, f"run-{condition}{run}-summary.json")))["all"]
        for run in (1, 2, 3)]
    for key, agg_key in [("m8_quality_auto", "quality_mean"),
                         ("m4_total_tokens", None)]:
        pooled = statistics.fmean([s[key]["mean"] for s in summaries])
        val = agg[agg_key] if agg_key else \
            agg["tokens_per_scenario"]
        assert abs(pooled - val) < 0.05, (condition, key, pooled, val)
    assert abs(statistics.fmean([s["caught_rate"] for s in summaries])
               - agg["caught_rate"]) < 0.002, condition
    assert abs(statistics.fmean([s["steps_early"]["mean"] for s in summaries])
               - agg["steps_early"]) < 0.05, condition
    if condition == "FRAUD":
        assert abs(statistics.fmean([s["repeat_hit_rate"] for s in summaries])
                   - agg["repeat_hit_rate"]) < 0.002, condition


def per_run_table(condition):
    table = {}
    for run in (1, 2, 3):
        rows = load_run(condition, run)
        s = json.load(open(os.path.join(
            RESULTS, f"run-{condition}{run}-summary.json")))["all"]
        table[f"{condition}{run}"] = {
            "quality_mean": s["m8_quality_auto"]["mean"],
            "n_passed_quality": s["n_passed_quality"],
            "tokens_per_scenario": round(
                statistics.fmean([r["m4_total_tokens"] for r in rows]), 1),
            "caught_rate": s["caught_rate"],
            "false_positive_rate": s["false_positive_rate"],
            "steps_early": s["steps_early"]["mean"],
            "repeat_hit_rate": s["repeat_hit_rate"],
            "protocol_violations": s["protocol_violations"],
            "meko_searches_total": s["meko_searches_total"],
            "cost_usd_total": s["m10_cost_usd"],
        }
    return table


def main():
    base, _ = aggregate("BASE")
    fraud, _ = aggregate("FRAUD")
    cross_check("BASE", base)
    cross_check("FRAUD", fraud)

    sig = json.load(open(os.path.join(RESULTS, "significance.json")))
    # The significance block must match the table's pooled means.
    assert abs(sig["quality"]["base_mean"] - base["quality_mean"]) < 0.01
    assert abs(sig["quality"]["fraud_mean"] - fraud["quality_mean"]) < 0.01
    assert abs(sig["tokens"]["base_mean"] - base["tokens_per_scenario"]) < 0.05
    assert abs(sig["tokens"]["fraud_mean"]
               - fraud["tokens_per_scenario"]) < 0.05

    out = {
        "baseline": base,
        "fraud": fraud,
        "runs": {**per_run_table("BASE"), **per_run_table("FRAUD")},
        "reduction_factor": {
            "tokens_per_scenario": round(
                base["tokens_per_scenario"] / fraud["tokens_per_scenario"], 2),
            "tokens_per_passing_scenario": round(
                base["tokens_per_passing_scenario"]
                / fraud["tokens_per_passing_scenario"], 2),
            "pct_fewer_tokens_per_scenario": round(
                100 * (1 - fraud["tokens_per_scenario"]
                       / base["tokens_per_scenario"]), 1),
        },
        "quality_delta_fraud_minus_base":
            round(fraud["quality_mean"] - base["quality_mean"], 2),
        "significance": sig,
    }
    with open(os.path.join(RESULTS, "results-table.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
