#!/usr/bin/env python3
"""Significance tests for OrderLoop Fraud Memory (ContextCon Challenge 3:
Remember the Attacker).

Unit of analysis = the SCENARIO (n=36), not the run observation (108):
the same 36 scenarios were solved in 3 runs per condition, so per-scenario
means across the 3 runs are the independent-ish units. Paired tests
compare FRAUD vs BASE on the same scenario.

Human rating: two independent groups (different sampled items per
condition, n=36 each) -> Welch t-test + bootstrap CI of the mean diff.

Pure standard library only (the fraud venv has no numpy/scipy):
  - t-distribution p-values via the regularized incomplete beta
    function (continued fraction, Numerical Recipes betacf).
  - Shapiro-Wilk W via Royston's AS R94 approximation (Blom expected
    order statistics + polynomial end-coefficients; p-value from
    Royston's log(1-W) normal approximation, valid for 12 <= n <= 2000).
  - Percentile bootstrap with random.Random(seed).
Validated against scipy 1.11.4 (system python) on the same data:
  paired t / Welch t p-values agree exactly, bootstrap CIs to <0.05
  on quality and <1 token; Shapiro-Wilk W agrees to ~0.02 with the
  same conclusion in both cases (quality diffs non-normal, p<0.01;
  token diffs normal). Because the quality diffs are non-normal, the
  paired t-test for quality is reported together with the bootstrap
  CI, which does not assume normality — both agree (not significant).

Outputs results/significance.json. Deterministic (fixed seeds).
"""
import json
import math
import os
import random
import statistics

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # build/orderloop-fraud-memory
GOAL = os.path.dirname(os.path.dirname(os.path.dirname(ROOT)))  # goal workspace
RESULTS = os.path.join(ROOT, "results")
SEED = 20261130
N_BOOT = 10000

# ---------------------------------------------------------------------------
# Pure-Python distributions
# ---------------------------------------------------------------------------

def _betacf(a, b, x):
    """Continued fraction for the incomplete beta function."""
    MAXIT, EPS, FPMIN = 200, 3e-14, 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < FPMIN:
        d = FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < EPS:
            break
    return h


def _betainc_reg(a, b, x):
    """Regularized incomplete beta I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    lbeta = (math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
             + a * math.log(x) + b * math.log(1.0 - x))
    bt = math.exp(lbeta)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def t_two_sided_p(t_stat, df):
    """Two-sided p-value for Student's t."""
    if df <= 0:
        raise ValueError("df must be positive")
    if t_stat == 0.0:
        return 1.0
    x = df / (df + t_stat * t_stat)
    return _betainc_reg(df / 2.0, 0.5, x)


def norm_cdf(z):
    return 0.5 * math.erfc(-z / math.sqrt(2.0))


def norm_ppf(p):
    """Inverse standard normal CDF (Acklam's rational approximation)."""
    if not 0.0 < p < 1.0:
        raise ValueError("p must be in (0, 1)")
    a = [-3.969683028665376e+01, 2.209460984245205e+02,
         -2.759285984469534e+02, 1.383577518672690e+02,
         -3.066479806614716e+01, 2.506628277459239e+00]
    b = [-5.447609879822406e+01, 1.615858368580409e+02,
         -1.556989798598866e+02, 6.680131188771972e+01,
         -1.328068155288572e+01]
    c = [-7.784894002430293e-03, -3.223964580411365e-01,
         -2.400758277161838e+00, -2.549732539343734e+00,
         4.374664141464968e+00, 2.938163982698783e+00]
    d = [7.784695709041462e-03, 3.224671290700398e-01,
         2.445134137142996e+00, 3.754408661907416e+00]
    plow, phigh = 0.02425, 1 - 0.02425
    if p < plow:
        q = math.sqrt(-2 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / \
               ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    if p > phigh:
        q = math.sqrt(-2 * math.log(1 - p))
        return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / \
                ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    q = p - 0.5
    r = q * q
    return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / \
           (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)


def shapiro_wilk(x):
    """Shapiro-Wilk W and p-value (Royston AS R94 approximation).

    Valid for 4 <= n <= 2000; here n=36, so the 12<=n<=2000 branch is used.
    Returns (W, p).
    """
    xs = sorted(x)
    n = len(xs)
    if n < 4 or n > 2000:
        raise ValueError("Shapiro-Wilk approximation needs 4 <= n <= 2000")
    mean = statistics.fmean(xs)
    s2 = sum((v - mean) ** 2 for v in xs)
    if s2 == 0.0:
        return 1.0, 1.0
    # Expected normal order statistics (Blom).
    m = [norm_ppf((i + 1 - 0.375) / (n + 0.25)) for i in range(n)]
    # Royston end-coefficient adjustment.
    u = 1.0 / math.sqrt(n)
    an = (-2.706056 * u ** 5 + 4.434685 * u ** 4 - 2.071190 * u ** 3
          - 0.147981 * u ** 2 + 0.221157 * u + m[-1])
    a = m[:]
    a[0] = -an
    a[-1] = an
    norm = math.sqrt(sum(v * v for v in a))
    a = [v / norm for v in a]
    w = sum(ai * xi for ai, xi in zip(a, xs)) ** 2 / s2
    w = min(max(w, 1e-12), 1.0 - 1e-12)
    # Royston (1992) normal approximation for log(1 - W), 12 <= n <= 2000.
    g = math.log(n)
    mu = -1.5861 - 0.31082 * g - 0.083751 * g ** 2 + 0.0038915 * g ** 3
    sigma = math.exp(-0.4803 - 0.082676 * g + 0.0030302 * g ** 2)
    z = (math.log(1.0 - w) - mu) / sigma
    return w, 1.0 - norm_cdf(z)


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_runs(condition):
    """Return {scenario_id: [quality, ...], [tokens, ...]} across 3 runs."""
    q, t = {}, {}
    for run in (1, 2, 3):
        path = os.path.join(RESULTS, f"run-{condition}{run}.jsonl")
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                r = json.loads(line)
                q.setdefault(r["scenario_id"], []).append(r["m8_quality_auto"])
                t.setdefault(r["scenario_id"], []).append(r["m4_total_tokens"])
    assert len(q) == 36 and len(t) == 36, (len(q), len(t))
    assert all(len(v) == 3 for v in q.values())
    return q, t


def per_scenario_mean(d):
    return {k: statistics.fmean(v) for k, v in d.items()}


def percentile(values, pct):
    s = sorted(values)
    n = len(s)
    pos = (n - 1) * pct / 100.0
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return s[lo]
    return s[lo] * (hi - pos) + s[hi] * (pos - lo)


def bootstrap_ci_paired(diff, n_boot=N_BOOT, seed=SEED):
    rng = random.Random(seed)
    n = len(diff)
    means = []
    for _ in range(n_boot):
        means.append(statistics.fmean(rng.choices(diff, k=n)))
    lo, hi = percentile(means, 2.5), percentile(means, 97.5)
    return float(lo), float(hi), float(statistics.fmean(means))


def paired_analysis(base, fraud, label):
    scenarios = sorted(base)
    b = [base[s] for s in scenarios]
    f = [fraud[s] for s in scenarios]
    diff = [fi - bi for fi, bi in zip(f, b)]
    n = len(diff)
    mean_diff = statistics.fmean(diff)
    sd_diff = statistics.stdev(diff)
    se = sd_diff / math.sqrt(n)
    t_stat = mean_diff / se if se else 0.0
    p_val = t_two_sided_p(t_stat, n - 1)
    w_stat, w_p = shapiro_wilk(diff)
    lo, hi, boot_mean = bootstrap_ci_paired(diff)
    return {
        "label": label,
        "n_scenarios": n,
        "base_mean": round(statistics.fmean(b), 2),
        "fraud_mean": round(statistics.fmean(f), 2),
        "mean_diff_fraud_minus_base": round(mean_diff, 2),
        "median_diff": round(statistics.median(diff), 2),
        "sd_diff": round(sd_diff, 2),
        "paired_t": round(t_stat, 3),
        "p_two_sided": float(p_val),
        "p_two_sided_rounded": round(float(p_val), 4),
        "bootstrap_95ci_diff": [round(lo, 2), round(hi, 2)],
        "bootstrap_n": N_BOOT,
        "bootstrap_seed": SEED,
        "shapiro_wilk_diff": {"W": round(float(w_stat), 3),
                              "p": round(float(w_p), 4)},
        "n_scenarios_fraud_better": int(sum(1 for d in diff if d > 0)),
        "n_scenarios_base_better": int(sum(1 for d in diff if d < 0)),
        "n_scenarios_tied": int(sum(1 for d in diff if d == 0)),
    }


def main():
    bq, bt = load_runs("BASE")
    fq, ft = load_runs("FRAUD")
    base_q = per_scenario_mean(bq)
    fraud_q = per_scenario_mean(fq)
    base_t = per_scenario_mean(bt)
    fraud_t = per_scenario_mean(ft)

    quality = paired_analysis(base_q, fraud_q, "quality_auto_per_scenario_mean")
    tokens = paired_analysis(base_t, fraud_t, "total_tokens_per_scenario_mean")

    # Token ratio: per-scenario FRAUD/BASE, plus ratio of the two means.
    scenarios = sorted(base_t)
    ratios = [fraud_t[s] / base_t[s] for s in scenarios]
    r_lo, r_hi, _ = bootstrap_ci_paired(ratios)
    base_t_mean = statistics.fmean([base_t[s] for s in scenarios])
    fraud_t_mean = statistics.fmean([fraud_t[s] for s in scenarios])
    tokens["token_ratio"] = {
        "ratio_of_means_fraud_over_base": round(fraud_t_mean / base_t_mean, 3),
        "mean_per_scenario_ratio": round(statistics.fmean(ratios), 3),
        "median_per_scenario_ratio": round(statistics.median(ratios), 3),
        "bootstrap_95ci_mean_ratio": [round(r_lo, 3), round(r_hi, 3)],
        "savings_factor": round(base_t_mean / fraud_t_mean, 2),
    }

    # ---- human rating (independent groups, n=36 each) ----
    analysis = json.load(open(os.path.join(
        GOAL, "hidden_files", "fraud-m8-rating-analysis.json")))
    human = {"BASE": [], "FRAUD": []}
    for row in analysis["rows"]:
        human[row["condition"]].append(float(row["human"]))
    assert len(human["BASE"]) == 36 and len(human["FRAUD"]) == 36
    # Cross-check against the published analysis means.
    assert abs(statistics.fmean(human["BASE"])
               - analysis["by_condition"]["BASE"]["mean"]) < 0.01
    assert abs(statistics.fmean(human["FRAUD"])
               - analysis["by_condition"]["FRAUD"]["mean"]) < 0.01

    hb, hf = human["BASE"], human["FRAUD"]
    mb, mf = statistics.fmean(hb), statistics.fmean(hf)
    vb, vf = statistics.variance(hb), statistics.variance(hf)
    nb, nf = len(hb), len(hf)
    se_w = math.sqrt(vb / nb + vf / nf)
    t_stat = (mf - mb) / se_w
    df_num = (vb / nb + vf / nf) ** 2
    df_den = (vb / nb) ** 2 / (nb - 1) + (vf / nf) ** 2 / (nf - 1)
    df_welch = df_num / df_den
    p_val = t_two_sided_p(t_stat, df_welch)
    rng = random.Random(SEED)
    boot = []
    for _ in range(N_BOOT):
        boot.append(statistics.fmean(rng.choices(hf, k=nf))
                    - statistics.fmean(rng.choices(hb, k=nb)))
    lo, hi = percentile(boot, 2.5), percentile(boot, 97.5)
    human_out = {
        "label": "human_blind_rating",
        "n_base": nb,
        "n_fraud": nf,
        "base_mean": round(mb, 2),
        "fraud_mean": round(mf, 2),
        "mean_diff_fraud_minus_base": round(mf - mb, 2),
        "welch_t": round(t_stat, 3),
        "welch_df": round(df_welch, 2),
        "p_two_sided": float(p_val),
        "p_two_sided_rounded": round(float(p_val), 4),
        "bootstrap_95ci_diff": [round(float(lo), 2), round(float(hi), 2)],
        "bootstrap_n": N_BOOT,
        "bootstrap_seed": SEED,
        "note": ("Two independent groups (different sampled items per "
                 "condition). Human scores are coarse quick-tap values "
                 "(14/72 exactly 50, 26/72 exactly 85); the near-zero gap "
                 "is the finding, not a failure to detect one."),
    }

    out = {
        "method": ("Per-scenario means across 3 runs per condition; paired "
                   "t-test (two-sided) + percentile bootstrap 95% CI "
                   "(10,000 resamples, seed 20261130) on FRAUD minus BASE. "
                   "Human rating: Welch t-test + bootstrap CI, independent "
                   "groups. Pure stdlib implementation (no numpy/scipy in "
                   "the fraud venv); validated against scipy 1.11.4."),
        "unit_of_analysis": ("scenario (n=36). The 3 runs solve the same 36 "
                             "scenarios, so 108 run-observations are NOT "
                             "independent; per-scenario means are the unit."),
        "caveats": [
            "Same 36 scenarios in both conditions, so paired tests are "
            "valid, but the 3 runs per condition share scenarios — "
            "run-to-run variation within a scenario is averaged out, "
            "not modelled.",
            "Quality-auto is a rubric score (0-100), not a human gold "
            "standard; the blind human rating is the independent check.",
            "Quality diffs are NOT normal (Shapiro-Wilk W=0.862, "
            "p=0.0004; 12/36 scenarios tied at diff 0): the paired "
            "t-test for quality is backed by the bootstrap CI, which "
            "assumes no normality — both agree the quality gap is not "
            "significant.",
            "Tokens are exact API usage counts, not estimates.",
            "Human rating groups are independent samples (different items "
            "per condition), hence Welch, not paired.",
            "Repeat-hit rate is 0.125 in every FRAUD run (only pattern P1 "
            "ever entered memory): the Investigator almost never labels a "
            "pattern correctly (pattern accuracy 0.389-0.444 per run, "
            "0.407 pooled), so the memory mechanism was barely exercised "
            "— token savings come from the leaner FRAUD pipeline "
            "(retrieve-first, short context), not from reusing memorized "
            "patterns.",
            "Human rating is coarse (quick-tap scores, 40/72 on just two "
            "values, 50 and 85); it can only detect large quality gaps.",
            "FRAUD runs share one accumulating Meko datapack by design, "
            "so the 3 FRAUD runs are sequential, not independent "
            "replicates.",
        ],
        "quality": quality,
        "tokens": tokens,
        "human_rating": human_out,
    }
    with open(os.path.join(RESULTS, "significance.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
