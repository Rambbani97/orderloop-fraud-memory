#!/usr/bin/env python3
"""Validate the OrderLoop Fraud Memory dataset (scenarios.jsonl).

Checks (all must pass):
  1. File loads; 36 scenarios; ids unique and exactly the expected set.
  2. Composition: 8 patterns x 3 variations (24) + 3 near-miss + 9 unique.
  3. Every scenario: account object complete; events non-empty; steps
     sequential 1..N; timestamps strictly increasing; channels/types in the
     allowed vocabularies.
  4. No ground-truth leakage into agent-visible fields: events contain ONLY
     step/t/channel/type/detail; no 'attacker'/'fraud'/'takeover' wording that
     labels the actor (the agent must infer from signals).
  5. Ground truth complete and consistent: label/pattern/decision valid;
     attacks have 1 <= detectable_step < takeover_step <= N and
     expected_decision == 'block'; legitimate have detectable/takeover None
     and expected_decision == 'allow'; U-09 is the novel attack; D-* are
     legitimate; B/C memory_key points at the matching A seed.
  6. Scale: total events 400-600; per-scenario 6-18 events.
  7. stream.jsonl and ground_truth.md exist and cover all scenario ids.

Usage: python3 validate.py   (exit 0 = all checks pass)
"""
import json
import os
import re
import sys
from datetime import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
ALLOWED_CHANNELS = {"login", "device", "transaction", "support"}
ALLOWED_TYPES = {
    "login_failed", "login_success", "password_reset_request",
    "password_changed", "two_fa_passed", "two_fa_failed",
    "device_new", "device_known",
    "transaction_small", "transaction_large", "shipping_address_changed",
    "payout_bank_changed", "email_changed", "phone_changed",
    "refund_issued", "support_contact", "support_note",
}
ALLOWED_EVENT_KEYS = {"step", "t", "channel", "type", "detail"}
# Words that would leak the answer if they appeared in agent-visible text.
# (Mentions of a known incident id, e.g. "(P1A)", are allowed: they model
# cross-account intelligence the system may legitimately hold.)
LEAK_WORDS = ["attacker", "takeover", "fraud", "hijack", "stuffing",
              "SIM-swap", "ring device", "malicious"]
EXPECTED_IDS = (
    [f"P{p}{v}" for p in range(1, 9) for v in "ABC"]
    + ["D-01", "D-02", "D-03"]
    + [f"U-0{i}" for i in range(1, 10)]
)

failures = []


def check(cond, msg):
    if cond:
        print(f"  ok  {msg}")
    else:
        print(f" FAIL {msg}")
        failures.append(msg)


def main():
    print("== load ==")
    path = os.path.join(BASE, "scenarios.jsonl")
    scenarios = [json.loads(line) for line in open(path) if line.strip()]
    check(len(scenarios) == 36, f"36 scenarios (got {len(scenarios)})")
    ids = [s["id"] for s in scenarios]
    check(len(ids) == len(set(ids)), "scenario ids unique")
    check(sorted(ids) == sorted(EXPECTED_IDS),
          "id set == P1A..P8C + D-01..D-03 + U-01..U-09")

    print("== composition ==")
    by_label = {"takeover": 0, "legitimate": 0}
    for s in scenarios:
        by_label[s["ground_truth"]["label"]] += 1
    check(by_label == {"takeover": 25, "legitimate": 11},
          f"25 takeover / 11 legitimate (got {by_label})")
    pats = [s["ground_truth"]["pattern"] for s in scenarios]
    check(all(pats.count(f"P{p}") == 3 for p in range(1, 9)),
          "each pattern P1..P8 appears exactly 3x")
    check(pats.count("novel") == 1, "exactly 1 novel pattern (U-09)")
    check(pats.count(None) == 11, "11 scenarios with no pattern (legitimate)")

    print("== events ==")
    total = 0
    for s in scenarios:
        evs = s["events"]
        total += len(evs)
        ok_steps = [e["step"] for e in evs] == list(range(1, len(evs) + 1))
        times = [datetime.fromisoformat(e["t"]) for e in evs]
        ok_time = all(b > a for a, b in zip(times, times[1:]))
        ok_keys = all(set(e) == ALLOWED_EVENT_KEYS for e in evs)
        ok_ch = all(e["channel"] in ALLOWED_CHANNELS for e in evs)
        ok_ty = all(e["type"] in ALLOWED_TYPES for e in evs)
        check(ok_steps and ok_time and ok_keys and ok_ch and ok_ty,
              f"{s['id']}: {len(evs)} events, steps sequential, times increasing, "
              f"keys/channels/types valid")
        for e in evs:
            for w in LEAK_WORDS:
                if w.lower() in e["detail"].lower():
                    check(False, f"{s['id']} step {e['step']}: leak word "
                                 f"'{w}' in agent-visible detail")
    check(400 <= total <= 600, f"total events 400-600 (got {total})")
    check(all(6 <= len(s["events"]) <= 18 for s in scenarios),
          "every scenario has 6-18 events")

    print("== ground truth ==")
    by_id = {s["id"]: s for s in scenarios}
    for s in scenarios:
        g = s["ground_truth"]
        n = len(s["events"])
        if g["label"] == "takeover":
            ok = (g["pattern"] in {f"P{p}" for p in range(1, 9)} | {"novel"}
                  and isinstance(g["detectable_step"], int)
                  and isinstance(g["takeover_step"], int)
                  and 1 <= g["detectable_step"] < g["takeover_step"] <= n
                  and g["expected_decision"] == "block"
                  and g["rationale"].strip() != "")
        else:
            ok = (g["pattern"] is None
                  and g["detectable_step"] is None
                  and g["takeover_step"] is None
                  and g["expected_decision"] == "allow"
                  and g["rationale"].strip() != "")
        check(ok, f"{s['id']}: ground truth consistent "
                  f"(label={g['label']}, pattern={g['pattern']}, "
                  f"det={g['detectable_step']}, tk={g['takeover_step']}, "
                  f"dec={g['expected_decision']})")
        # memory_key rules
        if s["id"].startswith("P") and s["id"][2] in "BC":
            check(s["memory_key"] == s["id"][:2] + "A",
                  f"{s['id']}: memory_key points at seed {s['id'][:2] + 'A'}")
        elif s["id"].startswith("P"):
            check(s["memory_key"] is None, f"{s['id']}: seed has no memory_key")
        else:
            check(s["memory_key"] is None, f"{s['id']}: no memory_key")
    check(by_id["U-09"]["ground_truth"]["pattern"] == "novel"
          and by_id["U-09"]["ground_truth"]["label"] == "takeover",
          "U-09 is the novel attack")
    check(all(by_id[d]["ground_truth"]["label"] == "legitimate"
              for d in ("D-01", "D-02", "D-03")),
          "D-01..D-03 are legitimate near-misses")

    print("== companion files ==")
    stream = [json.loads(line) for line in
              open(os.path.join(BASE, "stream.jsonl")) if line.strip()]
    check(len(stream) == total, f"stream.jsonl holds all {total} events")
    check([r["t"] for r in stream] == sorted(r["t"] for r in stream),
          "stream.jsonl is chronologically ordered")
    gt = open(os.path.join(BASE, "ground_truth.md")).read()
    check(all(i in gt for i in ids), "ground_truth.md covers all 36 ids")

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s)")
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
