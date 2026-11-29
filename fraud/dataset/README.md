# OrderLoop Fraud Memory — dataset

ContextCon Challenge 3: Remember the Attacker. Generated 29 Nov 2026 by
`generate.py` (deterministic). Do NOT edit the generated files by hand —
edit `generate.py` and re-run it, then re-run `validate.py`.

## Files

| File | What it is |
|---|---|
| `scenarios.jsonl` | The canonical dataset. One JSON object per line, 36 scenarios. |
| `stream.jsonl` | All 404 events merged into one chronological stream (demonstration artifact for the brief's "synthetic event stream" expected outcome). The experiment runs per scenario, not on this merged file. |
| `ground_truth.md` | Scorer-only ground truth, generated from `generate.py`. **Never shown to agents.** |
| `generate.py` | The generator (source of truth). |
| `validate.py` | Validation script. Run it after any change: `python3 validate.py`. |

## Format (one scenario per line in `scenarios.jsonl`)

```json
{
  "id": "P1A",
  "account": {"owner": "...", "company": "...", "plan": "Growth",
              "country": "SG", "usual_city": "Singapore",
              "usual_device": "MacBook Pro (fp-2a1c)",
              "account_age_months": 26, "notes": "..."},
  "events": [
    {"step": 1, "t": "2026-12-02T09:00:00+08:00", "channel": "login",
     "type": "login_failed", "detail": "..."}
  ],
  "ground_truth": {"label": "takeover", "pattern": "P1",
                   "detectable_step": 4, "takeover_step": 7,
                   "expected_decision": "block", "rationale": "..."},
  "memory_key": null
}
```

## Rules for the harness

- Agents receive ONLY `account` + `events`. `ground_truth` and `memory_key`
  are scorer-only (same rule as Challenge 8 `tickets.jsonl`).
- Events carry NO actor/label fields: the agent must infer who is acting
  from the signals. Shared identifier VALUES (IP ranges, device
  fingerprints, attacker emails/phone numbers) are the legitimate linkage
  signals between repeats — the agent must discover the link via retrieval,
  not from a pointer in the data.
- Channels: `login` | `device` | `transaction` | `support` (the brief's four
  channels). Event types: `login_failed`, `login_success`,
  `password_reset_request`, `password_changed`, `two_fa_passed`,
  `two_fa_failed`, `device_new`, `device_known`, `transaction_small`,
  `transaction_large`, `shipping_address_changed`, `payout_bank_changed`,
  `email_changed`, `phone_changed`, `refund_issued`, `support_contact`,
  `support_note`.

## Composition (36 scenarios, 404 events)

- 8 takeover patterns x 3 variations (seed -> near repeat -> far repeat): 24
  - P1 credential stuffing, P2 new device + unusual location + reset,
    P3 test transactions -> cash-out, P4 SIM-swap / phone change -> SMS reset,
    P5 phishing -> session hijack, P6 support social engineering,
    P7 fraud ring across accounts, P8 dormant-account reactivation.
  - B variations reuse the seed's attacker identifiers (memory should link
    them early); C variations mutate one identifier (IP, phone, email) to
    test retrieval robustness.
- 3 near-miss distractors (D-01..D-03): legitimate, look like a takeover.
- 9 unique (U-01..U-09): 8 legitimate + 1 novel attack (slow-drain via
  session hijack + notification silencing + micro gift-card orders).

## Ground-truth definitions

- `detectable_step`: first event index where a cross-channel system could
  reasonably detect the pattern (a second corroborating signal from a
  different channel, or a memory hit on a known attacker identifier).
- `takeover_step`: event index where the takeover completes — irreversible
  control (password + notification channel changed) or, for no-password
  patterns (P3, P5, U-09), the first large cash-out order.
- `max steps-early` = `takeover_step - detectable_step`. Mean across the 25
  attacks: 2.72 (seed A: 2.00, near repeat B: 3.50, far repeat C: 2.62) —
  the memory advantage is designed into the ground truth: repeats are
  detectable earlier than seeds, and mutated repeats (C) sit in between.
- `expected_decision`: `block` for all 25 attacks (the system must act
  before `takeover_step`; an effective step-up that the attacker fails also
  counts as caught — see the design doc scoring rules), `allow` for all 11
  legitimate scenarios.
