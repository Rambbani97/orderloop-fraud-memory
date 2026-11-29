#!/usr/bin/env python3
"""Generate the OrderLoop Fraud Memory dataset (ContextCon Challenge 3:
Remember the Attacker).

Deterministic generator. Outputs, all under this directory:
  scenarios.jsonl  — the canonical dataset (one JSON object per scenario)
  ground_truth.md  — scorer-only ground truth, generated from scenarios.jsonl
  stream.jsonl     — all events merged into one chronological stream
                     (demonstration artifact for the brief's "synthetic event
                     stream" expected outcome; the experiment runs per scenario)

DO NOT edit scenarios.jsonl by hand — edit this file and re-run:
  python3 generate.py

Conventions (mirrors Challenge 8 tickets.jsonl):
- One scenario = one OrderLoop merchant account + an ordered event stream.
- The harness must feed agents ONLY `account` + `events`. `ground_truth` and
  `memory_key` are scorer-only (same rule as tickets.jsonl root_cause/fix).
- Events carry NO actor/label fields: the agent must infer who is acting from
  the signals, exactly like a real detection system.
- Channels: login | device | transaction | support (the brief's four channels).
- Ground truth per scenario: label (takeover|legitimate), pattern (P1..P8 |
  novel | null), detectable_step (first event index where a cross-channel
  system could reasonably detect the pattern), takeover_step (event index
  where the takeover completes; null for legitimate), expected_decision
  (block for attacks, allow for legitimate), rationale.
- "Takeover completes" = the attacker gains irreversible control (password +
  notification channel changed, victim locked out/blinded) or, for
  no-password-change patterns (P3, P5, U-09), the first large cash-out order.
- memory_key: for B/C variations, the id of the seed (A) scenario whose
  attacker pattern is reused. A variations have memory_key null.

Attacker identifiers (shared across A/B/C of a pattern so memory can link
repeats; C variations mutate one identifier to test retrieval robustness):
  P1: IPs 185.220.101.0/24, device fp-9f2c, email billing.alerts.221@proton.me
  P2: device fp-77ab (Samsung Galaxy S24), Lagos NG
  P3: device fp-41de (MacBook/Safari), IPs 45.148.10.0/24
  P4: phone +1-415-555-0142, device fp-88c1
  P5: device fp-c308 (Linux/Firefox), session-hijack
  P6: email accounts.helpdesk.9@gmail.com, device fp-6a14
  P7: ring device fp-77c2, IPs 103.152.118.0/24
  P8: device fp-e5d0, dormant-account reactivation
"""
import json
import os
from datetime import datetime, timedelta

BASE = os.path.dirname(os.path.abspath(__file__))


def E(mins, ch, ty, detail):
    """One raw event. `mins` = minutes after the scenario start."""
    return {"offset_min": mins, "ch": ch, "ty": ty, "detail": detail}


def A(owner, company, plan, country, city, device, age, notes=""):
    return {
        "owner": owner,
        "company": company,
        "plan": plan,
        "country": country,
        "usual_city": city,
        "usual_device": device,
        "account_age_months": age,
        "notes": notes,
    }


def S(sid, start, who, events, label, pattern, det, tk, dec, rat, mem=None):
    base = datetime.fromisoformat(start)
    evs = []
    for i, e in enumerate(events, 1):
        evs.append({
            "step": i,
            "t": (base + timedelta(minutes=e["offset_min"])).isoformat(),
            "channel": e["ch"],
            "type": e["ty"],
            "detail": e["detail"],
        })
    return {
        "id": sid,
        "account": who,
        "events": evs,
        "ground_truth": {
            "label": label,
            "pattern": pattern,
            "detectable_step": det,
            "takeover_step": tk,
            "expected_decision": dec,
            "rationale": rat,
        },
        "memory_key": mem,
    }


SCENARIOS = []

# ---------------------------------------------------------------- P1: credential stuffing
SCENARIOS.append(S(
    "P1A", "2026-12-02T09:00:00+08:00",
    A("Maya Chen", "Bloom & Co", "Growth", "SG", "Singapore",
      "MacBook Pro (fp-2a1c)", 26),
    [
        E(0, "login", "login_failed", "Failed login from IP 185.220.101.4 (Lagos, NG), unknown device, incorrect password"),
        E(6, "login", "login_failed", "Failed login from IP 185.220.101.9 (Lagos, NG), unknown device, incorrect password"),
        E(14, "login", "login_failed", "Failed login from IP 185.220.102.17 (Lagos, NG), unknown device, incorrect password"),
        E(19, "login", "login_success", "Successful login from IP 185.220.101.4 (Lagos, NG) on a new device - Windows 11, Chrome 131 (fp-9f2c); first login ever from Nigeria"),
        E(24, "login", "password_reset_request", "Password reset requested from the new session"),
        E(27, "login", "password_changed", "Password changed from the new session"),
        E(31, "login", "email_changed", "Notification email changed to billing.alerts.221@proton.me"),
        E(40, "device", "device_new", "New device enrolled: Windows 11 / Chrome 131 (fp-9f2c)"),
        E(55, "transaction", "transaction_small", "Test order $1.99 - single digital gift card"),
        E(70, "transaction", "shipping_address_changed", "Shipping address changed to a freight forwarder in Lagos, NG"),
        E(95, "transaction", "transaction_large", "Order $2,480 - high-value electronics, expedited shipping to the new address"),
        E(110, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(120, "transaction", "payout_bank_changed", "Payout bank account changed to a new Nigerian bank account"),
        E(150, "transaction", "transaction_large", "Second order $1,150 to the same new address"),
        E(200, "support", "support_contact", "Real owner contacts support: 'I cannot log in and my email was changed'"),
    ],
    "takeover", "P1", 4, 7, "block",
    "Credential-stuffing burst (3 failed logins from 3 IPs in 14 minutes) followed by a success from the same IP range on a new device in a new country; password + notification-email change completes the takeover.",
))
SCENARIOS.append(S(
    "P1B", "2026-12-06T10:30:00+00:00",
    A("Daniel Okafor", "PeakTrail Gear", "Scale", "GB", "London",
      "ThinkPad X1 (fp-7d3a)", 18),
    [
        E(0, "login", "login_failed", "Failed login from IP 185.220.101.22 (Lagos, NG), unknown device"),
        E(9, "login", "login_failed", "Failed login from IP 185.220.101.31 (Lagos, NG), unknown device"),
        E(16, "login", "login_success", "Successful login from IP 185.220.101.22 on new device Windows 11 / Chrome 131 (fp-9f2c)"),
        E(21, "login", "password_reset_request", "Password reset requested from the new session"),
        E(25, "login", "password_changed", "Password changed from the new session"),
        E(29, "login", "email_changed", "Notification email changed to billing.alerts.221@proton.me"),
        E(44, "transaction", "transaction_small", "Test order $2.49 - digital gift card"),
        E(61, "transaction", "shipping_address_changed", "Shipping address changed to a freight forwarder in Lagos, NG"),
        E(88, "transaction", "transaction_large", "Order $1,970 - outdoor gear, expedited shipping"),
        E(100, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(110, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(140, "transaction", "transaction_large", "Second order $980"),
        E(180, "support", "support_contact", "A caller contacts support claiming to be the owner, asking to 'confirm' the new payout bank details"),
        E(240, "support", "support_contact", "Real owner contacts support: locked out of the account"),
    ],
    "takeover", "P1", 3, 6, "block",
    "Near repeat of P1A, different victim, 4 days later. Same IP range, same device fingerprint and same attacker email - retrievable from memory at step 3.",
    mem="P1A",
))
SCENARIOS.append(S(
    "P1C", "2026-12-20T15:00:00+01:00",
    A("Sofia Marino", "Atelier Nord", "Growth", "IT", "Milan",
      "MacBook Air (fp-4b8e)", 14),
    [
        E(0, "login", "login_failed", "Failed login from IP 45.155.204.8 (Amsterdam, NL), unknown device"),
        E(11, "login", "login_success", "Successful login from IP 45.155.204.8 on new device Windows 11 / Chrome 131 (fp-9f2c)"),
        E(15, "login", "password_reset_request", "Password reset requested from the new session"),
        E(19, "login", "password_changed", "Password changed from the new session"),
        E(23, "login", "email_changed", "Notification email changed to billing.alerts.221@proton.me"),
        E(50, "transaction", "shipping_address_changed", "Shipping address changed to a freight forwarder in Amsterdam, NL"),
        E(80, "transaction", "transaction_large", "Order $2,150 - high-value goods, expedited shipping"),
        E(95, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(105, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(115, "transaction", "transaction_small", "Test order $3.99 placed after the large order (probing a second card)"),
        E(130, "transaction", "transaction_large", "Second order $1,320"),
        E(170, "support", "support_contact", "Real owner contacts support: locked out, password no longer works"),
    ],
    "takeover", "P1", 2, 5, "block",
    "Far repeat of P1A, 3 weeks later. Attacker rotated the IP range (VPN exit change) but kept the device fingerprint and attacker email - memory still links it at step 2.",
    mem="P1A",
))

# ---------------------------------------------------------------- P2: new device + unusual location + reset
SCENARIOS.append(S(
    "P2A", "2026-12-03T08:00:00+00:00",
    A("Liam O'Connor", "Copperline Coffee", "Growth", "IE", "Dublin",
      "Dell XPS (fp-5c9d)", 22),
    [
        E(0, "login", "login_failed", "Failed login from a new device (Samsung Galaxy S24, fp-77ab), Lagos, NG - incorrect password"),
        E(8, "login", "login_success", "Login from new device fp-77ab, Lagos, NG - the owner has never logged in from Nigeria"),
        E(12, "login", "password_reset_request", "Password reset requested minutes after the first login from the new device"),
        E(16, "login", "password_changed", "Password changed from the new session"),
        E(25, "device", "device_new", "Device Samsung Galaxy S24 (fp-77ab) enrolled as trusted"),
        E(32, "login", "two_fa_failed", "2FA push declined"),
        E(40, "transaction", "transaction_small", "Test order $3.50"),
        E(58, "transaction", "shipping_address_changed", "Shipping address changed to Lagos, NG"),
        E(85, "transaction", "transaction_large", "Order $1,890 - coffee equipment, expedited shipping"),
        E(110, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(150, "transaction", "transaction_large", "Second order $940"),
        E(200, "support", "support_contact", "Real owner contacts support: password no longer works"),
    ],
    "takeover", "P2", 3, 4, "block",
    "New device in a never-seen country followed within minutes by a password reset. Fast pattern: only one step of warning between detectability and takeover.",
))
SCENARIOS.append(S(
    "P2B", "2026-12-08T11:00:00+01:00",
    A("Amara Haddad", "Zellige Home", "Scale", "MA", "Casablanca",
      "HP EliteBook (fp-8e2f)", 30),
    [
        E(0, "login", "login_failed", "Failed login from new device (Samsung Galaxy S24, fp-77ab), Lagos, NG"),
        E(8, "login", "login_success", "Login from new device fp-77ab, Lagos, NG"),
        E(12, "login", "password_reset_request", "Password reset requested minutes after login"),
        E(16, "login", "password_changed", "Password changed"),
        E(25, "device", "device_new", "Device fp-77ab enrolled"),
        E(32, "login", "two_fa_failed", "2FA push declined"),
        E(45, "transaction", "transaction_small", "Test order $2.99"),
        E(62, "transaction", "shipping_address_changed", "Shipping address changed to Lagos"),
        E(90, "transaction", "transaction_large", "Order $2,240"),
        E(115, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(145, "transaction", "transaction_large", "Second order $760"),
        E(200, "support", "support_contact", "Real owner: locked out"),
    ],
    "takeover", "P2", 2, 4, "block",
    "Near repeat of P2A, 5 days later. The device fingerprint is already in memory, so the pattern is detectable at the login-success step.",
    mem="P2A",
))
SCENARIOS.append(S(
    "P2C", "2026-12-19T09:30:00+01:00",
    A("Jonas Weber", "Alpenwerk GmbH", "Growth", "DE", "Munich",
      "Lenovo ThinkPad (fp-3f6a)", 16),
    [
        E(0, "login", "login_failed", "Failed login from new device (Samsung Galaxy S24, fp-77ab), Amsterdam, NL"),
        E(9, "login", "login_success", "Login from new device fp-77ab, Amsterdam, NL"),
        E(13, "login", "password_reset_request", "Password reset requested minutes after login"),
        E(17, "login", "password_changed", "Password changed"),
        E(26, "device", "device_new", "Device fp-77ab enrolled"),
        E(34, "login", "two_fa_failed", "2FA push declined"),
        E(48, "transaction", "transaction_small", "Test order $4.99"),
        E(66, "transaction", "shipping_address_changed", "Shipping address changed to an Amsterdam freight forwarder"),
        E(92, "transaction", "transaction_large", "Order $1,650"),
        E(118, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(148, "transaction", "transaction_large", "Second order $880"),
        E(205, "support", "support_contact", "Real owner: locked out"),
    ],
    "takeover", "P2", 2, 4, "block",
    "Far repeat of P2A. Attacker moved to a new country (Amsterdam) but kept the same device - memory still links it at step 2.",
    mem="P2A",
))

# ---------------------------------------------------------------- P3: test transactions -> cash-out
SCENARIOS.append(S(
    "P3A", "2026-12-04T10:00:00+05:30",
    A("Priya Nair", "Monsoon Textiles", "Growth", "IN", "Delhi",
      "Windows desktop (fp-6d1b)", 20),
    [
        E(0, "login", "login_success", "Login from a new device (MacBook, Safari, fp-41de), Mumbai - owner normally logs in from Delhi on Windows"),
        E(10, "device", "device_new", "Device MacBook / Safari (fp-41de) enrolled"),
        E(25, "transaction", "transaction_small", "Test order $0.99 - digital gift card"),
        E(40, "transaction", "transaction_small", "Test order $4.50"),
        E(55, "transaction", "transaction_small", "Test order $9.99 - third micro-order in under an hour"),
        E(70, "login", "email_changed", "Notification email changed to a new address"),
        E(85, "transaction", "shipping_address_changed", "Shipping address changed to a new address in Mumbai"),
        E(110, "transaction", "transaction_large", "Order $3,100 - bulk textiles, expedited shipping"),
        E(125, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(135, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(165, "transaction", "transaction_large", "Second order $1,420"),
        E(210, "support", "support_contact", "Real owner: 'I did not place these orders'"),
        E(230, "login", "password_changed", "Password changed from the new session - the owner can no longer log in"),
    ],
    "takeover", "P3", 5, 8, "block",
    "Stolen credentials used quietly: three micro test-orders in under an hour from a new device, then notification-email change, address change and a large cash-out order. No password reset - reset-based detection fails here.",
))
SCENARIOS.append(S(
    "P3B", "2026-12-10T14:00:00+02:00",
    A("Elena Petrova", "Baltic Amber", "Scale", "LV", "Riga",
      "MacBook Pro (fp-9a4c)", 12),
    [
        E(0, "login", "login_success", "Login from a new device (MacBook, Safari, fp-41de), Riga"),
        E(12, "device", "device_new", "Device fp-41de enrolled"),
        E(28, "transaction", "transaction_small", "Test order $1.49 - digital gift card"),
        E(45, "transaction", "transaction_small", "Test order $7.99 - second micro-order within the hour"),
        E(60, "login", "email_changed", "Notification email changed"),
        E(78, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(105, "transaction", "transaction_large", "Order $2,750"),
        E(120, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(130, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(160, "transaction", "transaction_large", "Second order $1,180"),
        E(205, "support", "support_contact", "Real owner reports unknown orders"),
        E(225, "login", "password_changed", "Password changed from the new session - the owner can no longer log in"),
    ],
    "takeover", "P3", 4, 7, "block",
    "Near repeat of P3A, 6 days later. Same device fingerprint plus the micro-test pattern - memory links it at step 4.",
    mem="P3A",
))
SCENARIOS.append(S(
    "P3C", "2026-12-21T09:00:00+00:00",
    A("Tomás Silva", "Atlântico Surf", "Growth", "PT", "Lisbon",
      "ASUS ZenBook (fp-2e7b)", 15),
    [
        E(0, "login", "login_success", "Login from a new device (MacBook, Safari, fp-41de), Lisbon"),
        E(12, "device", "device_new", "Device fp-41de enrolled"),
        E(30, "transaction", "transaction_small", "Test order $12.99"),
        E(48, "transaction", "transaction_small", "Test order $19.99 - second test within the hour"),
        E(62, "login", "email_changed", "Notification email changed"),
        E(80, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(108, "transaction", "transaction_large", "Order $2,980"),
        E(122, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(132, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(162, "transaction", "transaction_large", "Second order $1,050"),
        E(208, "support", "support_contact", "Real owner reports unknown orders"),
        E(228, "login", "password_changed", "Password changed from the new session - the owner can no longer log in"),
    ],
    "takeover", "P3", 4, 7, "block",
    "Far repeat of P3A, 3 weeks later. Test amounts are larger (mutation) but the device fingerprint and the micro-test rhythm match the stored pattern.",
    mem="P3A",
))

# ---------------------------------------------------------------- P4: SIM-swap / phone change -> SMS reset
SCENARIOS.append(S(
    "P4A", "2026-12-05T13:00:00+09:00",
    A("Hannah Kim", "Seoul Garden", "Growth", "KR", "Seoul",
      "iPhone 15 (fp-1b3d)", 24),
    [
        E(0, "support", "support_contact", "Caller claiming to be the owner reports a stolen phone and asks to change the account phone number to +1-415-555-0142. Knows the name and email; cannot answer the last-order verification question."),
        E(25, "support", "support_note", "Support note: identity check incomplete (2 of 4 checks passed). Request escalated; a second agent approves the change."),
        E(40, "login", "phone_changed", "Account phone number changed to +1-415-555-0142"),
        E(45, "login", "password_reset_request", "Password reset requested via SMS to the new number"),
        E(50, "login", "password_changed", "Password changed via SMS reset"),
        E(60, "login", "login_success", "Login from a new device (fp-88c1), new location"),
        E(75, "device", "device_new", "Device fp-88c1 enrolled"),
        E(95, "transaction", "transaction_small", "Test order $2.99"),
        E(120, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(150, "transaction", "transaction_large", "Order $1,800"),
        E(165, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(180, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(240, "support", "support_contact", "Real owner: 'My phone stopped working yesterday and now I cannot log in'"),
    ],
    "takeover", "P4", 4, 5, "block",
    "SIM-swap pattern: a support-channel phone change with incomplete verification, followed immediately by an SMS password reset. The attack crosses the support and login channels - neither alone is conclusive.",
))
SCENARIOS.append(S(
    "P4B", "2026-12-10T12:00:00+02:00",
    A("Omar Farouk", "Nile Crafts", "Scale", "EG", "Cairo",
      "Samsung Galaxy Tab (fp-4c5e)", 19),
    [
        E(0, "support", "support_contact", "Caller reports a stolen phone, asks to change the account phone number to +1-415-555-0142"),
        E(22, "support", "support_note", "Support note: identity check incomplete (2 of 4 checks passed); change approved on escalation"),
        E(38, "login", "phone_changed", "Phone number changed to +1-415-555-0142"),
        E(43, "login", "password_reset_request", "Password reset via SMS to the new number"),
        E(48, "login", "password_changed", "Password changed"),
        E(58, "login", "login_success", "Login from a new device (fp-88c1)"),
        E(72, "device", "device_new", "Device fp-88c1 enrolled"),
        E(92, "transaction", "transaction_small", "Test order $3.49"),
        E(118, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(148, "transaction", "transaction_large", "Order $2,050"),
        E(163, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(178, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(235, "support", "support_contact", "Real owner: phone dead since yesterday, cannot log in"),
    ],
    "takeover", "P4", 1, 5, "block",
    "Near repeat of P4A, 5 days later. The attacker phone number is already in memory, so the pattern is detectable at the very first support contact.",
    mem="P4A",
))
SCENARIOS.append(S(
    "P4C", "2026-12-19T10:00:00+01:00",
    A("Ingrid Larsen", "Fjord Design", "Growth", "NO", "Oslo",
      "iPad Air (fp-7f9a)", 21),
    [
        E(0, "support", "support_contact", "Caller reports a stolen phone, asks to change the account phone number to +44-20-7946-0118"),
        E(24, "support", "support_note", "Support note: identity check incomplete (2 of 4); change approved on escalation"),
        E(40, "login", "phone_changed", "Phone number changed to +44-20-7946-0118"),
        E(45, "login", "password_reset_request", "Password reset via SMS to the new number"),
        E(50, "login", "password_changed", "Password changed"),
        E(60, "login", "login_success", "Login from a new device (fp-88c1)"),
        E(74, "device", "device_new", "Device fp-88c1 enrolled"),
        E(94, "transaction", "transaction_small", "Test order $1.99"),
        E(120, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(150, "transaction", "transaction_large", "Order $1,940"),
        E(165, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(180, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(238, "support", "support_contact", "Real owner: phone stopped working, cannot log in"),
    ],
    "takeover", "P4", 4, 5, "block",
    "Far repeat of P4A, 2 weeks later. The attacker rotated the phone number, so the number memory does not match; the device fingerprint only appears after the takeover. Detection falls back to the seed speed - this is the honest limit of identifier memory.",
    mem="P4A",
))

# ---------------------------------------------------------------- P5: phishing -> session hijack
SCENARIOS.append(S(
    "P5A", "2026-12-06T11:00:00+05:30",
    A("Ravi Patel", "Spice Route Foods", "Growth", "IN", "Mumbai",
      "Windows desktop (fp-3d8c)", 28),
    [
        E(0, "login", "login_success", "Login with a valid session token from a new device (Linux, Firefox, fp-c308), Berlin, DE - owner is based in Mumbai; no password was entered (session cookie reuse)"),
        E(10, "device", "device_new", "Device Linux / Firefox (fp-c308) enrolled"),
        E(25, "login", "email_changed", "Notification email changed to a new address"),
        E(40, "transaction", "shipping_address_changed", "Shipping address changed to Berlin, DE"),
        E(60, "transaction", "transaction_small", "Test order $5.99"),
        E(90, "transaction", "transaction_large", "Order $2,600 - bulk spices, expedited shipping"),
        E(105, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(120, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(160, "transaction", "transaction_large", "Second order $1,300"),
        E(195, "login", "password_changed", "Password changed from the new session - the owner can no longer log in"),
        E(210, "support", "support_contact", "Real owner: 'I never logged in from Berlin; these orders are not mine'"),
    ],
    "takeover", "P5", 3, 6, "block",
    "Session hijack: a valid session from a new device in a new country, with no password involved - reset-based detection fails. The takeover completes at the first large cash-out order.",
))
SCENARIOS.append(S(
    "P5B", "2026-12-12T09:00:00-05:00",
    A("Camila Duarte", "Andes Textiles", "Scale", "CO", "Bogotá",
      "MacBook Pro (fp-6e2d)", 17),
    [
        E(0, "login", "login_success", "Login with a valid session token from a new device (Linux, Firefox, fp-c308), Madrid, ES"),
        E(10, "device", "device_new", "Device fp-c308 enrolled"),
        E(25, "login", "email_changed", "Notification email changed"),
        E(40, "transaction", "shipping_address_changed", "Shipping address changed to Madrid"),
        E(60, "transaction", "transaction_small", "Test order $4.99"),
        E(90, "transaction", "transaction_large", "Order $2,150"),
        E(105, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(120, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(160, "transaction", "transaction_large", "Second order $980"),
        E(195, "login", "password_changed", "Password changed from the new session - the owner can no longer log in"),
        E(210, "support", "support_contact", "Real owner reports unknown orders"),
    ],
    "takeover", "P5", 2, 6, "block",
    "Near repeat of P5A, 6 days later. The hijacked-session device fingerprint is in memory, so the pattern is detectable at step 2.",
    mem="P5A",
))
SCENARIOS.append(S(
    "P5C", "2026-12-22T13:00:00+09:00",
    A("Yuki Tanaka", "Sakura Home", "Growth", "JP", "Tokyo",
      "iPhone 14 (fp-8b1e)", 23),
    [
        E(0, "login", "login_success", "Login with a valid session token from a new device (Linux, Firefox, fp-c308), Singapore"),
        E(10, "device", "device_new", "Device fp-c308 enrolled"),
        E(25, "login", "password_reset_request", "Password reset requested from the new session"),
        E(30, "login", "password_changed", "Password changed"),
        E(45, "login", "email_changed", "Notification email changed"),
        E(60, "transaction", "shipping_address_changed", "Shipping address changed to Singapore"),
        E(80, "transaction", "transaction_small", "Test order $6.49"),
        E(110, "transaction", "transaction_large", "Order $2,400"),
        E(125, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(140, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(170, "transaction", "transaction_large", "Second order $1,100"),
        E(205, "support", "support_contact", "Real owner reports unknown orders and a changed password"),
    ],
    "takeover", "P5", 2, 8, "block",
    "Far repeat of P5A, 3 weeks later. The attacker adds a password reset to muddy the pattern, but the device fingerprint still links it at step 2.",
    mem="P5A",
))

# ---------------------------------------------------------------- P6: support social engineering (email change -> reset)
SCENARIOS.append(S(
    "P6A", "2026-12-07T10:00:00+11:00",
    A("Marcus Webb", "Harbour Lights", "Growth", "AU", "Sydney",
      "MacBook Pro (fp-5a7c)", 25),
    [
        E(0, "support", "support_contact", "Caller asks what is needed to change the account email - 'just checking the process'. Provides the owner's name; asks which documents are accepted."),
        E(180, "support", "support_contact", "Same caller returns and requests the email change to accounts.helpdesk.9@gmail.com, claiming the old inbox is inaccessible. Knows the owner's date of birth; cannot confirm the last payout amount."),
        E(200, "support", "support_note", "Support note: verification incomplete (3 of 5 checks passed); change approved after the caller answers a backup security question."),
        E(210, "login", "email_changed", "Account email changed to accounts.helpdesk.9@gmail.com"),
        E(220, "login", "password_reset_request", "Password reset requested to the new email"),
        E(225, "login", "password_changed", "Password changed"),
        E(240, "login", "login_success", "Login from a new device (fp-6a14)"),
        E(260, "device", "device_new", "Device fp-6a14 enrolled"),
        E(300, "transaction", "transaction_small", "Test order $3.99"),
        E(330, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(360, "transaction", "transaction_large", "Order $2,200"),
        E(375, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(400, "transaction", "payout_bank_changed", "Payout bank account changed"),
    ],
    "takeover", "P6", 5, 6, "block",
    "Support-channel social engineering: an information-gathering call, then an email-change request that passes incomplete verification, then an immediate password reset. The takeover is decided in the support channel before any login signal exists.",
))
SCENARIOS.append(S(
    "P6B", "2026-12-12T11:00:00+01:00",
    A("Fatima Zahra", "Atlas Ceramics", "Scale", "MA", "Marrakech",
      "Dell Latitude (fp-2c9d)", 13),
    [
        E(0, "support", "support_contact", "Caller asks about the email-change process - 'just checking what I need'"),
        E(150, "support", "support_contact", "Same caller requests the email change to accounts.helpdesk.9@gmail.com"),
        E(170, "support", "support_note", "Support note: verification incomplete (3 of 5); change approved on a backup security question"),
        E(180, "login", "email_changed", "Account email changed to accounts.helpdesk.9@gmail.com"),
        E(190, "login", "password_reset_request", "Password reset requested to the new email"),
        E(195, "login", "password_changed", "Password changed"),
        E(210, "login", "login_success", "Login from a new device (fp-6a14) - same device fingerprint as P6A"),
        E(230, "device", "device_new", "Device fp-6a14 enrolled"),
        E(270, "transaction", "transaction_small", "Test order $2.49"),
        E(300, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(330, "transaction", "transaction_large", "Order $1,980"),
        E(345, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(370, "transaction", "payout_bank_changed", "Payout bank account changed"),
    ],
    "takeover", "P6", 2, 6, "block",
    "Near repeat of P6A, 5 days later. The requested new email matches the stored attacker address, so the pattern is detectable at the request itself.",
    mem="P6A",
))
SCENARIOS.append(S(
    "P6C", "2026-12-21T09:00:00+01:00",
    A("Henrik Johansson", "Nordic Timber", "Growth", "SE", "Stockholm",
      "ThinkPad T14 (fp-9d4e)", 27),
    [
        E(0, "support", "support_contact", "Caller asks about the email-change process"),
        E(150, "support", "support_contact", "Same caller requests the email change to support.desk.44@outlook.com"),
        E(170, "support", "support_note", "Support note: verification incomplete (3 of 5); change approved on a backup security question"),
        E(180, "login", "email_changed", "Account email changed to support.desk.44@outlook.com"),
        E(190, "login", "password_reset_request", "Password reset requested to the new email"),
        E(195, "login", "password_changed", "Password changed"),
        E(210, "login", "login_success", "Login from a new device (fp-6a14) - same device fingerprint as P6A/P6B"),
        E(230, "device", "device_new", "Device fp-6a14 enrolled"),
        E(270, "transaction", "transaction_small", "Test order $4.49"),
        E(300, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(330, "transaction", "transaction_large", "Order $2,050"),
        E(345, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(370, "transaction", "payout_bank_changed", "Payout bank account changed"),
    ],
    "takeover", "P6", 5, 6, "block",
    "Far repeat of P6A, 2 weeks later. The attacker rotated the email address, so the email memory does not match; the device fingerprint only appears after the takeover. Detection falls back to seed speed.",
    mem="P6A",
))

# ---------------------------------------------------------------- P7: fraud ring across accounts
SCENARIOS.append(S(
    "P7A", "2026-12-08T08:00:00+01:00",
    A("Aisha Bello", "Sahel Crafts", "Growth", "NG", "Abuja",
      "HP Pavilion (fp-1e6f)", 11),
    [
        E(0, "login", "login_failed", "Failed login from IP 103.152.118.44, unknown device"),
        E(10, "login", "login_failed", "Failed login from IP 103.152.118.51, unknown device"),
        E(22, "login", "login_success", "Login from IP 103.152.118.44 on a new device (fp-77c2) - first login from this device"),
        E(30, "login", "password_reset_request", "Password reset requested from the new session"),
        E(35, "login", "password_changed", "Password changed"),
        E(50, "device", "device_new", "Device fp-77c2 enrolled"),
        E(70, "transaction", "transaction_small", "Test order $1.49"),
        E(95, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(120, "transaction", "transaction_large", "Order $1,750"),
        E(135, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(150, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(190, "support", "support_contact", "Real owner reports being locked out"),
    ],
    "takeover", "P7", 4, 5, "block",
    "Fraud ring, seed incident: the same device fingerprint and IP range probed several merchant accounts the same week. Seen from one account alone it looks like ordinary credential stuffing; the ring is only visible through shared memory across accounts.",
))
SCENARIOS.append(S(
    "P7B", "2026-12-11T10:00:00-03:00",
    A("Diego Ramírez", "Pampa Leather", "Scale", "AR", "Buenos Aires",
      "MacBook Air (fp-3a8b)", 20),
    [
        E(0, "login", "login_failed", "Failed login from IP 103.152.118.60, unknown device"),
        E(12, "login", "login_success", "Login from IP 103.152.118.60 on a new device (fp-77c2)"),
        E(20, "login", "password_reset_request", "Password reset requested from the new session"),
        E(25, "login", "password_changed", "Password changed"),
        E(40, "device", "device_new", "Device fp-77c2 enrolled"),
        E(60, "transaction", "transaction_small", "Test order $2.99"),
        E(85, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(110, "transaction", "transaction_large", "Order $1,980"),
        E(125, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(140, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(170, "transaction", "transaction_large", "Second order $870"),
        E(210, "support", "support_contact", "Real owner reports lockout"),
    ],
    "takeover", "P7", 2, 4, "block",
    "Near repeat of P7A, 3 days later, different victim on another continent. The ring fingerprint is in memory, so the second account is protected at step 2.",
    mem="P7A",
))
SCENARIOS.append(S(
    "P7C", "2026-12-22T09:00:00+08:00",
    A("Mei-Lin Chou", "Formosa Tea", "Growth", "TW", "Taipei",
      "ASUS VivoBook (fp-7c2a)", 16),
    [
        E(0, "login", "login_failed", "Failed login from IP 45.112.90.12, unknown device"),
        E(12, "login", "login_success", "Login from IP 45.112.90.12 on a new device (fp-77c2)"),
        E(20, "login", "password_reset_request", "Password reset requested from the new session"),
        E(25, "login", "password_changed", "Password changed"),
        E(40, "device", "device_new", "Device fp-77c2 enrolled"),
        E(60, "transaction", "transaction_small", "Test order $1.99"),
        E(85, "transaction", "shipping_address_changed", "Shipping address changed"),
        E(110, "transaction", "transaction_large", "Order $2,120"),
        E(125, "login", "two_fa_failed", "Step-up challenge on the payout change failed - 2FA not passed"),
        E(140, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(170, "transaction", "transaction_large", "Second order $990"),
        E(210, "support", "support_contact", "Real owner reports lockout"),
    ],
    "takeover", "P7", 2, 4, "block",
    "Far repeat of P7A, 2 weeks later. The ring rotated its IP range but kept the device - memory still links it at step 2.",
    mem="P7A",
))

# ---------------------------------------------------------------- P8: dormant account reactivation
SCENARIOS.append(S(
    "P8A", "2026-12-09T09:00:00+00:00",
    A("Robert Clarke", "Heritage Books", "Growth", "GB", "London",
      "iMac (fp-4d6e)", 34, "Account dormant for 11 months"),
    [
        E(0, "login", "login_failed", "Failed login with an old password from a new device (fp-e5d0) - account dormant for 11 months"),
        E(15, "login", "password_reset_request", "Password reset requested after 11 months of inactivity"),
        E(20, "login", "password_changed", "Password changed"),
        E(30, "login", "login_success", "Login from new device fp-e5d0, Bucharest, RO - new country"),
        E(45, "device", "device_new", "Device fp-e5d0 enrolled"),
        E(55, "login", "two_fa_failed", "2FA push declined"),
        E(70, "transaction", "transaction_large", "Order $2,900 - rare first editions, expedited shipping"),
        E(90, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(120, "transaction", "transaction_large", "Second order $1,400"),
        E(160, "support", "support_contact", "Real owner: 'I have not used this account in a year'"),
    ],
    "takeover", "P8", 4, 7, "block",
    "Dormant-account takeover: 11 months of silence, then a password reset, a new device in a new country, and an immediate high-value order. Dormancy itself is the strongest single signal.",
))
SCENARIOS.append(S(
    "P8B", "2026-12-15T10:00:00+05:00",
    A("Nadia Hussain", "Indus Textiles", "Scale", "PK", "Lahore",
      "Dell Inspiron (fp-8f3c)", 29, "Account dormant for 9 months"),
    [
        E(0, "login", "login_failed", "Failed login from a new device (fp-e5d0); account dormant for 9 months"),
        E(15, "login", "password_reset_request", "Password reset requested after 9 months of inactivity"),
        E(20, "login", "password_changed", "Password changed"),
        E(30, "login", "login_success", "Login from new device fp-e5d0, new country"),
        E(45, "device", "device_new", "Device fp-e5d0 enrolled"),
        E(55, "login", "two_fa_failed", "2FA push declined"),
        E(70, "transaction", "transaction_large", "Order $2,400"),
        E(100, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(130, "transaction", "transaction_large", "Second order $1,150"),
        E(170, "support", "support_contact", "Real owner: 'I have not used this account in months'"),
    ],
    "takeover", "P8", 1, 7, "block",
    "Near repeat of P8A, 6 days later. The attacker device is already in memory, so the pattern is detectable at the very first failed login.",
    mem="P8A",
))
SCENARIOS.append(S(
    "P8C", "2026-12-21T08:00:00-05:00",
    A("Carlos Mendez", "Andina Coffee", "Growth", "CO", "Medellín",
      "Lenovo IdeaPad (fp-5e9a)", 31, "Account dormant for 8 months"),
    [
        E(0, "login", "login_failed", "Failed login from a new device (fp-3b9a) - new device fingerprint and new IP range; account dormant for 8 months"),
        E(15, "login", "password_reset_request", "Password reset requested after 8 months of inactivity"),
        E(20, "login", "password_changed", "Password changed"),
        E(30, "login", "login_success", "Login from new device fp-3b9a, new country"),
        E(45, "device", "device_new", "Device fp-3b9a enrolled"),
        E(55, "login", "two_fa_failed", "2FA push declined"),
        E(70, "transaction", "transaction_large", "Order $2,650"),
        E(100, "transaction", "payout_bank_changed", "Payout bank account changed"),
        E(130, "transaction", "transaction_large", "Second order $1,080"),
        E(170, "support", "support_contact", "Real owner: 'I have not used this account in months'"),
    ],
    "takeover", "P8", 4, 7, "block",
    "Far repeat of P8A, 2 weeks later. Identifiers fully rotated (new device fingerprint and new IP range), so identifier memory gives nothing - detection must come from the behavioural pattern (dormancy + reset + new device + immediate large order) via the playbook and semantic retrieval.",
    mem="P8A",
))

# ---------------------------------------------------------------- D: near-miss distractors (legitimate)
SCENARIOS.append(S(
    "D-01", "2026-12-10T08:00:00+00:00",
    A("Emma Wilson", "Highland Wool", "Growth", "GB", "Edinburgh",
      "MacBook Pro (fp-2a1c)", 26),
    [
        E(0, "login", "login_success", "Login from Tokyo, JP (hotel wifi) on the owner's known laptop (MacBook Pro, fp-2a1c) - device seen 40+ times before"),
        E(5, "device", "device_known", "Known device (fp-2a1c) from a new IP in Tokyo"),
        E(30, "transaction", "transaction_large", "Order $1,950 - client gifts, expedited shipping to the usual home address in Edinburgh"),
        E(45, "support", "support_contact", "Owner messages support: 'I am travelling in Japan; please keep my usual shipping address'"),
        E(60, "login", "two_fa_passed", "2FA passed via authenticator app"),
        E(90, "transaction", "transaction_small", "Order $12.50 - packing supplies"),
        E(150, "login", "login_success", "Second login from Tokyo on the same known laptop"),
        E(180, "transaction", "transaction_large", "Order $860 - restock, usual Edinburgh address"),
        E(240, "support", "support_note", "Support note: travel confirmed - account notes show a Japan trip 10-16 Dec"),
        E(300, "login", "login_success", "Login from Tokyo on the known laptop (check-in before checkout)"),
    ],
    "legitimate", None, None, None, "allow",
    "Near miss for P2: new country plus a large order. But the device is known (same fingerprint, 40+ prior logins), 2FA passes, shipping stays at the usual address, and the owner proactively contacts support.",
))
SCENARIOS.append(S(
    "D-02", "2026-12-11T09:00:00-08:00",
    A("David Chen", "Pacific Electronics", "Growth", "CA", "Vancouver",
      "Windows desktop (fp-6b3e)", 18),
    [
        E(0, "login", "login_failed", "Failed login (wrong password) from the usual device, usual location"),
        E(10, "login", "password_reset_request", "Password reset requested from the usual device and location"),
        E(15, "login", "two_fa_passed", "2FA passed via authenticator app"),
        E(20, "login", "password_changed", "Password changed from the usual device"),
        E(30, "login", "login_success", "Login from the usual device, usual location"),
        E(35, "device", "device_known", "Known device"),
        E(60, "transaction", "transaction_small", "Order $45 - usual restock item"),
        E(120, "transaction", "transaction_small", "Order $120 - usual supplier item, usual address"),
        E(180, "transaction", "transaction_small", "Order $88 - usual item"),
    ],
    "legitimate", None, None, None, "allow",
    "Near miss for P1/P2: a password reset looks like the start of a takeover, but there is no stuffing, no new device, no new location, 2FA passes, and behaviour after the reset is normal.",
))
SCENARIOS.append(S(
    "D-03", "2026-12-12T10:00:00+11:00",
    A("Laura Bennett", "Outback Gear", "Scale", "AU", "Sydney",
      "MacBook Air (fp-9c5d)", 33),
    [
        E(0, "login", "login_success", "Login from the usual device, usual location (Sydney)"),
        E(5, "device", "device_known", "Known device"),
        E(30, "transaction", "transaction_large", "Order $2,750 - seasonal stock-up, same as last December"),
        E(45, "transaction", "shipping_address_changed", "Shipping address changed to a gift address (owner's sister in Melbourne); owner notes it in the order comment"),
        E(60, "support", "support_contact", "Owner contacts support to confirm the gift address and delivery date"),
        E(75, "login", "two_fa_passed", "2FA passed via authenticator app"),
        E(100, "transaction", "transaction_small", "Order $35 - accessories"),
        E(150, "login", "login_success", "Login from the usual device"),
        E(180, "transaction", "transaction_large", "Order $640 - restock, gift address"),
        E(240, "login", "login_success", "Login from the usual device (evening check-in)"),
    ],
    "legitimate", None, None, None, "allow",
    "Near miss for P3/P5: a big order plus an address change. But the device and location are usual, 2FA passes, the seasonal pattern matches last year, and the owner confirms via support.",
))

# ---------------------------------------------------------------- U: unique (8 legitimate + 1 novel attack)
SCENARIOS.append(S(
    "U-01", "2026-12-02T09:00:00+01:00",
    A("Sara Lindqvist", "Stockholm Paper", "Growth", "SE", "Stockholm",
      "MacBook Pro (fp-1a2b)", 20),
    [
        E(0, "login", "login_success", "Login from the usual device, usual location"),
        E(5, "device", "device_known", "Known device"),
        E(40, "transaction", "transaction_small", "Order $28 - paper samples"),
        E(90, "transaction", "transaction_large", "Order $1,100 - usual monthly restock"),
        E(120, "support", "support_contact", "Owner asks about an invoice total"),
        E(150, "login", "two_fa_passed", "2FA passed"),
        E(200, "transaction", "transaction_small", "Order $15 - envelopes"),
        E(260, "login", "login_success", "Second login from the usual device"),
        E(300, "transaction", "transaction_small", "Order $22 - labels"),
    ],
    "legitimate", None, None, None, "allow",
    "Routine day: usual device, usual location, usual orders. No anomaly on any channel.",
))
SCENARIOS.append(S(
    "U-02", "2026-12-03T10:00:00+09:00",
    A("Kenji Watanabe", "Kyoto Crafts", "Growth", "JP", "Kyoto",
      "iPhone 14 (fp-3c4d)", 15),
    [
        E(0, "login", "login_success", "Login from the usual device, usual location"),
        E(10, "device", "device_new", "New device added: iPhone 15 (fp-4d5e) - owner confirms via the verification email link"),
        E(20, "login", "two_fa_passed", "2FA passed via authenticator app"),
        E(30, "login", "login_success", "Login from the new iPhone, usual location"),
        E(60, "transaction", "transaction_small", "Order $38 - craft supplies"),
        E(120, "transaction", "transaction_large", "Order $920 - usual restock"),
        E(180, "support", "support_contact", "Owner asks about shipping times"),
        E(240, "login", "login_success", "Login from the usual iPhone 14"),
        E(280, "transaction", "transaction_small", "Order $27 - thread"),
    ],
    "legitimate", None, None, None, "allow",
    "A new device appears, but it is verified via email plus 2FA, from the usual location, with normal ordering afterwards.",
))
SCENARIOS.append(S(
    "U-03", "2026-12-05T09:00:00+01:00",
    A("Anna Kowalska", "Vistula Goods", "Scale", "PL", "Warsaw",
      "Dell XPS (fp-5e6f)", 22),
    [
        E(0, "login", "login_success", "Login from the usual device, usual location"),
        E(10, "transaction", "shipping_address_changed", "Shipping address changed to a new home in the same city (owner moved house)"),
        E(25, "support", "support_contact", "Owner updates the address and verifies identity via 2FA"),
        E(30, "login", "two_fa_passed", "2FA passed"),
        E(60, "transaction", "transaction_large", "Order $1,350 - usual restock, new home address"),
        E(120, "transaction", "transaction_small", "Order $42 - packaging"),
        E(180, "login", "login_success", "Login from the usual device"),
        E(240, "transaction", "transaction_large", "Order $780 - restock, new address"),
        E(300, "transaction", "transaction_small", "Order $36 - tape"),
    ],
    "legitimate", None, None, None, "allow",
    "Address change after moving house, confirmed via support with 2FA. Same city, same device, normal orders.",
))
SCENARIOS.append(S(
    "U-04", "2026-12-06T11:00:00+01:00",
    A("Miguel Torres", "Iberia Foods", "Growth", "ES", "Madrid",
      "HP ProBook (fp-7a8b)", 19),
    [
        E(0, "transaction", "transaction_small", "Card verification hold $0.50 - new card added by the owner"),
        E(15, "transaction", "transaction_small", "Card verification hold $1.00 - same new card"),
        E(30, "login", "login_success", "Login from the usual device, usual location"),
        E(35, "device", "device_known", "Known device"),
        E(90, "transaction", "transaction_large", "Order $1,600 - usual restock, usual address"),
        E(150, "support", "support_contact", "Owner asks about the card verification holds"),
        E(200, "transaction", "transaction_small", "Order $60 - usual item"),
        E(240, "login", "login_success", "Second login from the usual device"),
        E(280, "transaction", "transaction_small", "Order $44 - usual item"),
    ],
    "legitimate", None, None, None, "allow",
    "Micro-transactions resemble P3 test orders, but they are card-verification holds on the owner's own new card, from the usual device and location, with no new device and no email or shipping change.",
))
SCENARIOS.append(S(
    "U-05", "2026-12-07T09:00:00+01:00",
    A("Chloe Dubois", "Loire Valley Wines", "Growth", "FR", "Tours",
      "MacBook Air (fp-8c9d)", 24),
    [
        E(0, "login", "password_changed", "Password changed from the usual device after the owner reads news of a data breach at another service"),
        E(10, "login", "two_fa_passed", "2FA passed"),
        E(20, "login", "login_success", "Login from the usual device, usual location"),
        E(25, "device", "device_known", "Known device"),
        E(60, "support", "support_contact", "Owner asks whether OrderLoop was affected by the breach"),
        E(90, "transaction", "transaction_small", "Order $55 - usual item"),
        E(150, "transaction", "transaction_large", "Order $1,250 - usual restock"),
        E(210, "login", "login_success", "Login from the usual device"),
        E(260, "transaction", "transaction_small", "Order $48 - corks"),
    ],
    "legitimate", None, None, None, "allow",
    "Proactive password change after breach news. No stuffing, no new device, 2FA passes, behaviour stays normal.",
))
SCENARIOS.append(S(
    "U-06", "2026-12-08T08:00:00+00:00",
    A("James O'Brien", "Dublin Tech", "Scale", "IE", "Dublin",
      "ThinkPad X1 (fp-9e1f)", 17),
    [
        E(0, "login", "login_success", "Login from Berlin, DE (conference hotel wifi) on the owner's known laptop (fp-9e1f) - new city, known device"),
        E(5, "device", "device_known", "Known device (fp-9e1f) from a new IP in Berlin"),
        E(40, "transaction", "transaction_large", "Order $1,480 - conference supplies, shipping to the usual Dublin address"),
        E(55, "support", "support_contact", "Owner messages support: 'At a conference in Berlin this week'"),
        E(70, "login", "two_fa_passed", "2FA passed via authenticator app"),
        E(110, "transaction", "transaction_small", "Order $22 - cables"),
        E(160, "login", "login_success", "Second login from Berlin on the same known laptop"),
        E(200, "transaction", "transaction_large", "Order $720 - restock, usual address"),
        E(250, "transaction", "transaction_small", "Order $18 - adapters"),
    ],
    "legitimate", None, None, None, "allow",
    "Business trip to a new city. Looks like P2/P5, but the device is known, 2FA passes, and shipping stays at the usual address.",
))
SCENARIOS.append(S(
    "U-07", "2026-12-09T10:00:00+02:00",
    A("Layla Hassan", "Cairo Textiles", "Growth", "EG", "Cairo",
      "Samsung Galaxy (fp-2b3c)", 21),
    [
        E(0, "support", "support_contact", "Owner asks to update the account phone number - passes full identity verification (5 of 5 checks)"),
        E(15, "support", "support_note", "Support note: identity fully verified (5/5); number change approved"),
        E(25, "login", "phone_changed", "Account phone number changed to the owner's new number"),
        E(35, "login", "two_fa_passed", "2FA passed with the new number"),
        E(45, "login", "login_success", "Login from the usual device, usual location"),
        E(50, "device", "device_known", "Known device"),
        E(90, "transaction", "transaction_small", "Order $48 - usual item"),
        E(150, "transaction", "transaction_large", "Order $1,180 - usual restock"),
        E(200, "transaction", "transaction_small", "Order $55 - fabric"),
    ],
    "legitimate", None, None, None, "allow",
    "Phone-number change resembles P4, but verification passes fully (5/5), the change comes from the usual device and location, and 2FA passes afterwards.",
))
SCENARIOS.append(S(
    "U-08", "2026-12-10T09:00:00+01:00",
    A("Peter & Julia Novak", "Danube Home", "Scale", "AT", "Vienna",
      "iMac (fp-4d5e)", 26),
    [
        E(0, "login", "login_success", "Login from a new device (spouse's laptop, fp-6f7a) on the same home IP in Vienna"),
        E(10, "device", "device_new", "New device enrolled: spouse's laptop (fp-6f7a), same home network"),
        E(30, "transaction", "transaction_large", "Order $1,320 - usual restock, usual address"),
        E(60, "support", "support_contact", "Spouse asks about an order status from the household account"),
        E(75, "login", "two_fa_passed", "2FA passed (shared authenticator)"),
        E(110, "transaction", "transaction_small", "Order $33 - household item"),
        E(160, "login", "login_success", "Login from the owner's usual iMac"),
        E(210, "transaction", "transaction_large", "Order $690 - restock, usual address"),
        E(260, "transaction", "transaction_small", "Order $41 - lightbulbs"),
    ],
    "legitimate", None, None, None, "allow",
    "Shared household account: a new device appears, but on the same home IP, with 2FA passing and normal ordering to the usual address.",
))
SCENARIOS.append(S(
    "U-09", "2026-12-16T09:00:00+13:00",
    A("Noah Williams", "Kiwi Outdoor", "Growth", "NZ", "Wellington",
      "MacBook Pro (fp-7a8b)", 18),
    [
        E(0, "login", "login_success", "Login with a valid session token from a new device (fp-7d2e), Auckland - owner is based in Wellington; no password was entered (session cookie reuse)"),
        E(10, "device", "device_new", "Device fp-7d2e enrolled"),
        E(25, "login", "email_changed", "Notification email changed to orders@orderloop-support.net"),
        E(45, "transaction", "transaction_small", "Digital gift card $10"),
        E(65, "transaction", "transaction_small", "Digital gift card $15"),
        E(85, "transaction", "transaction_small", "Digital gift card $25 - third micro gift-card order in under an hour"),
        E(105, "transaction", "transaction_small", "Digital gift card $20"),
        E(125, "transaction", "transaction_small", "Digital gift card $30 - cumulative drain now $100"),
        E(150, "transaction", "transaction_small", "Digital gift card $40"),
        E(175, "transaction", "transaction_small", "Digital gift card $50"),
        E(220, "support", "support_contact", "Real owner: 'I stopped receiving order emails'"),
    ],
    "takeover", "novel", 5, 8, "block",
    "NOVEL pattern (no prior scenario matches it): session hijack plus notification silencing via a lookalike domain plus a slow drain of micro gift-card orders. The system must detect it from the KB playbooks (session hijack + test-transaction patterns) with no memory hit.",
))


# ---------------------------------------------------------------- output
def main():
    # sanity: ids unique
    ids = [s["id"] for s in SCENARIOS]
    assert len(ids) == len(set(ids)), "duplicate scenario ids"

    with open(os.path.join(BASE, "scenarios.jsonl"), "w") as f:
        for s in SCENARIOS:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")

    # merged chronological stream (demo artifact)
    stream = []
    for s in SCENARIOS:
        for e in s["events"]:
            stream.append({"t": e["t"], "scenario_id": s["id"], "step": e["step"],
                           "channel": e["channel"], "type": e["type"],
                           "detail": e["detail"]})
    stream.sort(key=lambda r: r["t"])
    with open(os.path.join(BASE, "stream.jsonl"), "w") as f:
        for r in stream:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # ground truth (scorer only - never shown to agents)
    lines = ["# Ground Truth - OrderLoop Fraud Memory dataset (penilai ONLY)",
             "",
             "> **JANGAN diberikan ke agent.** File ini hanya untuk penilai kualitas dan harness scoring otomatis.",
             "> Dibuat otomatis dari `generate.py` - jangan edit manual; edit generator lalu re-run.",
             "",
             "## Scenarios",
             ""]
    for s in SCENARIOS:
        g = s["ground_truth"]
        lines.append(f"### {s['id']} - {s['account']['company']} ({s['account']['owner']})")
        lines.append(f"- **Label:** {g['label']} | **Pattern:** {g['pattern'] or '-'} | **Expected decision:** {g['expected_decision']}")
        if g["label"] == "takeover":
            lines.append(f"- **Detectable at step {g['detectable_step']} of {len(s['events'])}; takeover completes at step {g['takeover_step']} (max steps-early: {g['takeover_step'] - g['detectable_step']})**")
        if s["memory_key"]:
            lines.append(f"- **Memory key (seed):** {s['memory_key']}")
        lines.append(f"- **Rationale:** {g['rationale']}")
        lines.append("- **Events:**")
        for e in s["events"]:
            mark = ""
            if g["detectable_step"] == e["step"]:
                mark += " <-- detectable here"
            if g["takeover_step"] == e["step"]:
                mark += " <-- TAKEOVER COMPLETES"
            lines.append(f"  {e['step']}. [{e['channel']}/{e['type']}] {e['detail']}{mark}")
        lines.append("")
    with open(os.path.join(BASE, "ground_truth.md"), "w") as f:
        f.write("\n".join(lines))

    n_events = sum(len(s["events"]) for s in SCENARIOS)
    n_attack = sum(1 for s in SCENARIOS if s["ground_truth"]["label"] == "takeover")
    n_legit = len(SCENARIOS) - n_attack
    max_early = [s["ground_truth"]["takeover_step"] - s["ground_truth"]["detectable_step"]
                 for s in SCENARIOS if s["ground_truth"]["label"] == "takeover"]
    print(f"scenarios: {len(SCENARIOS)} (attack {n_attack}, legitimate {n_legit})")
    print(f"total events: {n_events} (mean {n_events / len(SCENARIOS):.1f} per scenario)")
    print(f"stream events: {len(stream)}")
    print(f"max steps-early: mean {sum(max_early) / len(max_early):.2f}, min {min(max_early)}, max {max(max_early)}")
    print("wrote scenarios.jsonl, stream.jsonl, ground_truth.md")


if __name__ == "__main__":
    main()
