# Password Reset Abuse

**Applies to:** All plans · **Last updated:** November 2026

## What it is

The password reset flow is the attacker's favourite door: it is designed to
help a locked-out owner, so it must work without the old password. Abuse
looks like a legitimate reset except for the context around it.

## Legitimate vs abusive resets

A legitimate reset (D-02, U-05) has: no failed-login burst before it, the
usual device and location, 2FA passed, and normal behaviour afterwards.
An abusive reset has at least two of: a stuffing burst just before it, a new
device or new country, a reset requested from a session that itself just
started, or a notification-email/phone change in the same session.

Special attention: a reset requested by SMS to a phone number that was
changed minutes earlier (P4) is not a reset — it is the second half of a
SIM-swap. Treat the phone change and the reset as one pattern, not two
unrelated events.

## Response procedure

1. Reset from a new device or new country: deliver the reset link only after
   a step-up check (2FA or a known-device confirmation).
2. Reset within 30 minutes of a failed-login burst: hold the reset and
   notify the owner on the known channel first.
3. Reset via SMS to a number changed in the last 24 hours: block the reset
   and require support verification with full identity checks (5 of 5).
4. After any reset, the next 24 hours are a watch window: email changes,
   payout changes, and large orders from the session that performed the
   reset all require step-up.

## What to record as memory

- The reset's context, not just the reset: burst size, device, location,
  minutes since first login, and what changed in the same session.
- Attacker-controlled notification addresses set in the same session as a
  reset — they are reused across victims.
