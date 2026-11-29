# Dormant Account Takeover

**Applies to:** All plans · **Last updated:** November 2026

## What it is

An account that has been silent for months is a soft target: the owner is
not watching it, the password is often old and reused, and there is no
recent baseline to compare against. The attacker wakes it with a password
reset, logs in from a new device, and places a large order before the owner
notices — often weeks later.

## Indicators

- A password reset after 6+ months of inactivity. Dormancy alone is not
  an attack — owners do return — but dormancy plus a new device plus a new
  country plus an immediate large order is.
- A failed login with an old password from a new device just before the
  reset (the attacker confirming the account exists and the password is
  stale).
- A 2FA push declined by the real owner during the takeover (the owner
  still has the authenticator and is confused by the prompt — a strong
  signal, if anyone is listening).
- The first order after reactivation being far larger than anything the
  account ordered before dormancy.

## Response procedure

1. Any reactivation after 6+ months of dormancy goes through step-up
   (2FA) before orders or payout changes are allowed — no exceptions.
2. A reset after dormancy followed by a new device in a new country:
   hold the first order and require step-up. The owner who genuinely
   returns can pass it; the attacker cannot.
3. A declined 2FA push on a dormant account is a takeover alarm, not a
   user error. Lock the account and contact the owner on the known email.
4. Do not let a dormant account's first action be a payout-bank change.
   Ever.

## What to record as memory

- The attacker device fingerprint from dormant-account incidents. Rings
  that work dormant accounts reuse the same devices across victims, so a
  fingerprint stored from one dormant incident protects the next dormant
  account at the first failed login.
- The pattern's behavioural core (dormancy + reset + new device +
  immediate large order) survives even when every identifier rotates —
  store the behaviour, not just the identifiers.
