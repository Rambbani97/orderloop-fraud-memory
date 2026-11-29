# SIM-Swap and Phone Number Changes

**Applies to:** All plans · **Last updated:** November 2026

## What it is

In a SIM-swap the attacker takes over the victim's phone number (via the
carrier or via our support channel), then uses SMS password reset to take
over the account. The phone change is the attack — the reset that follows
is just the mechanism.

## Indicators

- A phone-number change requested through support, with identity
  verification incomplete (fewer than 5 of 5 checks passed).
- The classic story is always the same: "my phone was stolen". A real
  stolen-phone report is usually followed by a police report reference or a
  carrier confirmation; an attacker's story has neither.
- A password reset via SMS within an hour of the number change.
- A login from a new device immediately after the reset.
- The same new phone number appearing on more than one account — a number
  is the strongest single identifier in this pattern, because attackers
  reuse it across victims.

## Response procedure

1. Phone change via support with incomplete verification: do NOT approve
   on escalation alone. Require a second, independent check (a call back
   to the old number, or a known-device confirmation).
2. SMS reset to a number changed in the last 24 hours: block the reset and
   require full support verification (5 of 5).
3. If a reset already went through to a fresh number, lock the account and
   contact the owner on the known email — never on the new number.
4. Record the new number as a watched identifier. If the same number is
   requested on another account, that request is detectable on arrival.

## What is NOT an attack

- A phone change with full verification (5 of 5), from the usual device
  and location, followed by a passed 2FA (U-07). Verification quality is
  the discriminator, not the change itself.

## What to record as memory

- The phone number, the verification score (x of 5), the story used, and
  the time from change to first reset. A number reused across accounts is
  the earliest detectable signal in the whole pattern.
