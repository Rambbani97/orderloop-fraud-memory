# Fraud Rings Across Accounts

**Applies to:** All plans · **Last updated:** November 2026

## What it is

A ring is one attacker (or one team) working through many accounts with the
same tools: the same device fingerprint, the same IP range, the same email
addresses, the same order of operations. Seen from one account, a ring
attack looks like ordinary credential stuffing. Seen across accounts, it is
unmistakable — and the second account can be protected before the attacker
even starts on it.

## Indicators

- The same device fingerprint succeeding on two or more accounts within
  days.
- The same IP range probing accounts that have no relationship with each
  other.
- The same attacker notification email set on multiple accounts.
- The same sequence of operations (burst, success, reset, test order,
  address change, large order) repeated with only the victim changed.
- Victims on different continents, in different industries, with nothing
  in common except the attacker's identifiers.

## Why shared memory is the whole defence

No single account holds enough evidence to name a ring. The ring only
exists in the connections between accounts, and those connections only exist
if detection agents write what they see into shared memory and read what
other agents wrote. A ring fingerprint stored after the first incident is
what makes the second incident detectable at the login step instead of at
the cash-out step.

## Response procedure

1. When an incident is confirmed, store the attacker's identifiers
   (device fingerprint, IP range, notification email, phone number) as one
   ring record, not as separate facts.
2. On any login, check the fingerprint and IP range against ring records
   first. A match is a step-up on arrival; two matches (fingerprint plus
   IP range) is a block.
3. When a ring identifier rotates (new IP range, same device), keep the
   record and note the rotation — the stable identifier is the device,
   and the rotation itself is a signal.
4. When all identifiers rotate at once, fall back to the behavioural
   pattern (burst, reset, test orders, address change). Behaviour is the
   ring's weakest link to hide.

## What to record as memory

- Ring records: the full identifier set, the operation sequence, the
  victims hit, and which identifiers have rotated. One record per ring,
  shared by every agent.
