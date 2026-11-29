# Credential Stuffing Playbook

**Applies to:** All plans · **Last updated:** November 2026

## What it is

Credential stuffing is an automated attack that tries username/password pairs
leaked from other services against OrderLoop accounts. The attacker does not
know the victim's OrderLoop password — they try thousands of combinations and
keep the few that work.

## Indicators

- Many failed logins against one account in a short window (rule of thumb:
  3+ failures in 15 minutes is a signal; 10+ is an attack).
- Failures spread across several IP addresses in the same range or ASN.
- A successful login from the same IP range or device shortly after the
  failure burst.
- Login from a country the account has never used, on a device never seen
  before.
- A password reset request within minutes of the first successful login
  from the new device.

## Why one signal is never enough

A single failed login is normal — people mistype passwords. A burst of
failures from one IP range is suspicious but can be a shared office NAT.
The pattern becomes a takeover only when the burst is followed by a success
from the same range AND a new device AND a sensitive action (reset, email
change, payout change). Always correlate at least two channels before
blocking: login signals plus a device or transaction signal.

## Response procedure

1. Step up the session that succeeded after the burst (require 2FA). Do not
   let it change the password, email, or payout details until it passes.
2. If the session fails step-up, lock the account and notify the owner on
   their known contact channel — never on the channel the attacker may have
   just changed.
3. Rate-limit the source IP range and flag the device fingerprint.
4. Record as memory: the IP range, the device fingerprint, and the attacker
   notification email if one was set. These identifiers are what lets the
   next account in the ring get protected earlier.

## What to record as memory

- IP range + ASN, device fingerprint, attacker email domain, time window.
- The exact sequence: burst size, time to first success, first sensitive
  action after success. The sequence — not any single event — is the pattern.
