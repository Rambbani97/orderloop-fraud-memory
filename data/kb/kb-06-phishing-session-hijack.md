# Phishing and Session Hijack

**Applies to:** All plans · **Last updated:** November 2026

## What it is

The attacker phishes the owner into revealing a session (a fake login page,
a malicious browser extension, a stolen cookie) and then logs in with the
valid session. No password is ever entered, so password-based detection sees
nothing. The session is real; the device and the intent are not.

## Indicators

- A login with a valid session token from a device never seen before, in a
  country the owner has never used — with no password step in between.
- A notification-email change in the same session (the attacker blinds the
  owner so order confirmations go elsewhere).
- A shipping-address change shortly after the session starts.
- Test orders, then a large order, then a payout change — the same
  cash-out rhythm as a credential attack, but without any failed logins
  or reset requests beforehand.
- A password change late in the session (the attacker locking the owner
  out after the money is moving).

## Why this pattern is dangerous

Every single event looks legitimate in isolation: a valid session, a new
device (people buy devices), an email change (people change emails). The
pattern only exists across channels: login (valid session, new device, new
country) + transaction (address change, test orders) + login again
(notification email). Any agent that sees only one channel misses it.

## Response procedure

1. Valid-session login from a new device in a new country: step up before
   any security-setting change (email, password, payout) is allowed.
2. Notification-email change in a session that started without a password:
   hold the change and require 2FA.
3. Session logins from a device fingerprint already linked to a confirmed
   hijack: block on arrival — do not wait for the second signal.
4. Revoke all sessions for the account as soon as a hijack is confirmed,
   and force a password reset from a known device.

## What to record as memory

- The device fingerprint and the session characteristics (no password step,
  new country). A hijacked session's fingerprint is reused across victims
  far more often than its IP address is.
