# Payout, Refund, and Bank-Detail Change Policy

**Applies to:** All plans · **Last updated:** November 2026

## Why this is the crown jewel

Orders can be cancelled. Passwords can be reset. A payout-bank change is
the one action that moves real money out of the account permanently, and it
is the last step of almost every takeover in this playbook. Protect it
accordingly.

## Rules

1. **No payout-bank change without step-up.** The session must have passed
   2FA within the last hour. A session that has never passed step-up cannot
   change payout details, whatever else it has done.
2. **Cooling-off period.** After a payout-bank change, payouts to the new
   account are held for 24 hours. The owner is notified on the known
   channel immediately.
3. **New email or phone plus payout change in one session is a block.**
   Changing the notification channel and the money channel together is
   the attacker blinding the owner while moving the money. No legitimate
   flow does both in one session.
4. **Refunds go to the original payment method only.** A refund to a new
   card, a new bank account, or a gift card is not a refund — it is a
   cash-out, and it follows the payout rules.
5. **Chargebacks.** A chargeback is filed by the cardholder's bank, not by
   the account. If a chargeback arrives for an order placed after a
   takeover pattern was detected, preserve the full decision trace — it is
   the evidence that the order was not the owner's.

## Response procedure

1. Payout change requested from a session that failed step-up: block the
   change and lock the account.
2. Payout change requested within 24 hours of an email or phone change:
   block the change and require support verification (5 of 5).
3. Payout change to a bank account already linked to a confirmed takeover:
   block on arrival — the account number is a stored identifier like any
   other.
4. After any blocked payout change, notify the owner on the known channel
   within the hour.

## What to record as memory

- Bank accounts and notification addresses linked to confirmed takeovers.
  Money identifiers are reused across victims just like device
  fingerprints — sometimes more reliably, because the attacker must
  actually receive the money somewhere.
