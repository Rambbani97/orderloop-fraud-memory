# Support-Channel Social Engineering

**Applies to:** All plans · **Last updated:** November 2026

## What it is

The attacker never touches the login page. They call or message support,
pretend to be the owner, and talk an agent into changing the account email.
Once the email is theirs, a normal password reset finishes the takeover.
The attack is decided in the support channel, before any login signal
exists.

## Indicators

- An information-gathering contact first ("just checking the process",
  "what do I need to change my email?") — the attacker is rehearsing and
  collecting the verification questions. Hours later, the real request
  arrives from the same caller.
- The caller knows some identity facts (name, date of birth) but fails
  others (last payout amount, last order).
- The requested new email is a free-mail address the account has never
  used, sometimes a lookalike of a real support address.
- A password reset to the new email within minutes of the change.
- The same requested email address appearing on more than one account.

## Response procedure

1. Email changes via support require full verification (5 of 5). A backup
   security question alone is NOT enough — it is the weakest check and the
   one attackers prepare for.
2. An information-gathering contact about email changes must be logged as
   a risk signal, not as a routine question. If the same caller returns
   within 24 hours to request the change, treat the pair as one pattern.
3. After any support-approved email change, the next 24 hours are a watch
   window: password resets to the new email require step-up.
4. If the requested new email matches an address already linked to a
   confirmed takeover, block the change on arrival and escalate.

## What is NOT an attack

- A caller who passes all verification checks and whose request is
  consistent with the account's history. Verification quality — not the
  request itself — is the discriminator.

## What to record as memory

- The requested email address, the verification score, the pretext used,
  and the gap between the rehearsal call and the real request. The email
  address is the most reusable identifier in this pattern.
