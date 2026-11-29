# Step-Up Authentication: When to Challenge, When to Block, When to Allow

**Applies to:** All plans · **Last updated:** November 2026

## The three decisions

Every detection ends in one of three actions. They are not interchangeable:

- **Allow** — the session continues normally. Use it when the signals are
  consistent with the owner (known device, usual place, 2FA passed).
- **Step up** — challenge the session with 2FA (authenticator, known-device
  confirmation) before a sensitive action. Use it when the signals are
  ambiguous: one or two risk signals, but no corroboration yet. A step-up
  the real owner passes costs seconds; a step-up the attacker fails stops
  the takeover without a false block.
- **Block** — lock the account and stop the session. Use it when two or more
  independent channels corroborate a takeover pattern, or when a step-up
  has already failed, or when a stored attacker identifier matches.

## Decision matrix (guide, not a substitute for judgement)

| Signals | Action |
|---|---|
| 1 weak signal (new device OR new country OR one failed login) | Allow, watch |
| 2 signals, different channels | Step up before sensitive actions |
| 3+ signals, different channels | Block, or step up and block on failure |
| Stored attacker identifier match (device, IP range, email, phone) | Step up on arrival; block on a second signal |
| Step-up already failed in this session | Block |
| Legitimate explanation on record (travel note, known device) | Allow |

## Rules that must not be broken

1. Never block on a single signal. A new device alone, a new country
   alone, or a password reset alone is not a takeover.
2. Never allow a payout-bank change from a session that has not passed
   step-up in the last hour.
3. A declined 2FA push is a signal, not an error: it means the real owner
   just refused something they did not initiate.
4. Every block and every step-up must be explained in a decision trace
   (see kb-11). "The system flagged it" is not an explanation.

## What to record as memory

- Which signal combinations led to confirmed takeovers, and which led to
  false alarms. The matrix above is a starting point; memory is how it
  gets sharper. A combination that blocked a real owner twice gets its
  threshold raised; a combination that caught three takeovers gets its
  threshold lowered.
