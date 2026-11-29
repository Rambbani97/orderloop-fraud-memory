# Decision Traces: Explaining Every Block, Step-Up, and Allow

**Applies to:** All plans · **Last updated:** November 2026

## Why traces matter

When an account is blocked, two audiences ask why: the owner ("why can't I
log in?") and a regulator or analyst ("why did you block this account?").
"Our model flagged it" satisfies neither. Every decision must carry a trace
that a human can follow: which signals were seen, which memories were
retrieved, and why the action follows from them.

## What a good trace contains

1. **The signals, with sources.** Each signal names the channel, the event,
   and the time: "login: 3 failed logins from 185.220.101.0/24 in 14
   minutes (steps 1-3); login: success from the same range on a new device
   (step 4)".
2. **The memories retrieved.** Which past patterns matched, and how
   strongly: "retrieved P1 credential-stuffing pattern (seed P1A): same IP
   range, same device fingerprint, same attacker email".
3. **The rule applied.** Which playbook and which row of the decision
   matrix: "kb-01 credential stuffing + kb-10 step-up matrix: 3 signals
   across 2 channels -> block".
4. **What was ruled out.** The legitimate explanation that was considered
   and why it does not fit: "travel does not explain this: the device is
   new, not known, and the shipping address changed".
5. **The action and its scope.** Exactly what was blocked or challenged,
   and what the owner can do next ("account locked; owner can recover via
   the known email and a support call").

## What a bad trace looks like

- "Suspicious activity detected." (No signals, no sources.)
- "Matched a known fraud pattern." (Which pattern? How strongly?)
- A trace that cites a memory the agent never retrieved. Traces are
  audited against the retrieval log — a cited memory must appear in it.

## Trace rules for agents

1. Write the trace at decision time, from the signals and memories in hand.
   Do not reconstruct it afterwards.
2. Cite event step numbers, not vague times. Steps are the shared clock.
3. If no memory was retrieved, say so ("no prior pattern matched") — a
   decision made from rules alone is honest; a decision that pretends to
   have memory is not.
4. For allows on risky-looking cases (D-01, D-03), the trace matters most:
   it must name the exonerating signals (known device, 2FA passed,
   unchanged shipping address) explicitly.
