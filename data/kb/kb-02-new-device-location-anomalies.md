# New Device and Location Anomalies

**Applies to:** All plans · **Last updated:** November 2026

## What it is

Most takeovers start with a login from a device and a place the owner has
never used. A new device alone is weak evidence — people buy phones. A new
country alone is weak evidence — people travel. The two together, plus a
sensitive action within the hour, is the signal.

## How to read a login

Score every login on four axes and keep the history:

1. **Device:** known fingerprint (seen 10+ times) vs new fingerprint.
2. **Location:** usual city/country vs never-seen country.
3. **Network:** usual ISP/home IP vs datacenter, VPN exit, or proxy range.
4. **Behaviour:** usual hours and usual actions vs an immediate sprint to
   security settings (password, email, payout).

A login that is new on three or more axes is high risk. A login that is new
on one axis is usually the owner: a known laptop on hotel wifi (D-01), a new
phone at home (U-02), a known device in a new city on a business trip (U-06).

## Response procedure

1. New device + new country: step up with 2FA before any security-setting
   change is allowed.
2. New device + new country + password reset within minutes: treat as an
   active takeover attempt. Step up immediately; if it fails, lock the
   account and contact the owner on the known channel.
3. Known device + new country: allow, but watch the next actions. If the
   shipping address changes or a large order follows, step up then.
4. Never block on location alone. Travelling owners are our best customers.

## What to record as memory

- Device fingerprints and IP ranges that have appeared in confirmed
  takeovers, with the country attached.
- The account's own baseline: usual devices, usual cities, usual hours.
  Memory is only useful if the baseline is stored next to the threat.
