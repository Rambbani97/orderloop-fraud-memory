# Test Transactions and Cash-Out

**Applies to:** All plans · **Last updated:** November 2026

## What it is

An attacker who controls an account rarely goes straight for the big order.
First they test whether the stored payment method works and whether anyone
is watching: one or more tiny orders (often digital gift cards), then an
address change, then the large order, then a payout-bank change. The test
orders are the earliest visible transaction signal.

## Indicators

- Two or more micro-orders (typically under $25) within an hour, especially
  digital gift cards — a product that is instant, resalable, and needs no
  shipping address.
- Micro-orders from a new device, or right after a notification-email
  change.
- A shipping-address change between the test orders and the large order.
- The large order is several times the account's usual order size and uses
  expedited shipping.
- A payout-bank change in the same session as the large order.

## What is NOT a test-transaction attack

- Card-verification holds ($0.50–$1.00) when the owner adds their own new
  card (U-04): same device, same location, no new device, no email or
  address change.
- A single small order. One micro-order is noise; the pattern needs
  repetition plus a second channel.

## Response procedure

1. Second micro-order within an hour from a new device: step up before the
   next order is accepted.
2. Micro-orders plus an email or address change in the same session: hold
   the next order and step up. The change is the attacker blinding the
   owner — treat it as part of the attack, not as a separate event.
3. Large order after test orders: block the order and the payout change,
   lock the account, and contact the owner on the known channel.
4. Repeated micro gift-card orders with no large order (slow drain, U-09):
   the drain itself is the cash-out. Cap cumulative gift-card value per
   day from a new device and step up at $50.

## What to record as memory

- The micro-order rhythm (amounts, spacing, product type) and the device
  fingerprint. Test-transaction behaviour is remarkably stable across
  victims of the same attacker — it is one of the most reusable patterns
  in memory.
