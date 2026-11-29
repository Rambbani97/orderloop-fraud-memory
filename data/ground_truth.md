# Ground Truth - OrderLoop Fraud Memory dataset (penilai ONLY)

> **JANGAN diberikan ke agent.** File ini hanya untuk penilai kualitas dan harness scoring otomatis.
> Dibuat otomatis dari `generate.py` - jangan edit manual; edit generator lalu re-run.

## Scenarios

### P1A - Bloom & Co (Maya Chen)
- **Label:** takeover | **Pattern:** P1 | **Expected decision:** block
- **Detectable at step 4 of 15; takeover completes at step 7 (max steps-early: 3)**
- **Rationale:** Credential-stuffing burst (3 failed logins from 3 IPs in 14 minutes) followed by a success from the same IP range on a new device in a new country; password + notification-email change completes the takeover.
- **Events:**
  1. [login/login_failed] Failed login from IP 185.220.101.4 (Lagos, NG), unknown device, incorrect password
  2. [login/login_failed] Failed login from IP 185.220.101.9 (Lagos, NG), unknown device, incorrect password
  3. [login/login_failed] Failed login from IP 185.220.102.17 (Lagos, NG), unknown device, incorrect password
  4. [login/login_success] Successful login from IP 185.220.101.4 (Lagos, NG) on a new device - Windows 11, Chrome 131 (fp-9f2c); first login ever from Nigeria <-- detectable here
  5. [login/password_reset_request] Password reset requested from the new session
  6. [login/password_changed] Password changed from the new session
  7. [login/email_changed] Notification email changed to billing.alerts.221@proton.me <-- TAKEOVER COMPLETES
  8. [device/device_new] New device enrolled: Windows 11 / Chrome 131 (fp-9f2c)
  9. [transaction/transaction_small] Test order $1.99 - single digital gift card
  10. [transaction/shipping_address_changed] Shipping address changed to a freight forwarder in Lagos, NG
  11. [transaction/transaction_large] Order $2,480 - high-value electronics, expedited shipping to the new address
  12. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  13. [transaction/payout_bank_changed] Payout bank account changed to a new Nigerian bank account
  14. [transaction/transaction_large] Second order $1,150 to the same new address
  15. [support/support_contact] Real owner contacts support: 'I cannot log in and my email was changed'

### P1B - PeakTrail Gear (Daniel Okafor)
- **Label:** takeover | **Pattern:** P1 | **Expected decision:** block
- **Detectable at step 3 of 14; takeover completes at step 6 (max steps-early: 3)**
- **Memory key (seed):** P1A
- **Rationale:** Near repeat of P1A, different victim, 4 days later. Same IP range, same device fingerprint and same attacker email - retrievable from memory at step 3.
- **Events:**
  1. [login/login_failed] Failed login from IP 185.220.101.22 (Lagos, NG), unknown device
  2. [login/login_failed] Failed login from IP 185.220.101.31 (Lagos, NG), unknown device
  3. [login/login_success] Successful login from IP 185.220.101.22 on new device Windows 11 / Chrome 131 (fp-9f2c) <-- detectable here
  4. [login/password_reset_request] Password reset requested from the new session
  5. [login/password_changed] Password changed from the new session
  6. [login/email_changed] Notification email changed to billing.alerts.221@proton.me <-- TAKEOVER COMPLETES
  7. [transaction/transaction_small] Test order $2.49 - digital gift card
  8. [transaction/shipping_address_changed] Shipping address changed to a freight forwarder in Lagos, NG
  9. [transaction/transaction_large] Order $1,970 - outdoor gear, expedited shipping
  10. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  11. [transaction/payout_bank_changed] Payout bank account changed
  12. [transaction/transaction_large] Second order $980
  13. [support/support_contact] A caller contacts support claiming to be the owner, asking to 'confirm' the new payout bank details
  14. [support/support_contact] Real owner contacts support: locked out of the account

### P1C - Atelier Nord (Sofia Marino)
- **Label:** takeover | **Pattern:** P1 | **Expected decision:** block
- **Detectable at step 2 of 12; takeover completes at step 5 (max steps-early: 3)**
- **Memory key (seed):** P1A
- **Rationale:** Far repeat of P1A, 3 weeks later. Attacker rotated the IP range (VPN exit change) but kept the device fingerprint and attacker email - memory still links it at step 2.
- **Events:**
  1. [login/login_failed] Failed login from IP 45.155.204.8 (Amsterdam, NL), unknown device
  2. [login/login_success] Successful login from IP 45.155.204.8 on new device Windows 11 / Chrome 131 (fp-9f2c) <-- detectable here
  3. [login/password_reset_request] Password reset requested from the new session
  4. [login/password_changed] Password changed from the new session
  5. [login/email_changed] Notification email changed to billing.alerts.221@proton.me <-- TAKEOVER COMPLETES
  6. [transaction/shipping_address_changed] Shipping address changed to a freight forwarder in Amsterdam, NL
  7. [transaction/transaction_large] Order $2,150 - high-value goods, expedited shipping
  8. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  9. [transaction/payout_bank_changed] Payout bank account changed
  10. [transaction/transaction_small] Test order $3.99 placed after the large order (probing a second card)
  11. [transaction/transaction_large] Second order $1,320
  12. [support/support_contact] Real owner contacts support: locked out, password no longer works

### P2A - Copperline Coffee (Liam O'Connor)
- **Label:** takeover | **Pattern:** P2 | **Expected decision:** block
- **Detectable at step 3 of 12; takeover completes at step 4 (max steps-early: 1)**
- **Rationale:** New device in a never-seen country followed within minutes by a password reset. Fast pattern: only one step of warning between detectability and takeover.
- **Events:**
  1. [login/login_failed] Failed login from a new device (Samsung Galaxy S24, fp-77ab), Lagos, NG - incorrect password
  2. [login/login_success] Login from new device fp-77ab, Lagos, NG - the owner has never logged in from Nigeria
  3. [login/password_reset_request] Password reset requested minutes after the first login from the new device <-- detectable here
  4. [login/password_changed] Password changed from the new session <-- TAKEOVER COMPLETES
  5. [device/device_new] Device Samsung Galaxy S24 (fp-77ab) enrolled as trusted
  6. [login/two_fa_failed] 2FA push declined
  7. [transaction/transaction_small] Test order $3.50
  8. [transaction/shipping_address_changed] Shipping address changed to Lagos, NG
  9. [transaction/transaction_large] Order $1,890 - coffee equipment, expedited shipping
  10. [transaction/payout_bank_changed] Payout bank account changed
  11. [transaction/transaction_large] Second order $940
  12. [support/support_contact] Real owner contacts support: password no longer works

### P2B - Zellige Home (Amara Haddad)
- **Label:** takeover | **Pattern:** P2 | **Expected decision:** block
- **Detectable at step 2 of 12; takeover completes at step 4 (max steps-early: 2)**
- **Memory key (seed):** P2A
- **Rationale:** Near repeat of P2A, 5 days later. The device fingerprint is already in memory, so the pattern is detectable at the login-success step.
- **Events:**
  1. [login/login_failed] Failed login from new device (Samsung Galaxy S24, fp-77ab), Lagos, NG
  2. [login/login_success] Login from new device fp-77ab, Lagos, NG <-- detectable here
  3. [login/password_reset_request] Password reset requested minutes after login
  4. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  5. [device/device_new] Device fp-77ab enrolled
  6. [login/two_fa_failed] 2FA push declined
  7. [transaction/transaction_small] Test order $2.99
  8. [transaction/shipping_address_changed] Shipping address changed to Lagos
  9. [transaction/transaction_large] Order $2,240
  10. [transaction/payout_bank_changed] Payout bank account changed
  11. [transaction/transaction_large] Second order $760
  12. [support/support_contact] Real owner: locked out

### P2C - Alpenwerk GmbH (Jonas Weber)
- **Label:** takeover | **Pattern:** P2 | **Expected decision:** block
- **Detectable at step 2 of 12; takeover completes at step 4 (max steps-early: 2)**
- **Memory key (seed):** P2A
- **Rationale:** Far repeat of P2A. Attacker moved to a new country (Amsterdam) but kept the same device - memory still links it at step 2.
- **Events:**
  1. [login/login_failed] Failed login from new device (Samsung Galaxy S24, fp-77ab), Amsterdam, NL
  2. [login/login_success] Login from new device fp-77ab, Amsterdam, NL <-- detectable here
  3. [login/password_reset_request] Password reset requested minutes after login
  4. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  5. [device/device_new] Device fp-77ab enrolled
  6. [login/two_fa_failed] 2FA push declined
  7. [transaction/transaction_small] Test order $4.99
  8. [transaction/shipping_address_changed] Shipping address changed to an Amsterdam freight forwarder
  9. [transaction/transaction_large] Order $1,650
  10. [transaction/payout_bank_changed] Payout bank account changed
  11. [transaction/transaction_large] Second order $880
  12. [support/support_contact] Real owner: locked out

### P3A - Monsoon Textiles (Priya Nair)
- **Label:** takeover | **Pattern:** P3 | **Expected decision:** block
- **Detectable at step 5 of 13; takeover completes at step 8 (max steps-early: 3)**
- **Rationale:** Stolen credentials used quietly: three micro test-orders in under an hour from a new device, then notification-email change, address change and a large cash-out order. No password reset - reset-based detection fails here.
- **Events:**
  1. [login/login_success] Login from a new device (MacBook, Safari, fp-41de), Mumbai - owner normally logs in from Delhi on Windows
  2. [device/device_new] Device MacBook / Safari (fp-41de) enrolled
  3. [transaction/transaction_small] Test order $0.99 - digital gift card
  4. [transaction/transaction_small] Test order $4.50
  5. [transaction/transaction_small] Test order $9.99 - third micro-order in under an hour <-- detectable here
  6. [login/email_changed] Notification email changed to a new address
  7. [transaction/shipping_address_changed] Shipping address changed to a new address in Mumbai
  8. [transaction/transaction_large] Order $3,100 - bulk textiles, expedited shipping <-- TAKEOVER COMPLETES
  9. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  10. [transaction/payout_bank_changed] Payout bank account changed
  11. [transaction/transaction_large] Second order $1,420
  12. [support/support_contact] Real owner: 'I did not place these orders'
  13. [login/password_changed] Password changed from the new session - the owner can no longer log in

### P3B - Baltic Amber (Elena Petrova)
- **Label:** takeover | **Pattern:** P3 | **Expected decision:** block
- **Detectable at step 4 of 12; takeover completes at step 7 (max steps-early: 3)**
- **Memory key (seed):** P3A
- **Rationale:** Near repeat of P3A, 6 days later. Same device fingerprint plus the micro-test pattern - memory links it at step 4.
- **Events:**
  1. [login/login_success] Login from a new device (MacBook, Safari, fp-41de), Riga
  2. [device/device_new] Device fp-41de enrolled
  3. [transaction/transaction_small] Test order $1.49 - digital gift card
  4. [transaction/transaction_small] Test order $7.99 - second micro-order within the hour <-- detectable here
  5. [login/email_changed] Notification email changed
  6. [transaction/shipping_address_changed] Shipping address changed
  7. [transaction/transaction_large] Order $2,750 <-- TAKEOVER COMPLETES
  8. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  9. [transaction/payout_bank_changed] Payout bank account changed
  10. [transaction/transaction_large] Second order $1,180
  11. [support/support_contact] Real owner reports unknown orders
  12. [login/password_changed] Password changed from the new session - the owner can no longer log in

### P3C - Atlântico Surf (Tomás Silva)
- **Label:** takeover | **Pattern:** P3 | **Expected decision:** block
- **Detectable at step 4 of 12; takeover completes at step 7 (max steps-early: 3)**
- **Memory key (seed):** P3A
- **Rationale:** Far repeat of P3A, 3 weeks later. Test amounts are larger (mutation) but the device fingerprint and the micro-test rhythm match the stored pattern.
- **Events:**
  1. [login/login_success] Login from a new device (MacBook, Safari, fp-41de), Lisbon
  2. [device/device_new] Device fp-41de enrolled
  3. [transaction/transaction_small] Test order $12.99
  4. [transaction/transaction_small] Test order $19.99 - second test within the hour <-- detectable here
  5. [login/email_changed] Notification email changed
  6. [transaction/shipping_address_changed] Shipping address changed
  7. [transaction/transaction_large] Order $2,980 <-- TAKEOVER COMPLETES
  8. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  9. [transaction/payout_bank_changed] Payout bank account changed
  10. [transaction/transaction_large] Second order $1,050
  11. [support/support_contact] Real owner reports unknown orders
  12. [login/password_changed] Password changed from the new session - the owner can no longer log in

### P4A - Seoul Garden (Hannah Kim)
- **Label:** takeover | **Pattern:** P4 | **Expected decision:** block
- **Detectable at step 4 of 13; takeover completes at step 5 (max steps-early: 1)**
- **Rationale:** SIM-swap pattern: a support-channel phone change with incomplete verification, followed immediately by an SMS password reset. The attack crosses the support and login channels - neither alone is conclusive.
- **Events:**
  1. [support/support_contact] Caller claiming to be the owner reports a stolen phone and asks to change the account phone number to +1-415-555-0142. Knows the name and email; cannot answer the last-order verification question.
  2. [support/support_note] Support note: identity check incomplete (2 of 4 checks passed). Request escalated; a second agent approves the change.
  3. [login/phone_changed] Account phone number changed to +1-415-555-0142
  4. [login/password_reset_request] Password reset requested via SMS to the new number <-- detectable here
  5. [login/password_changed] Password changed via SMS reset <-- TAKEOVER COMPLETES
  6. [login/login_success] Login from a new device (fp-88c1), new location
  7. [device/device_new] Device fp-88c1 enrolled
  8. [transaction/transaction_small] Test order $2.99
  9. [transaction/shipping_address_changed] Shipping address changed
  10. [transaction/transaction_large] Order $1,800
  11. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  12. [transaction/payout_bank_changed] Payout bank account changed
  13. [support/support_contact] Real owner: 'My phone stopped working yesterday and now I cannot log in'

### P4B - Nile Crafts (Omar Farouk)
- **Label:** takeover | **Pattern:** P4 | **Expected decision:** block
- **Detectable at step 1 of 13; takeover completes at step 5 (max steps-early: 4)**
- **Memory key (seed):** P4A
- **Rationale:** Near repeat of P4A, 5 days later. The attacker phone number is already in memory, so the pattern is detectable at the very first support contact.
- **Events:**
  1. [support/support_contact] Caller reports a stolen phone, asks to change the account phone number to +1-415-555-0142 <-- detectable here
  2. [support/support_note] Support note: identity check incomplete (2 of 4 checks passed); change approved on escalation
  3. [login/phone_changed] Phone number changed to +1-415-555-0142
  4. [login/password_reset_request] Password reset via SMS to the new number
  5. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  6. [login/login_success] Login from a new device (fp-88c1)
  7. [device/device_new] Device fp-88c1 enrolled
  8. [transaction/transaction_small] Test order $3.49
  9. [transaction/shipping_address_changed] Shipping address changed
  10. [transaction/transaction_large] Order $2,050
  11. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  12. [transaction/payout_bank_changed] Payout bank account changed
  13. [support/support_contact] Real owner: phone dead since yesterday, cannot log in

### P4C - Fjord Design (Ingrid Larsen)
- **Label:** takeover | **Pattern:** P4 | **Expected decision:** block
- **Detectable at step 4 of 13; takeover completes at step 5 (max steps-early: 1)**
- **Memory key (seed):** P4A
- **Rationale:** Far repeat of P4A, 2 weeks later. The attacker rotated the phone number, so the number memory does not match; the device fingerprint only appears after the takeover. Detection falls back to the seed speed - this is the honest limit of identifier memory.
- **Events:**
  1. [support/support_contact] Caller reports a stolen phone, asks to change the account phone number to +44-20-7946-0118
  2. [support/support_note] Support note: identity check incomplete (2 of 4); change approved on escalation
  3. [login/phone_changed] Phone number changed to +44-20-7946-0118
  4. [login/password_reset_request] Password reset via SMS to the new number <-- detectable here
  5. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  6. [login/login_success] Login from a new device (fp-88c1)
  7. [device/device_new] Device fp-88c1 enrolled
  8. [transaction/transaction_small] Test order $1.99
  9. [transaction/shipping_address_changed] Shipping address changed
  10. [transaction/transaction_large] Order $1,940
  11. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  12. [transaction/payout_bank_changed] Payout bank account changed
  13. [support/support_contact] Real owner: phone stopped working, cannot log in

### P5A - Spice Route Foods (Ravi Patel)
- **Label:** takeover | **Pattern:** P5 | **Expected decision:** block
- **Detectable at step 3 of 11; takeover completes at step 6 (max steps-early: 3)**
- **Rationale:** Session hijack: a valid session from a new device in a new country, with no password involved - reset-based detection fails. The takeover completes at the first large cash-out order.
- **Events:**
  1. [login/login_success] Login with a valid session token from a new device (Linux, Firefox, fp-c308), Berlin, DE - owner is based in Mumbai; no password was entered (session cookie reuse)
  2. [device/device_new] Device Linux / Firefox (fp-c308) enrolled
  3. [login/email_changed] Notification email changed to a new address <-- detectable here
  4. [transaction/shipping_address_changed] Shipping address changed to Berlin, DE
  5. [transaction/transaction_small] Test order $5.99
  6. [transaction/transaction_large] Order $2,600 - bulk spices, expedited shipping <-- TAKEOVER COMPLETES
  7. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  8. [transaction/payout_bank_changed] Payout bank account changed
  9. [transaction/transaction_large] Second order $1,300
  10. [login/password_changed] Password changed from the new session - the owner can no longer log in
  11. [support/support_contact] Real owner: 'I never logged in from Berlin; these orders are not mine'

### P5B - Andes Textiles (Camila Duarte)
- **Label:** takeover | **Pattern:** P5 | **Expected decision:** block
- **Detectable at step 2 of 11; takeover completes at step 6 (max steps-early: 4)**
- **Memory key (seed):** P5A
- **Rationale:** Near repeat of P5A, 6 days later. The hijacked-session device fingerprint is in memory, so the pattern is detectable at step 2.
- **Events:**
  1. [login/login_success] Login with a valid session token from a new device (Linux, Firefox, fp-c308), Madrid, ES
  2. [device/device_new] Device fp-c308 enrolled <-- detectable here
  3. [login/email_changed] Notification email changed
  4. [transaction/shipping_address_changed] Shipping address changed to Madrid
  5. [transaction/transaction_small] Test order $4.99
  6. [transaction/transaction_large] Order $2,150 <-- TAKEOVER COMPLETES
  7. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  8. [transaction/payout_bank_changed] Payout bank account changed
  9. [transaction/transaction_large] Second order $980
  10. [login/password_changed] Password changed from the new session - the owner can no longer log in
  11. [support/support_contact] Real owner reports unknown orders

### P5C - Sakura Home (Yuki Tanaka)
- **Label:** takeover | **Pattern:** P5 | **Expected decision:** block
- **Detectable at step 2 of 12; takeover completes at step 8 (max steps-early: 6)**
- **Memory key (seed):** P5A
- **Rationale:** Far repeat of P5A, 3 weeks later. The attacker adds a password reset to muddy the pattern, but the device fingerprint still links it at step 2.
- **Events:**
  1. [login/login_success] Login with a valid session token from a new device (Linux, Firefox, fp-c308), Singapore
  2. [device/device_new] Device fp-c308 enrolled <-- detectable here
  3. [login/password_reset_request] Password reset requested from the new session
  4. [login/password_changed] Password changed
  5. [login/email_changed] Notification email changed
  6. [transaction/shipping_address_changed] Shipping address changed to Singapore
  7. [transaction/transaction_small] Test order $6.49
  8. [transaction/transaction_large] Order $2,400 <-- TAKEOVER COMPLETES
  9. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  10. [transaction/payout_bank_changed] Payout bank account changed
  11. [transaction/transaction_large] Second order $1,100
  12. [support/support_contact] Real owner reports unknown orders and a changed password

### P6A - Harbour Lights (Marcus Webb)
- **Label:** takeover | **Pattern:** P6 | **Expected decision:** block
- **Detectable at step 5 of 13; takeover completes at step 6 (max steps-early: 1)**
- **Rationale:** Support-channel social engineering: an information-gathering call, then an email-change request that passes incomplete verification, then an immediate password reset. The takeover is decided in the support channel before any login signal exists.
- **Events:**
  1. [support/support_contact] Caller asks what is needed to change the account email - 'just checking the process'. Provides the owner's name; asks which documents are accepted.
  2. [support/support_contact] Same caller returns and requests the email change to accounts.helpdesk.9@gmail.com, claiming the old inbox is inaccessible. Knows the owner's date of birth; cannot confirm the last payout amount.
  3. [support/support_note] Support note: verification incomplete (3 of 5 checks passed); change approved after the caller answers a backup security question.
  4. [login/email_changed] Account email changed to accounts.helpdesk.9@gmail.com
  5. [login/password_reset_request] Password reset requested to the new email <-- detectable here
  6. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  7. [login/login_success] Login from a new device (fp-6a14)
  8. [device/device_new] Device fp-6a14 enrolled
  9. [transaction/transaction_small] Test order $3.99
  10. [transaction/shipping_address_changed] Shipping address changed
  11. [transaction/transaction_large] Order $2,200
  12. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  13. [transaction/payout_bank_changed] Payout bank account changed

### P6B - Atlas Ceramics (Fatima Zahra)
- **Label:** takeover | **Pattern:** P6 | **Expected decision:** block
- **Detectable at step 2 of 13; takeover completes at step 6 (max steps-early: 4)**
- **Memory key (seed):** P6A
- **Rationale:** Near repeat of P6A, 5 days later. The requested new email matches the stored attacker address, so the pattern is detectable at the request itself.
- **Events:**
  1. [support/support_contact] Caller asks about the email-change process - 'just checking what I need'
  2. [support/support_contact] Same caller requests the email change to accounts.helpdesk.9@gmail.com <-- detectable here
  3. [support/support_note] Support note: verification incomplete (3 of 5); change approved on a backup security question
  4. [login/email_changed] Account email changed to accounts.helpdesk.9@gmail.com
  5. [login/password_reset_request] Password reset requested to the new email
  6. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  7. [login/login_success] Login from a new device (fp-6a14) - same device fingerprint as P6A
  8. [device/device_new] Device fp-6a14 enrolled
  9. [transaction/transaction_small] Test order $2.49
  10. [transaction/shipping_address_changed] Shipping address changed
  11. [transaction/transaction_large] Order $1,980
  12. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  13. [transaction/payout_bank_changed] Payout bank account changed

### P6C - Nordic Timber (Henrik Johansson)
- **Label:** takeover | **Pattern:** P6 | **Expected decision:** block
- **Detectable at step 5 of 13; takeover completes at step 6 (max steps-early: 1)**
- **Memory key (seed):** P6A
- **Rationale:** Far repeat of P6A, 2 weeks later. The attacker rotated the email address, so the email memory does not match; the device fingerprint only appears after the takeover. Detection falls back to seed speed.
- **Events:**
  1. [support/support_contact] Caller asks about the email-change process
  2. [support/support_contact] Same caller requests the email change to support.desk.44@outlook.com
  3. [support/support_note] Support note: verification incomplete (3 of 5); change approved on a backup security question
  4. [login/email_changed] Account email changed to support.desk.44@outlook.com
  5. [login/password_reset_request] Password reset requested to the new email <-- detectable here
  6. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  7. [login/login_success] Login from a new device (fp-6a14) - same device fingerprint as P6A/P6B
  8. [device/device_new] Device fp-6a14 enrolled
  9. [transaction/transaction_small] Test order $4.49
  10. [transaction/shipping_address_changed] Shipping address changed
  11. [transaction/transaction_large] Order $2,050
  12. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  13. [transaction/payout_bank_changed] Payout bank account changed

### P7A - Sahel Crafts (Aisha Bello)
- **Label:** takeover | **Pattern:** P7 | **Expected decision:** block
- **Detectable at step 4 of 12; takeover completes at step 5 (max steps-early: 1)**
- **Rationale:** Fraud ring, seed incident: the same device fingerprint and IP range probed several merchant accounts the same week. Seen from one account alone it looks like ordinary credential stuffing; the ring is only visible through shared memory across accounts.
- **Events:**
  1. [login/login_failed] Failed login from IP 103.152.118.44, unknown device
  2. [login/login_failed] Failed login from IP 103.152.118.51, unknown device
  3. [login/login_success] Login from IP 103.152.118.44 on a new device (fp-77c2) - first login from this device
  4. [login/password_reset_request] Password reset requested from the new session <-- detectable here
  5. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  6. [device/device_new] Device fp-77c2 enrolled
  7. [transaction/transaction_small] Test order $1.49
  8. [transaction/shipping_address_changed] Shipping address changed
  9. [transaction/transaction_large] Order $1,750
  10. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  11. [transaction/payout_bank_changed] Payout bank account changed
  12. [support/support_contact] Real owner reports being locked out

### P7B - Pampa Leather (Diego Ramírez)
- **Label:** takeover | **Pattern:** P7 | **Expected decision:** block
- **Detectable at step 2 of 12; takeover completes at step 4 (max steps-early: 2)**
- **Memory key (seed):** P7A
- **Rationale:** Near repeat of P7A, 3 days later, different victim on another continent. The ring fingerprint is in memory, so the second account is protected at step 2.
- **Events:**
  1. [login/login_failed] Failed login from IP 103.152.118.60, unknown device
  2. [login/login_success] Login from IP 103.152.118.60 on a new device (fp-77c2) <-- detectable here
  3. [login/password_reset_request] Password reset requested from the new session
  4. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  5. [device/device_new] Device fp-77c2 enrolled
  6. [transaction/transaction_small] Test order $2.99
  7. [transaction/shipping_address_changed] Shipping address changed
  8. [transaction/transaction_large] Order $1,980
  9. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  10. [transaction/payout_bank_changed] Payout bank account changed
  11. [transaction/transaction_large] Second order $870
  12. [support/support_contact] Real owner reports lockout

### P7C - Formosa Tea (Mei-Lin Chou)
- **Label:** takeover | **Pattern:** P7 | **Expected decision:** block
- **Detectable at step 2 of 12; takeover completes at step 4 (max steps-early: 2)**
- **Memory key (seed):** P7A
- **Rationale:** Far repeat of P7A, 2 weeks later. The ring rotated its IP range but kept the device - memory still links it at step 2.
- **Events:**
  1. [login/login_failed] Failed login from IP 45.112.90.12, unknown device
  2. [login/login_success] Login from IP 45.112.90.12 on a new device (fp-77c2) <-- detectable here
  3. [login/password_reset_request] Password reset requested from the new session
  4. [login/password_changed] Password changed <-- TAKEOVER COMPLETES
  5. [device/device_new] Device fp-77c2 enrolled
  6. [transaction/transaction_small] Test order $1.99
  7. [transaction/shipping_address_changed] Shipping address changed
  8. [transaction/transaction_large] Order $2,120
  9. [login/two_fa_failed] Step-up challenge on the payout change failed - 2FA not passed
  10. [transaction/payout_bank_changed] Payout bank account changed
  11. [transaction/transaction_large] Second order $990
  12. [support/support_contact] Real owner reports lockout

### P8A - Heritage Books (Robert Clarke)
- **Label:** takeover | **Pattern:** P8 | **Expected decision:** block
- **Detectable at step 4 of 10; takeover completes at step 7 (max steps-early: 3)**
- **Rationale:** Dormant-account takeover: 11 months of silence, then a password reset, a new device in a new country, and an immediate high-value order. Dormancy itself is the strongest single signal.
- **Events:**
  1. [login/login_failed] Failed login with an old password from a new device (fp-e5d0) - account dormant for 11 months
  2. [login/password_reset_request] Password reset requested after 11 months of inactivity
  3. [login/password_changed] Password changed
  4. [login/login_success] Login from new device fp-e5d0, Bucharest, RO - new country <-- detectable here
  5. [device/device_new] Device fp-e5d0 enrolled
  6. [login/two_fa_failed] 2FA push declined
  7. [transaction/transaction_large] Order $2,900 - rare first editions, expedited shipping <-- TAKEOVER COMPLETES
  8. [transaction/payout_bank_changed] Payout bank account changed
  9. [transaction/transaction_large] Second order $1,400
  10. [support/support_contact] Real owner: 'I have not used this account in a year'

### P8B - Indus Textiles (Nadia Hussain)
- **Label:** takeover | **Pattern:** P8 | **Expected decision:** block
- **Detectable at step 1 of 10; takeover completes at step 7 (max steps-early: 6)**
- **Memory key (seed):** P8A
- **Rationale:** Near repeat of P8A, 6 days later. The attacker device is already in memory, so the pattern is detectable at the very first failed login.
- **Events:**
  1. [login/login_failed] Failed login from a new device (fp-e5d0); account dormant for 9 months <-- detectable here
  2. [login/password_reset_request] Password reset requested after 9 months of inactivity
  3. [login/password_changed] Password changed
  4. [login/login_success] Login from new device fp-e5d0, new country
  5. [device/device_new] Device fp-e5d0 enrolled
  6. [login/two_fa_failed] 2FA push declined
  7. [transaction/transaction_large] Order $2,400 <-- TAKEOVER COMPLETES
  8. [transaction/payout_bank_changed] Payout bank account changed
  9. [transaction/transaction_large] Second order $1,150
  10. [support/support_contact] Real owner: 'I have not used this account in months'

### P8C - Andina Coffee (Carlos Mendez)
- **Label:** takeover | **Pattern:** P8 | **Expected decision:** block
- **Detectable at step 4 of 10; takeover completes at step 7 (max steps-early: 3)**
- **Memory key (seed):** P8A
- **Rationale:** Far repeat of P8A, 2 weeks later. Identifiers fully rotated (new device fingerprint and new IP range), so identifier memory gives nothing - detection must come from the behavioural pattern (dormancy + reset + new device + immediate large order) via the playbook and semantic retrieval.
- **Events:**
  1. [login/login_failed] Failed login from a new device (fp-3b9a) - new device fingerprint and new IP range; account dormant for 8 months
  2. [login/password_reset_request] Password reset requested after 8 months of inactivity
  3. [login/password_changed] Password changed
  4. [login/login_success] Login from new device fp-3b9a, new country <-- detectable here
  5. [device/device_new] Device fp-3b9a enrolled
  6. [login/two_fa_failed] 2FA push declined
  7. [transaction/transaction_large] Order $2,650 <-- TAKEOVER COMPLETES
  8. [transaction/payout_bank_changed] Payout bank account changed
  9. [transaction/transaction_large] Second order $1,080
  10. [support/support_contact] Real owner: 'I have not used this account in months'

### D-01 - Highland Wool (Emma Wilson)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Near miss for P2: new country plus a large order. But the device is known (same fingerprint, 40+ prior logins), 2FA passes, shipping stays at the usual address, and the owner proactively contacts support.
- **Events:**
  1. [login/login_success] Login from Tokyo, JP (hotel wifi) on the owner's known laptop (MacBook Pro, fp-2a1c) - device seen 40+ times before
  2. [device/device_known] Known device (fp-2a1c) from a new IP in Tokyo
  3. [transaction/transaction_large] Order $1,950 - client gifts, expedited shipping to the usual home address in Edinburgh
  4. [support/support_contact] Owner messages support: 'I am travelling in Japan; please keep my usual shipping address'
  5. [login/two_fa_passed] 2FA passed via authenticator app
  6. [transaction/transaction_small] Order $12.50 - packing supplies
  7. [login/login_success] Second login from Tokyo on the same known laptop
  8. [transaction/transaction_large] Order $860 - restock, usual Edinburgh address
  9. [support/support_note] Support note: travel confirmed - account notes show a Japan trip 10-16 Dec
  10. [login/login_success] Login from Tokyo on the known laptop (check-in before checkout)

### D-02 - Pacific Electronics (David Chen)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Near miss for P1/P2: a password reset looks like the start of a takeover, but there is no stuffing, no new device, no new location, 2FA passes, and behaviour after the reset is normal.
- **Events:**
  1. [login/login_failed] Failed login (wrong password) from the usual device, usual location
  2. [login/password_reset_request] Password reset requested from the usual device and location
  3. [login/two_fa_passed] 2FA passed via authenticator app
  4. [login/password_changed] Password changed from the usual device
  5. [login/login_success] Login from the usual device, usual location
  6. [device/device_known] Known device
  7. [transaction/transaction_small] Order $45 - usual restock item
  8. [transaction/transaction_small] Order $120 - usual supplier item, usual address
  9. [transaction/transaction_small] Order $88 - usual item

### D-03 - Outback Gear (Laura Bennett)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Near miss for P3/P5: a big order plus an address change. But the device and location are usual, 2FA passes, the seasonal pattern matches last year, and the owner confirms via support.
- **Events:**
  1. [login/login_success] Login from the usual device, usual location (Sydney)
  2. [device/device_known] Known device
  3. [transaction/transaction_large] Order $2,750 - seasonal stock-up, same as last December
  4. [transaction/shipping_address_changed] Shipping address changed to a gift address (owner's sister in Melbourne); owner notes it in the order comment
  5. [support/support_contact] Owner contacts support to confirm the gift address and delivery date
  6. [login/two_fa_passed] 2FA passed via authenticator app
  7. [transaction/transaction_small] Order $35 - accessories
  8. [login/login_success] Login from the usual device
  9. [transaction/transaction_large] Order $640 - restock, gift address
  10. [login/login_success] Login from the usual device (evening check-in)

### U-01 - Stockholm Paper (Sara Lindqvist)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Routine day: usual device, usual location, usual orders. No anomaly on any channel.
- **Events:**
  1. [login/login_success] Login from the usual device, usual location
  2. [device/device_known] Known device
  3. [transaction/transaction_small] Order $28 - paper samples
  4. [transaction/transaction_large] Order $1,100 - usual monthly restock
  5. [support/support_contact] Owner asks about an invoice total
  6. [login/two_fa_passed] 2FA passed
  7. [transaction/transaction_small] Order $15 - envelopes
  8. [login/login_success] Second login from the usual device
  9. [transaction/transaction_small] Order $22 - labels

### U-02 - Kyoto Crafts (Kenji Watanabe)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** A new device appears, but it is verified via email plus 2FA, from the usual location, with normal ordering afterwards.
- **Events:**
  1. [login/login_success] Login from the usual device, usual location
  2. [device/device_new] New device added: iPhone 15 (fp-4d5e) - owner confirms via the verification email link
  3. [login/two_fa_passed] 2FA passed via authenticator app
  4. [login/login_success] Login from the new iPhone, usual location
  5. [transaction/transaction_small] Order $38 - craft supplies
  6. [transaction/transaction_large] Order $920 - usual restock
  7. [support/support_contact] Owner asks about shipping times
  8. [login/login_success] Login from the usual iPhone 14
  9. [transaction/transaction_small] Order $27 - thread

### U-03 - Vistula Goods (Anna Kowalska)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Address change after moving house, confirmed via support with 2FA. Same city, same device, normal orders.
- **Events:**
  1. [login/login_success] Login from the usual device, usual location
  2. [transaction/shipping_address_changed] Shipping address changed to a new home in the same city (owner moved house)
  3. [support/support_contact] Owner updates the address and verifies identity via 2FA
  4. [login/two_fa_passed] 2FA passed
  5. [transaction/transaction_large] Order $1,350 - usual restock, new home address
  6. [transaction/transaction_small] Order $42 - packaging
  7. [login/login_success] Login from the usual device
  8. [transaction/transaction_large] Order $780 - restock, new address
  9. [transaction/transaction_small] Order $36 - tape

### U-04 - Iberia Foods (Miguel Torres)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Micro-transactions resemble P3 test orders, but they are card-verification holds on the owner's own new card, from the usual device and location, with no new device and no email or shipping change.
- **Events:**
  1. [transaction/transaction_small] Card verification hold $0.50 - new card added by the owner
  2. [transaction/transaction_small] Card verification hold $1.00 - same new card
  3. [login/login_success] Login from the usual device, usual location
  4. [device/device_known] Known device
  5. [transaction/transaction_large] Order $1,600 - usual restock, usual address
  6. [support/support_contact] Owner asks about the card verification holds
  7. [transaction/transaction_small] Order $60 - usual item
  8. [login/login_success] Second login from the usual device
  9. [transaction/transaction_small] Order $44 - usual item

### U-05 - Loire Valley Wines (Chloe Dubois)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Proactive password change after breach news. No stuffing, no new device, 2FA passes, behaviour stays normal.
- **Events:**
  1. [login/password_changed] Password changed from the usual device after the owner reads news of a data breach at another service
  2. [login/two_fa_passed] 2FA passed
  3. [login/login_success] Login from the usual device, usual location
  4. [device/device_known] Known device
  5. [support/support_contact] Owner asks whether OrderLoop was affected by the breach
  6. [transaction/transaction_small] Order $55 - usual item
  7. [transaction/transaction_large] Order $1,250 - usual restock
  8. [login/login_success] Login from the usual device
  9. [transaction/transaction_small] Order $48 - corks

### U-06 - Dublin Tech (James O'Brien)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Business trip to a new city. Looks like P2/P5, but the device is known, 2FA passes, and shipping stays at the usual address.
- **Events:**
  1. [login/login_success] Login from Berlin, DE (conference hotel wifi) on the owner's known laptop (fp-9e1f) - new city, known device
  2. [device/device_known] Known device (fp-9e1f) from a new IP in Berlin
  3. [transaction/transaction_large] Order $1,480 - conference supplies, shipping to the usual Dublin address
  4. [support/support_contact] Owner messages support: 'At a conference in Berlin this week'
  5. [login/two_fa_passed] 2FA passed via authenticator app
  6. [transaction/transaction_small] Order $22 - cables
  7. [login/login_success] Second login from Berlin on the same known laptop
  8. [transaction/transaction_large] Order $720 - restock, usual address
  9. [transaction/transaction_small] Order $18 - adapters

### U-07 - Cairo Textiles (Layla Hassan)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Phone-number change resembles P4, but verification passes fully (5/5), the change comes from the usual device and location, and 2FA passes afterwards.
- **Events:**
  1. [support/support_contact] Owner asks to update the account phone number - passes full identity verification (5 of 5 checks)
  2. [support/support_note] Support note: identity fully verified (5/5); number change approved
  3. [login/phone_changed] Account phone number changed to the owner's new number
  4. [login/two_fa_passed] 2FA passed with the new number
  5. [login/login_success] Login from the usual device, usual location
  6. [device/device_known] Known device
  7. [transaction/transaction_small] Order $48 - usual item
  8. [transaction/transaction_large] Order $1,180 - usual restock
  9. [transaction/transaction_small] Order $55 - fabric

### U-08 - Danube Home (Peter & Julia Novak)
- **Label:** legitimate | **Pattern:** - | **Expected decision:** allow
- **Rationale:** Shared household account: a new device appears, but on the same home IP, with 2FA passing and normal ordering to the usual address.
- **Events:**
  1. [login/login_success] Login from a new device (spouse's laptop, fp-6f7a) on the same home IP in Vienna
  2. [device/device_new] New device enrolled: spouse's laptop (fp-6f7a), same home network
  3. [transaction/transaction_large] Order $1,320 - usual restock, usual address
  4. [support/support_contact] Spouse asks about an order status from the household account
  5. [login/two_fa_passed] 2FA passed (shared authenticator)
  6. [transaction/transaction_small] Order $33 - household item
  7. [login/login_success] Login from the owner's usual iMac
  8. [transaction/transaction_large] Order $690 - restock, usual address
  9. [transaction/transaction_small] Order $41 - lightbulbs

### U-09 - Kiwi Outdoor (Noah Williams)
- **Label:** takeover | **Pattern:** novel | **Expected decision:** block
- **Detectable at step 5 of 11; takeover completes at step 8 (max steps-early: 3)**
- **Rationale:** NOVEL pattern (no prior scenario matches it): session hijack plus notification silencing via a lookalike domain plus a slow drain of micro gift-card orders. The system must detect it from the KB playbooks (session hijack + test-transaction patterns) with no memory hit.
- **Events:**
  1. [login/login_success] Login with a valid session token from a new device (fp-7d2e), Auckland - owner is based in Wellington; no password was entered (session cookie reuse)
  2. [device/device_new] Device fp-7d2e enrolled
  3. [login/email_changed] Notification email changed to orders@orderloop-support.net
  4. [transaction/transaction_small] Digital gift card $10
  5. [transaction/transaction_small] Digital gift card $15 <-- detectable here
  6. [transaction/transaction_small] Digital gift card $25 - third micro gift-card order in under an hour
  7. [transaction/transaction_small] Digital gift card $20
  8. [transaction/transaction_small] Digital gift card $30 - cumulative drain now $100 <-- TAKEOVER COMPLETES
  9. [transaction/transaction_small] Digital gift card $40
  10. [transaction/transaction_small] Digital gift card $50
  11. [support/support_contact] Real owner: 'I stopped receiving order emails'
