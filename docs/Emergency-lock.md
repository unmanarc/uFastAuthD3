# Emergency Lock

Each activated account credential can have one alternate emergency credential.
In the user portal's Credentials page, open the credential's three-dot menu and
choose **Configure Emergency Lock**. Verify the normal credential first, then
enter and confirm a different password or PIN. For TOTP slots, add the generated
QR code as a **second authenticator entry** and verify its code. Keep the normal
and emergency authenticators distinct. Alternate Base32 encodings and zero-extended
keys that represent the same effective TOTP authenticator are rejected.

Configuration, replacement and removal require HTTPS and a recent signed challenge
for the same account, session, slot, operation and normal credential. The request's
intended slot must match the signed proof, so a late response or another browser tab
cannot redirect an update to another slot. A reset of the normal credential invalidates
its earlier proof. Verification captures the actual accepted verifier, including a PIN
rehash, and mutations recheck it before writing. Empty slots cannot carry emergency settings.
Normal password, PIN and TOTP replacement uses these same proof checks. An earlier
replacement proof cannot reset a successor credential and thereby remove its emergency
protection through the parent-row cascade. Invalidated proofs return the user to normal
credential verification; cancelled dialogs ignore late responses.
The menu offers replacement and removal when protection is configured. Current
credentials, pending PINs and QR seed material are discarded when the dialog closes.

Authentication checks the alternate verifier before the normal credential, including
when the normal credential is locked, expired or marked for replacement. Matching
an emergency credential atomically disables the account and deletes that alternate
verifier. The response is the ordinary authentication failure; it does not identify
an emergency action, issue tokens or update normal failure counters. Normal account
validation then rejects further authentication and token renewal. Previously issued
access tokens follow the application's existing validation and expiration rules;
this feature does not introduce a separate access-token revocation mechanism. No
notifications or special browser redirects are generated. Existing administrative
account and authentication audit events continue to work without recording secrets.

Emergency protection is explicit consent to disable even the last administrator.
An administrator or server operator must restore the account afterward. The consumed
credential cannot disable it again; configure fresh protection after recovery.

## Storage and lifecycle

`iam.accountDuressCredentials` stores one verifier and salt per
`(f_AuthSlotId, f_accountUUID)`, with a foreign key to `accountCredentials`.
Passwords use the slot's existing hash function; a legacy plain-text slot retains
its plain-text storage semantics. PINs use the existing UUID-bound HMAC/Argon2id
construction and protected server keys. TOTP stores a second seed, as normal TOTP
provisioning requires. Public login responses never include the verifier or its
presence; only the authenticated credential-management response includes the
`hasDuressCredential` boolean.

Normal successful authentication leaves emergency protection in place. Changing
or resetting the normal credential replaces its parent row and clears the attached
emergency verifier; reconfigure Emergency Lock afterward. Deactivating the credential
or deleting its slot cascades to its emergency verifier. Reinitializing an existing
database adds the table without discarding accounts or configured protection.

For salted password challenge mode, both verifiers use the slot's established salt.
Emergency TOTP validation bypasses the ordinary replay cache: deletion of its database
row provides one-use consumption. Normal TOTP checks and replay protection are unchanged.
Database failure rolls back both account disabling and verifier deletion. Verification
and credential mutations use the existing credential mutex to serialize consumption
with replacement within one identity manager.

PIN key retirement must inventory both normal credentials and emergency verifiers.
Emergency PINs consume their record when successfully verified, so retain their recorded
historical key until they have been used, replaced or removed.
