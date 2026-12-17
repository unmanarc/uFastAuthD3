# PIN authentication

Create an authentication slot with function `6` (`PIN`), then add it to the normal
application activity scheme. The scheme determines whether PIN is independent or
one factor among several. No PIN policy bypass or additional lockout exists:
failed attempts use the existing credential counters and account blocking policy.
An account can have multiple PIN credentials in different slots, just like multiple
password credentials. Every credential is identified by `(accountUUID, slotId)`.
PIN slots expose only minimum and maximum digit length (for example 6–8).
These are stored as `minLength` and `maxLength` in the existing slot validation JSON;
password complexity flags are discarded for PIN. The admin slot editor uses the validation tab for both types: PIN shows only these
two limits, while passwords retain their own strength form. Server creation, activation,
reset and authentication enforce the same bounds as the browser.
Each slot supplies its own `defaultExpirationSeconds` and `canSkipWhenExpired`;
each credential retains its own expiry, must-change flag, lock and failure count.
Changing or revoking one slot does not modify another slot on the same account.
Credentials are activated and changed through the existing user portal operations.
Administrative slot controls retain their existing behavior.

## Threat model and records

Database disclosure alone cannot verify guesses: each record requires a dedicated
256-bit pepper stored outside the database. Application compromise, pepper theft,
phishing and an attacker observing the PIN itself remain threats. A shuffled keypad
only reduces predictable click positions; it adds no cryptographic strength.

Each of four fields (domain `ufastauthd3:PIN:v1`, immutable account UUID, random
32-byte salt, ASCII PIN string) is encoded as a four-byte unsigned big-endian byte
length followed by its bytes. HMAC-SHA256 keyed by the pepper produces 32 binary
bytes; Argon2id version 0x13 derives a 32-byte hash using those bytes and the same
salt. OpenSSL provides RAND_bytes, HMAC, Argon2id, cleansing and constant-time
comparison. No cryptographic primitives are implemented locally.

The existing `accountCredentials.hash` field contains a JSON envelope:
`v` (construction version 1), `key` (key ID), `m` (KiB), `t` (passes), `p` (lanes),
`salt` and `hash` (64 lowercase hex characters each). SQLite is the only implemented
engine; its VARCHAR storage accepts this envelope without a schema change. Existing
rows and slot numbers 0–5 remain unchanged. The schema initialization migration is
therefore deliberately a no-op for PIN; initialization is tested with existing rows.
The legacy four-byte `salt` column is unused for PIN. Public credential responses
remove the entire envelope. PIN input is never serialized from a server Credential.

## Deployment

PIN requires an OpenSSL Argon2id provider (OpenSSL 3.2 or newer). Older OpenSSL
builds continue to support existing slots, but PIN operations fail closed. No new
library dependency is introduced. PIN web requests require HTTPS, including the
server's secure-connection flag; TLS proxies must use the existing trusted transport
configuration. Never enable HTTP body capture or credential analytics at a proxy.

At startup, the daemon initializes the configured active key file. If absent, it
generates 32 bytes with OpenSSL RAND_bytes, creates missing parent directories and
persists the key outside the database. On POSIX, new directories are mode 0700 and
the file is mode 0600. A complete, synced temporary file is published atomically
without replacing an existing file; concurrent starts converge on the same key.
Existing keys retain their bytes and permissions. Unreadable, malformed or unsafe
existing files fail initialization; they are never silently replaced or repaired.

On POSIX, the reader rejects symlinks, nonregular files, files not owned by root or
the service account, group/other permissions and lengths other than 32 bytes. It
validates the same descriptor it reads. Protect existing parent directories from
replacement. Windows creation inherits the directory ACL; operators must restrict
that directory to the service account and administrators. A secret manager may also
provision an existing protected key file. Peppers never belong in INFO configuration,
admin settings or database backups. Back up keys separately: automatic creation of a
missing active file cannot recover the previous key or verify its existing records.
Historical key files are read only and are never automatically regenerated.
If the PIN section is absent, startup does not create a key and PIN remains unavailable.

The deployment-only `PIN` section in `ufastauthd3.conf` provides:

| Setting | Default | Meaning |
| --- | --- | --- |
| activeKeyId | unset in code; v1 in sample | Key for new and rotated records |
| keys.KEY_ID | unset | Path to a 32-byte key, absolute or relative to the working directory |
| memoryKiB | 65536 | Argon2 memory, allowed 19456–262144 KiB |
| iterations | 3 | Argon2 passes, allowed 2–10 |
| parallelism | 1 | Argon2 lanes, allowed 1–16 |
| scrambledKeypad | true | Unbiased browser digit shuffle; false uses ordered buttons |

One Argon2 worker processes the configured lanes. Verification and credential writes
are serialized per identity manager, bounding concurrent KDF memory use and preventing
reset/rotation races. This may limit throughput; size deployment capacity accordingly.

## Rotating the server key

1. Keep the existing `v1` key file unchanged and backed up.
2. Add a different file path for `v2`, retaining the `v1` mapping, and select `v2`:

   ```text
   PIN
   {
       activeKeyId v2
       memoryKiB 65536
       iterations 3
       parallelism 1
       scrambledKeypad true
       keys
       {
           v1 etc/ufastauthd3/secrets/pin-v1.key
           v2 etc/ufastauthd3/secrets/pin-v2.key
       }
   }
   ```

3. Restart the daemon. It creates the new active key file if absent, using the
   protected, atomic initialization described above. Existing files are never
   overwritten. New PIN credentials use `v2` immediately.
4. Existing credentials continue to verify with their recorded key ID. After a
   successful verification, `needsRehash` is true for a `v1` record and the daemon
   rewrites that credential once using `v2`, a fresh salt and the current Argon2
   parameters. The PIN value, expiry, must-change flag and lock state are preserved.
   Subsequent authentications do not rehash unless the key ID or Argon2 costs change.
5. Keep `v1` until no credential references it. Accounts that never authenticate
   still require their original key; there is no bulk rehash without knowing their
   PINs. Marking a credential as must-change alone does not migrate its stored hash.

For a read-only inventory of normal and Emergency Lock PIN records, run this query against the configured IAM SQLite file:

```sql
WITH pinRecords AS (
    SELECT f_AuthSlotId, hash FROM accountCredentials
    UNION ALL
    SELECT f_AuthSlotId, hash FROM accountDuressCredentials
)
SELECT json_extract(c.hash, '$.key') AS keyId, COUNT(*) AS credentials
FROM pinRecords AS c
JOIN authenticationSlots AS s ON s.slotId = c.f_AuthSlotId
WHERE s.function = 6 AND json_valid(c.hash)
GROUP BY json_extract(c.hash, '$.key');
```

Only remove the old key mapping and retire its file after all corresponding records
have migrated or the affected credentials have been replaced or revoked. Keep old
keys with backups that still contain old records. Unsupported or malformed records
reject authentication and need separate investigation rather than being treated as
migrated by this inventory.

With multiple daemon instances sharing credentials, provision identical `v1` and
`v2` key files on every instance before selecting `v2`. Do not independently generate
a different `v2` key on each host. The repository ignores `secrets/pin-*.key`, including
future versions, while retaining the directory placeholder.

Changing slot length limits also constrains existing PINs; plan resets before tightening.

## Browser and API handling

Activation and PIN changes collect the new PIN twice using the keypad. No activation
or replacement request is sent before both entries match. A mismatch discards both
entries. Changing an active PIN first verifies the current PIN with a keypad through
the existing challenge-token operation; the current PIN is never copied into a hidden
input. Mandatory PIN changes during login use the same two-entry confirmation.
Deleting a PIN credential verifies its current PIN with the same keypad design through
the existing credential-removal endpoint. Password and OTP deletion retain their fields.
Closing the modal, cancelling, timing out or leaving the page clears pending entries.
An API failure starts a fresh entry-and-confirmation flow.
Expired entry keeps a cancellation button; in the login portal, "Start again" clears
the authentication session and reloads login so an expired signed token is not reused.
Skippable PIN expiration offers "Skip PIN change" using the existing signed continuation;
mandatory replacements never show that action. Registration refuses to transmit a PIN
over HTTP. Embedded login and user-portal verification and removal also enforce HTTPS
on the server before verifying credentials or changing retry counters.

The browser uses rejection sampling plus Fisher-Yates with `crypto.getRandomValues`.
The layout stays fixed during entry, changes on each challenge/failure, and input is
cleared on submission, cancellation, page exit and a 60-second local expiry.
The deadline is also checked on window focus and each input action, so a delayed
background-tab timer cannot extend entry or confirmation. Disposed pads ignore queued
actions and repeated cleanup, even when a new pad reuses their container.
Physical digits, Backspace and Escape work alongside tab navigation and native button
activation. PINs use JSON request bodies on the existing authorization endpoint and
retain the framework's signed transient state, policy checks and session protections.
The legacy credential-management JSON field named `hash` carries the raw PIN only
in transit over HTTPS; the server converts it into a UUID-bound record before any
write. Clients must never send a precomputed PIN record. Neither browser persistence,
URLs nor application logging receive PIN material. JavaScript strings and framework
JSON request buffers cannot reliably be erased; owned C++ transient PIN, HMAC and
key buffers are cleansed on scope exit wherever possible.

Build with `UFASTAUTHD3_BUILD_TESTS=ON` and run CTest. PIN tests cover real SQLite
automatic key creation, concurrent initialization, unsafe-file rejection, stable keys
across initialization, and credential lifecycle across multiple PIN slots on one account, independent slot expiry,
existing credential-management operations, malformed rows, UUID binding, leading zeros, salts, unavailable
and wrong keys, rotation, existing counters/locks, concurrent authentication/reset,
public-data redaction, schema reinitialization and unbiased keypad permutations.
