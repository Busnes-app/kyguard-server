# Release notes

[Overview](README.md) · [Restore and image verification](docs/RESTORE.md) · [Design spec](docs/SPEC.md)

## Reading a release

KyGuard distributes rolling containers identified by their full source commit, not SemVer
tags. For a published `:<commit>` image, read **Current source** in this file at that exact
commit: `https://github.com/Busnes-app/kyguard-server/blob/<commit>/CHANGELOG.md#current-source`.
History before the KyGuard import is `ky-server-base` at `fed0fb3` and its own `CHANGELOG.md`.

## Current source

### Changes

- Fix a flaky `TestRestoreThenRotate` on loaded CI runners: the test took its Control Plane snapshot inside the 2 s intent-acknowledgement window, so a slow PostgreSQL-to-SQLite copy aborted the rotation or closed the channel. It now snapshots at the broker's `intent` hook, before the timed call.

### Upgrade impact

- No server, broker, database, key or configuration change. If upgrading from before `847ed29`, follow the distroless image and `healthcheck` migration notes in the archived summary below.

## 2630e729fa0fb7a9680d7234818adeebcf46916e

### Changes

- Retain the CI `tested-image` artifact for 7 days instead of 1 day so `publish` and `replicas` reruns more than 24 hours after `docker` can still download the tested image.
- Cut CI runtime without reducing coverage: drop redundant `-race` instrumentation from the `GODEBUG=fips140=on` strong-key passes (keeping `-race` on the default SQLite and PostgreSQL passes), scope the PostgreSQL job to packages whose tests depend on `internal/testdb`, parallelize isolated `internal/broker` tests, drop idle admin connections in `internal/testdb`, and reuse the constant test break-glass Argon2id hash in `internal/api` test setup.

### Upgrade impact

- No server, broker, database, key or configuration change. If upgrading from before `847ed29`, follow the distroless image and `healthcheck` migration notes in the archived summary below.

## 847ed291e9914386ddd13c5378c91c287662fd57

### Changes

- The image is distroless (`gcr.io/distroless/static-debian12`, pinned by digest) instead of
  Alpine: CA certificates and time zones, no shell, `apk`, `wget` or `sha256sum`. Builders
  cross-compile, so an arm64 image needs no emulation.
- `kyguard-server healthcheck [path]` asks the server on loopback `KY_PORT` (default `/readyz`)
  and exits non-zero unless it answers 200. It is the image's `HEALTHCHECK` and the
  health check in `docker-compose.yml`.
- This source also includes the already-shipped Lucide `1.84.0` runtime and frontend tool updates, rebuilt web bundle, SQLite `v1.63.0`, and CodeQL action pins. See the archived main releases below.

### Upgrade impact

- A Compose file with the old `wget` health check marks the new container unhealthy. Change it
  to `["CMD", "/app/kyguard-server", "healthcheck"]` as in `docker-compose.yml`, together with
  the image and never before it: an older image refuses the unknown `healthcheck` command.
- `docker exec … sh` (and any other shell tool in the container) no longer works; CLI
  subcommands (`docker exec <container> /app/kyguard-server …`) work as before.
- The container still runs as root (0:0). Paths, volumes, ports, environment and the
  entrypoint are unchanged, and existing data volumes open as before.
- The earlier broker upgrade and database rollback guidance still applies; see the archived source notes below.

## cc1c4985333c5f6d16d49469c991823bf34e81d3

### Changes

- Refresh lucide-react from `1.77.0` to `1.84.0` and rebuild the embedded frontend from the updated lockfile.

- Build with the merged frontend tool updates, including Vite `8.4.0` and Vitest `5.1.2`.

- Retain the merged CodeQL `v4.39.5` action pins, with workflow permissions and triggers unchanged.

- Retain the merged SQLite `v1.63.0` update and its exact upstream-required libc `v1.80.1` runtime pairing.

### Upgrade impact

- No database, account, key or configuration migration. Existing rollout and broker upgrade requirements remain in the archived source summary below.

## 77e150896bf160fb45da7e0c3ced6421501ab990

### Changes

- Refresh frontend build tools (Vite, Vitest and type packages) and rebuild the embedded frontend from the updated lockfile.

- Retain the merged CodeQL `v4.39.5` action pins, with workflow permissions and triggers unchanged.

- Retain the merged SQLite `v1.63.0` update and its exact upstream-required libc `v1.80.1` runtime pairing.

### Upgrade impact

- No database, account, key or configuration migration. Existing rollout and broker upgrade requirements remain in the archived source summary below.

## af1763d6abafdd1d52a9c7a1738d3d9db9252a2f

### Changes

- Refresh SQLite from `v1.62.0` to `v1.63.0`, retaining its upstream-required libc `v1.80.1` and coupled runtime dependencies.

- Retain the merged CodeQL `v4.39.5` action pins, with workflow permissions and triggers unchanged.

### Upgrade impact

- No database, account, key or configuration migration. Existing rollout and broker upgrade requirements remain in the archived source summary below.

## fd8f3601590771798d59ee6e321b9f1a072b868a

### Changes

- Refresh the pinned CodeQL actions from `v4.39.4` to `v4.39.5`; workflow permissions and triggers are unchanged.

### Upgrade impact

- No database, account, key or configuration migration. Existing rollout and broker upgrade requirements remain in the archived source summary below.

## 6488aa36a8e6bd2f70e41688c7284ce331cd6f44

### Changes

- After a restore, a checkout lease that the backup holds open but whose cleanup rotation
  finished later is closed as `closed_by_reconcile` and audited when its broker reconnects.
  The account can then be checked out again.

### Upgrade impact

- No migration or configuration change. Upgrade brokers with the server: an older broker
  does not report its open lease, so reconciling with it closes that lease on the server
  while the broker still enforces it. If upgrading from before `5d14ce8`, follow the
  broker upgrade and database rollback guidance below.

## 9cbd2c50cba0f2c981512ccb05fd96776f1d28ac

### Changes

- The design spec plans a Resource Broker API for custom brokers (Phase 1B) and a
  per-host broker that reports and rotates local accounts (Phase 2). See
  [Design spec](docs/SPEC.md) §4.7, D.11 and D.12.

### Upgrade impact

- The spec update changes no server or broker behavior and requires no operator action.
  If upgrading from before `5d14ce8`, follow the broker upgrade and database rollback guidance below.

## 6b7e07ca44b036e1c23ce88efe76b5fb39d366f9

### Changes

- Make the required merge-queue check wait for every CI test job, including PostgreSQL.

### Upgrade impact

- This CI-only change requires no operator action, configuration change, or migration.
  If upgrading from before `5d14ce8`, follow the broker upgrade and database rollback guidance below.

## 012c69bfc28cd8d35d8c9472c5b6cff5d67fe52b

### Changes

- Keep login throttling effective for recently active clients when the SQLite rate limiter is full.

### Upgrade impact

- The limiter fix needs no configuration change or migration. If upgrading from before
  `5d14ce8`, also follow the broker upgrade and database rollback guidance below.

## 5d14ce8a35d436b9c5509ed6105548f09b8bb100

### Changes

- Recover signed policies and credential history across Custodian key changes, regardless of
  which broker pool reconnects first. Each account stays held until its broker restores the
  policy's target descriptor and reconciles its receipts.

### Upgrade impact

- The server adds a policy activation flag to the trust manifest table on startup. Upgrade
  brokers with the server so they retry policies staged during recovery. For rollback, restore
  the pre-upgrade database rather than running an older server on the migrated one.

## b30479746f7600e7a62ae1195cf4312b6994a98b

### Changes

- Update the shared web styles and theme assets to ky-ui 0.13.0 and rebuild the embedded frontend.

- Run CI for GitHub merge-queue candidates, including SQLite builds and tests.

### Upgrade impact

- Existing installations need no configuration changes or data migration.

## b50bd877014de4f64c742dd1162dd448aaff4935

### Changes

- Recovery key pinning, KyRecovery pairing, and production backup exports and
  deposits require the exact key and topology authorized by the signed
  bootstrap bundle.
- After a restore, every managed account is held until its broker reconnects. The broker
  uploads the policies and receipt chains the capsule is missing; the Control
  Plane takes only what verifies and never reuses a secret version.

### Upgrade impact

- Import the verified bootstrap bundle before configuring backups. Existing
  matching pins work as-is. Backups with a missing bundle or a different key
  or share topology stop before sealing. The disposable restore drill still runs.
  See [Backups and disaster recovery](docs/DISASTER-RECOVERY.md).
- Upgrade brokers with the server: an older broker never reconciles, so after a
  restore its accounts stay held. A broker paired after the capsule was taken is
  refused; pair a replacement. See [Restoring](docs/RESTORE.md).

## ce725260cac75dad271a448ac1de1133a14a739b

### Changes

- Added a browser vault for SSO users. KyGuard stores encrypted user bundles and public
  enrollment drafts. The browser creates and unlocks keys, seals managed credentials,
  and signs requests for checkout, approvals and check-in. The vault receives the
  signed broker-pool history needed to verify credentials sealed under earlier policies.
  Unlock picks up newly approved enrollments, and the vault recovers a saved key if
  the upload response is lost. After Custodian rotation, the browser refuses
  unfamiliar manifests signed by a retired set. The vault worker accepts only
  browser-dispatched messages on its dedicated channel.
- Added the KyIdentity X-Wing app-subkey handoff as a browser unlock method. Passphrase
  unlock is also available when creating a key. Custodian signing remains offline.
- Added a separate static browser build and an HTTPS edge example so the Control Plane
  can serve the API without controlling the browser code that handles private keys.

### Upgrade impact

- Migration 302 adds an empty encrypted browser-key table on SQLite and PostgreSQL.
  Enable browser vault explicitly after deploying its trusted assets and bootstrap
  fingerprint. The vault requires `KY_CAPTCHA_PROVIDER=pow` (the default) or
  `none`. KyIdentity users also need the registered callback and organization ID.
  Enabling the feature on existing replicas changes the shared configuration fingerprint.
  See [Browser vault](docs/BROWSER-VAULT.md).

## eb6899b6722975e13ac8a39343eaa305f1fa1512

### Security

- Internal broker CA, listener leaf, and broker client mTLS credentials now default to
  NIST FIPS 204 `ML-DSA-65` (RFC 9881) certificates while preserving zero-downtime
  compatibility with existing Ed25519 broker CAs, pre-upgrade Ed25519 broker certificates,
  and legacy Ed25519 pairing CSRs.
- OIDC relying-party verification now supports RFC 9964 `ML-DSA-65` (`kty:"AKP"`) ID tokens
  and back-channel logout tokens alongside classical RSA, ECDSA, and EdDSA algorithms via
  Go 1.27, `go-jose/v4 v4.1.9`, `ky-primitives v0.12.0`, and a context-aware singleflight
  `remoteJWKSKeySet` over `strongJWKSTransport` (zero breaking changes for RS256 issuers).
- The SSH connector offers only `mlkem768x25519-sha256`, curve25519 and NIST ECDH key exchanges
  and refuses a target that offers only SHA-1 (`diffie-hellman-group14-sha1`) or other finite-field
  Diffie-Hellman exchanges (DECISIONS 80). Targets need OpenSSH 5.7 or later.
- The broker listener and broker client use `ky-primitives/pqtls.HybridOnly` (`v0.11.0`) for
  the hybrid `X25519MLKEM768` TLS group; a peer offering classical X25519 alone is refused
  (DECISIONS 81). Outbound LDAPS and OIDC HTTPS paths are verified with `pqtls.RequireHybrid`
  normally and under `GODEBUG=fips140=on`, LDAPS logs the negotiated TLS version and key
  exchange group on connect without credentials, and CI (`scripts/check-pqc-tls.sh`) refuses
  non-test `CurvePreferences` and `tlsmlkem` overrides.

### Changes

- Reporting screens prevent overlapping draft saves and deletes, attribute definition
  changes, and duplicate inventory writes. A status change refreshes account details and
  inventory views when it commits. Account details preserve unsaved text through temporary
  refresh errors and save each enum or owner change before accepting another.
- Documentation cleanup: clarified `README.md` quick-start and documentation index, added breadcrumbs to retained guides, and removed leftover base-scaffold UI verification logs, captures, and interop spike notes.
- The web shell asks for a fresh authenticator code when a privileged action is refused because
  its step-up window passed (`stepup_stale`), then sends the action again.
  If the shell goes away while the refusal is being read, the action gets the refusal back.
  Tab and Shift+Tab wrap inside the code prompt, so keyboard focus cannot leave it.
- `kyguard-cli login`, server side (spec §7.6): an SSO login started with `cli_port` and an S256
  `cli_challenge` ends with a 60-second one-time code sent to `http://127.0.0.1:<port>/cb`;
  `POST /api/auth/cli/exchange` trades code and verifier for a pending bearer session, and
  step-up over bearer returns the active token. Migration 17 (`cli_login_codes`).
- Restore contract (spec §9.4): capsules carry the internal broker CA (`data/broker-ca.key`,
  `data/broker-ca.crt`) when present, and refuse to seal half of it; `restore` also deletes CLI
  login codes and unconsumed broker pairing tokens. The recovery-manifest seal gate is not in this
  release.
- Durable intents for external effects (spec §9.3): a KyRecovery pairing claim, a recovery-key
  pin and a deposit each commit an `operation_intents` row before they start (migration 200 rebuilds the broker
  stack's table with an `outcome` column, the `failed` state and the `recovery_pairing` kind); the
  audit record is the completion append, so a failed audit write now answers 500 instead of
  being logged. Startup settles what a stopped process left (`outcome_unknown`), and a later
  deposit supersedes it. The exempt-network list commits with its audit record; a capsule
  export sends nothing without its record.
- Chained audit log (spec §9.3): every audit record carries `seq`, `prev_hash` and an HMAC
  `hash` under a key derived from `data/encryption.key`, with the anchor in `audit_chain_head`
  (migration 15). One writer appends inside the caller's transaction, so a failed audit write
  rolls the change back; SQLite transactions now begin immediate. No audit result is
  discarded any more. Records from before the chain are chained when the store opens, and
  verification rejects a stored field that differs from its hashed form.
- Route registry (spec §7.5): every main-mux route is registered with a class through one
  function, and a test fails on any route outside it. Backup, broker-pool and pairing-token actions need a step-up within five
  minutes (a code at `/api/auth/stepup/totp` refreshes it). Administrators can reset an SSO
  user's factor with a fresh code of their own (`DELETE /api/admin/users/{id}/factor`).
- TOTP step-up after every SSO sign-in (spec §7.3): the callback issues a five-minute pending
  session limited to `/api/auth/me`, logout and `/api/auth/stepup/*`; a TOTP code exchanges it
  for a new 12-hour active session bound to the same login. First-factor enrollment
  (`/api/auth/stepup/enroll`, `/enroll/confirm`) needs an ID token that asserted MFA. The web
  shell shows a step-up screen. Migration 14 (`kyguard_pending_sessions`).
- SSO identity is `(issuer, subject)` (spec §7.2): `users.sso_issuer` with a unique index,
  sessions record their issuer, and both back-channel logout fences are keyed by issuer.
  SCIM accounts take `KY_SCIM_ISSUER` (default `KY_KYSIGNON_ISSUER`).
- Generic OIDC sign-in at `/api/sso/oidc/login` and `/callback`. Both providers send
  `max_age=0` (and `acr_values` for an MFA acr set, `KY_OIDC_MFA_ACRS` for OIDC) and refuse an
  ID token whose `auth_time` is missing or older than 120 seconds.
- The role comes only from the per-app `roles` claim at every sign-in; the IdP-wide `role`
  fallback is gone. SCIM never grants admin; `KY_SCIM_ALLOW_ADMIN` is removed.
- Break-glass accounts (spec §7.4): `kyguard-server break-glass create -username NAME` makes a
  local administrator with a generated password and TOTP secret, printed once; at most five
  exist. `break-glass reset-totp` replaces a secret and ends the account's sessions.
- `POST /api/auth/login` accepts only break-glass accounts, and only with `totp_code` in the
  same request; an SSO account gets 403 even with a correct password. The code is checked only
  after the password, is single-use, and fails past 10 failed codes per user per 15 minutes.
  Every attempt is a critical audit record.
- A break-glass session lasts 30 minutes without sliding and must record a reason
  (`POST /api/auth/break-glass/reason`) before any administrator route; the web shell shows a
  persistent banner and asks for it. Password changes need a TOTP code; passwords need 16
  characters.
- Removed the bootstrap admin (`KY_ADMIN_PASSWORD`) and `init-admin`. An unknown subcommand
  now exits 1 instead of starting the server.
- Renamed the product to KyGuard: the binary, image and container are `kyguard-server`, the
  default `KY_APP_NAME` (KyRecovery service label) is `KyGuard`, and CI runs on `main`.
- Removed the SAML 2.0 service-provider helper, its `/saml/metadata` route (now 404) and the
  `KY_SAML_ENTITY_ID` and `KY_SAML_METADATA_URL` settings (spec §7.2).
- Removed the base's product-scaffolding script (`scripts/ky-init.sh`); KyGuard is a product.
- Schema migration 12 (`kyguard_local_factors`): `users.account_type`, `sessions.stage`,
  `stepup_at`, `break_glass_reason`, and the `mfa_factors` and `totp_attempts` tables, both
  carried by `migrate-postgres` and PostgreSQL snapshots. Migration 13 (`kyguard_sso_issuer`)
  adds the issuer columns and replaces the fence tables.
- The README's OpenSSF Best Practices badge now shows KyGuard's own project (17119), not the
  one inherited from `ky-server-base`.
- KyGuard `internal/pqcrypto` wire format (spec §3.1): strict RFC 8785 JCS, decimal-string
  counters capped at 2^63-1, unpadded base64url, the domain digest `D(obj)`, ML-DSA-65 +
  Ed25519 hybrid signatures, `sig_key_id`/`enc_key_id`, the payload and DEK-wrap AADs, the
  X-Wing HPKE DEK wrap, the AES-256-GCM payload and `opid`, with committed golden vectors.
- KyGuard trust root and manifests (spec §3.2, §3.3, §3.7): the bootstrap bundle and its
  fingerprint, the five Custodian-signed manifests with M-of-N and the per-`(type, scope.id)`
  epoch and fork rules, and the target descriptor, as a verifier library with golden vectors.
- KyGuard transactions, envelopes and receipts (spec §3.4, §3.5, §3.7): access transactions
  with all four actions, approvals and possession proofs; secret envelopes with the signer,
  recipient and escrow rules; receipt chains with compare-and-swap, the current-envelope rule
  and the chain-extension check, with golden vectors.
- `kyguard-cli` (spec §3.2): `init` runs the offline ceremony (custodian key files, the
  epoch-1 manifests and the bootstrap bundle, with a 1-of-1 warning), `trust` pins the
  fingerprint, `import` records verified manifests and refuses rollback and forks,
  `enroll` creates a user's keys and a self-signed key enrollment draft, and `sign` shows
  a draft decoded (principals resolved, target descriptor recomputed, Control Plane labels
  marked unverified) before applying a Custodian signature. Commands that read or write
  the trust state run one at a time; `sign` checks the whole draft before releasing a
  signature and remembers what it signed; `enroll` creates the key file and its draft
  together or not at all.
- Broker listener and pairing (spec §4.1): `kyguard-server init` creates the internal broker
  CA and `import-bundle` installs the bootstrap bundle after checking its fingerprint.
  Admins create broker pools and one-time, 10-minute pairing tokens. A separate TLS 1.3
  listener on `KY_BROKER_LISTEN` pairs brokers and admits to its control channel only a
  broker that a Custodian-signed pool manifest lists as active with that certificate.
  `POST /api/manifests` admits Custodian-signed manifests on the Control Plane. Startup
  refuses a broker CA that paired brokers did not pin.
- `kyguard-broker` (spec §4.1): `pair` creates the broker's keys on the host (one 0600 key
  file), pairs it and prints the identity the Custodians check; `run` sets `RLIMIT_CORE=0`
  and holds the control channel. A hardened systemd unit is in `deploy/broker`.
- Control Plane vault storage and broker channel requests (spec §3.5, §4.3): one rotation
  lock per account and `secret_version` allocation that never goes below what the broker
  reports; envelopes, receipts (compare-and-swap) and rotation intents stored only after
  verification; completion moves the current envelope and releases the lock atomically,
  and re-sending a completed result changes nothing.
- Broker rotation state machine (spec §4.2, §4.3, §4.6): the journal keeps verified
  manifests, descriptors and a per-account copy of every chain; a rotation journals each
  durable state, sends the target write only after the Control Plane acknowledged the
  intent, and settles an unknown outcome only by one journaled `P_new` probe or quarantine.
  A restart never writes twice. A denied current credential stops after one attempt and
  quarantines. Sync refuses older or forked manifests and chains older than the broker's.
- Broker-local scheduler (spec §3.4, §4.4): the broker runs each account's signed schedule by
  its own clock, every minute and on nudges, and runs only the latest outstanding
  occurrence after the schedule floor; refused attempts wait for `next_attempt_at` and
  stop after three until a new policy epoch; a minimum password age above the interval
  runs nothing.
- Active Directory connector (spec §4.4): self-change over LDAPS against the descriptor's
  pinned CA and host name, baseline `pwdLastSet`/`msDS-KeyVersionNumber`, verification by
  a fresh bind, and minimum password age from the domain; tested in CI against Samba AD at
  `min-pwd-age=0` and at the default of one day.
- Linux SSH connector (spec §4.4): the descriptor's host key is checked before any
  authentication; `passwd` runs in a PTY and the new password is sent only after the
  broker's commit; unrecognized prompts and rejected passwords are refusals; tested in CI
  against OpenSSH with linux-pam `passwd`.
- Enrollment and re-enrollment (spec §3.4, §4.5): the Control Plane reserves a version and
  the account's lock for an `enroll` transaction (restoring a displaced stuck rotation
  after 15 minutes or on failure), checks and relays the CLI's signed candidate; the broker
  checks it again, binds exactly once only after the Control Plane accepted, and commits
  `vault_commit` with `abort` (`superseded_by_reenrollment`) on every unterminated envelope,
  which is the only way out of quarantine.
- Checkout and leases (spec §3.4, §3.6): `vault_checkout` with a single-use challenge and a
  possession proof opens a lease, verifies the credential once and wraps it to the
  requester's key only. Identical submissions reuse the outstanding challenge. An
  accepted retry stays pending until its wrap arrives.
  Check-in or expiry starts the lease's cleanup rotation, the only
  rotation path until it releases; scheduled rotations wait; `manual_rotation` runs a
  rotation or re-arms a pending cleanup. `cli.NewTransaction`, `Proof` and `OpenDelivery`
  are the CLI's half.
- Inventory and attributes (spec §8.2, §10): admins add assets and accounts, set an
  account's owner and status, upload target descriptors (strictly decoded, 1A slice only,
  bound to this deployment, account and asset) and define account and user attributes
  (`string` or `enum`); SCIM-sourced attributes are read-only.
- Traffic-light scorecard (spec §8.1, §8.3): every active account is Green (scheduled and
  released at least once), Yellow (sealed current envelope) or Red, with one health value
  beside it; `GET /api/reports/scorecard` serves the dashboard and, with `format=json|csv`,
  an audited download of the same rows. Non-admins see accounts they own or are listed on.
- SCIM syncs `title` and the Enterprise User extension's `department` and `manager`
  into read-only user attributes (spec §8.2); deleting a SCIM user leaves its accounts
  unowned.
- Policy drafts (spec §3.3, §10): admins draft an account's next policy; the Control
  Plane checks it as it would admit it, Custodians fetch it with its pinned target, sign
  it in `kyguard-cli` and post it back, and it is admitted only at quorum.
- Web screens (spec §10): one Accounts page with class, health, pool and attribute
  filters, the traffic light and one-click CSV/JSON export, plus Attributes, Policies and
  Jobs, and a traffic-light Overview with a 1-of-1 Custodian warning. Closing account
  details pauses edits and waits for saves, keeping the dialog open if a save fails.
  Account attribute edits and focus survive a detail refresh after saving. Inventory
  also works when no account or owner attribute values are present.
- The broker client's certificate pin is held in place by a test: `ClientTLS` must return a
  configuration carrying its `VerifyConnection` callback, and the callback must refuse a
  chain without the pinned CA, a certificate issued for client authentication, an empty
  hostname and an unusable pin.

### Upgrade impact

- No KyGuard install exists yet, so nothing migrates. The replica configuration fingerprint
  no longer covers the removed `KY_SAML_*` settings.
- New binary `kyguard-cli` (`go build ./cmd/cli`); `golang.org/x/term` is a new direct
  dependency and `golang.org/x/crypto` becomes direct (Argon2id).
- Migration 100 adds the broker tables (`bootstrap_bundles`, `trust_manifests`,
  `broker_pools`, `brokers`, `pairing_tokens`, `operation_intents`); no data migrates.
  New settings `KY_BROKER_LISTEN` (default `:8443`), `KY_BROKER_HOSTNAME` (unset: listener
  off) and `KY_MIN_BROKER_VERSION` are shared replica settings; `github.com/coder/websocket`
  is a new dependency.
- Migration 101 adds `assets`, `accounts`, `target_descriptors`, `secret_envelopes`,
  `envelope_receipts`, `rotation_locks` and `rotation_runs`; no data migrates.
- Migration 103 adds `checkout_leases` and the relay mailbox columns of
  `access_transactions`; no data migrates.
- Migration 102 adds enrollment columns to `rotation_locks` and `access_transactions`; no
  data migrates.
- `github.com/go-ldap/ldap/v3` is a new dependency (the AD connector); CI gains a
  `connectors` job that runs Docker targets.
- New binary `kyguard-broker` (`GOOS=linux go build ./cmd/broker`); `go.etcd.io/bbolt` is a
  new dependency (the broker journal).
- The module declares `go 1.27.0` (for `crypto/mldsa`); builds need Go 1.27, as the pinned
  `go1.27.4` toolchain already provides.
- Migration 300 adds `attribute_definitions` and `attribute_values`; no data migrates.
- Migration 301 adds `policy_drafts`; no data migrates.

## Maintaining notes

Before merging a change to `main`, replace Current source with its major changes and upgrade
impact. Include restart/rebuild requirements, schema/configuration or format migrations and
deprecated behaviour, and say explicitly when no migration is needed. Archive the previous
Current source summary under its known full commit after it has shipped.

`make notes-check` compares the current summary with `HEAD^`; for local review against the
target, run `python3 scripts/check-release-notes.py --base origin/main`. It checks presence
and freshness, not accuracy.
