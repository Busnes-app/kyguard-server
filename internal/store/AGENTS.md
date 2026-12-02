# Storage Layer

## Purpose
Provides the unified Database Abstraction Layer (DAL) supporting pluggable backends (SQLite zero-CGO default and PostgreSQL enterprise) with automated dialect-aware migrations.

## Ownership
Owns data models, store interfaces (`UserStore`, `SessionStore`, `GroupStore`, `AuditStore`, `SettingsStore`), dialect translations, and schema migrations.

## Local Contracts
- Restore hold (spec §3.7, §9.4 rule 3). Migration 303 adds `accounts.reconcile_pending`.
  `HoldRestoredAccounts` consumes `RestoreHoldSetting` and holds every managed account in a broker pool in one
  transaction. `Reserve` and `ReserveEnrollment` refuse a new allocation on a held account
  (`ErrReconcilePending`), and so does `PutTx`. Only `Reconciled` lifts the hold, after
  policy activation and raising the version counter. In the same transaction it closes any
  non-closed lease other than the one the broker lists as `closed_by_reconcile` and audits
  it (`lease.closed_by_reconcile`). `PutHistory` stores a reconciled envelope without a lock
  and raises the counter to its version. A new abort receipt in `Complete` deletes the
  rotation lock reserved at its envelope's version, so a restored lock that a later
  enrollment superseded does not outlive reconciliation; enrollment locks are left to
  `LockDelete` and `LockRestore`.
- `Guard().BrowserKey` scopes encrypted user bundles to the user, issuer and subject.
  Migration 302 adds `browser_keys` to the snapshot and migration inventory.
  Creation is atomic with its audit record and only exact retries can reuse the row.
- The audit chain (spec §9.3, `auditchain.go`): `appendAudit` is the only writer of `audit_records`, always inside the caller's transaction. It serializes (PostgreSQL `pg_advisory_xact_lock(4, hashtext('kyguard:auditchain'))`; SQLite `_txlock=immediate`, added to every DSN in `openSQLite`), reads `audit_chain_head` (absent = genesis, and then `audit_records` must be empty), resumes from the head record and inserts record and head together. Fields, in order: action, user_id, resource, details, ip_address, created_at (UTC, microseconds), rendered through `logging.AuditFields`; the stored columns are the rendered values, so what is stored is what was hashed. `VerifyAuditChain` checks the log against the head (zero anchor when empty). The key is `config.DatabaseConfig.AuditKey` (HKDF of the encryption key, label `kyguard:auditchain`); without it every audit write fails.
- A database-only change and its audit record share one transaction: pass the record as `Session.Audit`, the `audit` parameter of the MFA and reason writes, or `store.WithAudit(ctx, r)` for user writes (`CreateUser`, profile and role updates, `LinkSSOIdentity`).
- `SettingsStore.UpdateSettings` commits related upserts and deletes in one transaction;
  any failure rolls everything back. Recovery pairing uses it for the URL and sealed token.
  `GetAllSettings` returns one statement's snapshot and propagates scan and row errors.
- `Coordination` persists PostgreSQL security windows and spent CAPTCHA salts using database
  time. Refunds match the admitting window's expiry; failures deny admission.
- `WithLock` uses PostgreSQL session advisory key space 3, scoped to current schema and job;
  probe failures cancel work within about two seconds; this does not fence stale writes.
  `SettingsStore.SetSettingIfAbsent` atomically retains the first value and returns it; the
  recovery adapter uses it for write-once key ID and topology rows. The physical connection
  is discarded on exit. SQLite uses
  persistent OS file locks next to its database. Session pooling is required for PostgreSQL.
- PostgreSQL schema migration and username-index creation run under one lock. Pools need
  at least `config.MinPostgresOpenConns` (4): worker lock, backup-run lock, the snapshot
  transaction and one for queries and readiness (`TestSnapshotLeavesAConnectionAtThePoolFloor`).
- `Store.SnapshotToSQLite` (PostgreSQL only) reads every `migrationTables` table in one
  `REPEATABLE READ READ ONLY` transaction on one pooled connection, writes a fresh SQLite file
  opened with `Open` (current scaffold schema), verifies per-table counts and row digests
  against that transaction, then integrity and foreign keys, and leaves one self-contained
  file. An unknown table/column, a missing table or a non-current migration history is
  `ErrSnapshotSchema`; nothing partial is produced. It shares `copyTable`/`tableDigest`/
  `migrationValues` with `MigrateToPostgres`; `migrationTables` is the single ordered list for
  both directions.
- `MigrateToPostgres` validates original migration history before upgrading a private snapshot,
  preflights destination rows before any DDL, refuses unknown source/target schemas and
  populated targets, copies all scaffold tables in one transaction, verifies counts/content,
  and advances the audit sequence. Check-only rolls back rows. Original SQLite stays untouched.
- `CompletePasswordChange` atomically compares the old password, updates a local account, clears any replacement flag, deletes sessions and records `auth.password_changed`. Session issuance locks the same user row against the verified hash.
- `UpdateUserProfile` writes only username, email, display name, role and status; SCIM profile updates use it so a stale read cannot restore a replaced password hash or undo an SSO link. `LinkSSOIdentity` is the only provider change (a compare-and-swap on the expected provider and subject, `ErrConflict` otherwise); KyIdentity adoption uses it. `TakeOverForSCIM` is the only way `scim_managed` changes after creation: `UpdateUserProfile` that also sets it in the same statement, only on an unmanaged `kysignon` row with the expected subject (SCIM taking over a KyIdentity account, all or nothing). `UpdateUserRole` writes the role alone (the KyIdentity sign-in), with the same compare-and-swap and same-transaction session revocation, so it never writes back a profile it read. `UpdateSCIMProfile` is the only subject change: `UpdateUserProfile` that also compares the subject read and, while the row is still `scim`, writes the new subject (SCIM `externalId` before adoption) in the same statement. It is a compare-and-swap on the role and status the caller read (`ErrConflict` otherwise) and deletes the user's sessions in the same transaction when either changes. `UpdateUser` writes every column it knows.
- Usernames are unique regardless of letter case: `CreateUser`, `UpdateUser` and `UpdateUserProfile` refuse a case variant of another account's name (`ErrAlreadyExists`), checked inside the write's transaction (SQLite has one connection; PostgreSQL takes `pg_advisory_xact_lock(2, hashtext(LOWER(name)))`). An account keeping its own name (by the database's `LOWER`, never Go's folding) passes, so a pre-existing pair stays updatable. `migrations.EnsureUsernameIndex` runs at every open and builds the unique `LOWER(username)` index only when no such duplicates exist; otherwise it returns each clash, `newSQLStore` logs it, and nothing is renamed.
- `users.scim_managed` (migration 9) marks accounts SCIM created; `ListSCIMUsers` lists only those. Migration 10's `sso_directory_events` table is retained for upgrade compatibility but unused after the KyIdentity webhook retirement; no stored data is dropped. Username checks on PostgreSQL use advisory lock key space 2.
- Local MFA is retired: `totp_secret_enc`, `totp_enabled`, `totp_last_counter`, `recovery_codes_hash` and the `mfa_challenges` table keep their data, but `userColumns` and every write leave them out. Do not drop them in a migration without an owner decision.
- Migration 5 rebuilds `device_pairings` without the six-digit code column and with `authenticated_at`; pending pairings (90 s) are dropped on upgrade.
- Migration 7 deletes SSO sessions without a `sid` (pre-migration-6 sessions no logout can reach) and every SSO user's device pairing, then adds `device_pairings.sso_sid`; local sessions and pairings, and SSO sessions with a `sid`, stay (`TestMigration7DropsUnreachableSSOSessions`).
- Migration 8 drops `device_pairings`: QR device pairing was removed because no client used it.
- Migration 6 adds `sessions.sso_sid`, `sso_logouts` (by `sid`) and `sso_subject_logouts` (by provider and subject, with a `cutoff`; it never moves back). `EndSSOSession` and `EndSSOSubject` commit their fence before deleting sessions, and `CreateSession` checks both fences only after its insert commits, so under read committed a logout racing a login always ends it; a fenced create deletes its row and returns `ErrSSOSessionEnded`. The subject fence matches sessions by `created_at`, so it relies on SSO sessions being dated by the ID token's `iat`. Expired fences are pruned on the next call that writes one.
- `store.Open(ctx, cfg)` initializes and auto-migrates the configured database backend.
- `SQLitePath` owns path/file-URI decoding for opening, locks and backup checks; encoded
  and plain names of one file must have the same lock identity.
- SQLite runs in WAL mode with foreign keys enabled. `openSQLite` takes a path or a `file:` URI (the same parse as `internal/backup`) and refuses a server URL (`scheme://`) without echoing it, so a PostgreSQL DSN under the sqlite driver never becomes a stray file.
- PostgreSQL queries are rebound dynamically from standard positional parameters.

- `Guard()` (`guard.go`) holds KyGuard's trust and broker tables (migration 100 in
  `migrations/kyguard_broker.go`; broker migrations take versions from 100): the bundle
  (one row, never replaced), the append-only verification sequence `trust_manifests`
  (`seq` must be max+1), pools, brokers, hashed pairing tokens and `operation_intents`.
  Migration 304 adds a pending flag to verified policy history. Activating the latest policy
  requires its stored descriptor and the same lease fence as a live policy change. Every trust write audits inside
  its own transaction through `auditTx`, the one place the chained append replaces.
  `ClaimPairing` consumes a token by compare-and-swap on `consumed_at IS NULL` and expiry.

- `Vault()` (`vault.go`, migration 101) holds assets, the minimal `accounts` columns the
  broker stack needs, target descriptors, envelopes, receipts, `rotation_locks` and
  `rotation_runs`. Callers verify signed objects first; the store keeps their exact bytes.
  `Reserve` allocates `max(highest allocated, broker-reported) + 1` under the one lock per
  account (a retry by the same operation gets the same version). Receipt append is a
  compare-and-swap on `(seq = head + 1, prev = head hash)`; a byte-identical re-append is a
  no-op. `Complete` appends, moves the current envelope and deletes the lock by
  `operation_id` in one transaction.
  `ChainsAfter` (a version range with a limit), `OpenChains` and `Chain` read only the
  envelopes asked for, then their receipts by envelope ID; `Chains` reads a whole history
  and is for tests.
- Enrollment (migration 102): `ReserveEnrollment` moves the lock to the enrollment
  operation (allowed with no lock or a quarantined account) and keeps the holder it
  displaced; a reservation still `reserved` after 15 minutes is restored by
  `ExpireEnrollments` (and lazily, in its own transaction, before any reserve or accept)
  through one conditional delete (`state = 'reserved'` and past expiry), so an acceptance
  that commits first keeps the lock (`TestExpiryNeverReleasesAnAcceptanceItRaces`);
  `accepted` never expires; `Complete(..., LockRestore)` reinstates the displaced holder.
- Checkout (migration 103): `checkout_leases` mirrors broker leases with a partial unique
  index allowing one non-closed lease per account; a closed lease never reopens.
  `access_transactions` doubles as the CLI's relay mailbox (challenge, purpose, delivery
  wrap, result). Inserting an active lease clears any earlier refusal for that checkout
  in the same transaction. Repeated lease mirrors preserve later mailbox outcomes.

- `Inventory()` (`inventory.go`, migration 300; reporting migrations take versions from 300)
  holds the account inventory columns (`owner_user_id`, status, asset name, broker-reported
  minimum age), uploaded descriptors and `attribute_definitions`/`attribute_values`. Each
  write audits through `auditTx` in its own transaction. `SetValue` refuses a writer whose
  source differs from the definition's (`ErrInvalid`), an enum value outside the list and
  an unknown entity; `UpdateDefinition` refuses removing an enum value in use
  (`ErrConflict`). Both tables are in `migrationTables`; the migration seeds nothing.
  `ReportFacts`, `RecentRuns` and `RecentLeases` are the reporting reads.
- `User.SCIMAttributes` (never stored on the row): `CreateUser` and every `updateProfile`
  writer apply those synced user attributes through `applySCIMAttributes` inside their own
  transaction, creating a missing `scim` definition there too; a key an admin defined rolls
  the whole write back (`ErrInvalid`), definitions included.
- `Drafts()` (`drafts.go`, migration 301): one `policy_drafts` row per account (canonical
  object, digest, epoch). `SetDraftObject` is a compare-and-swap on the whole stored
  object (the digest leaves signatures out).

## Verification
- `go test -v ./internal/store/...`

## Child DOX Index
None.
