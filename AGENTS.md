# KyGuard

KyGuard is a privileged access management platform built on `ky_server_base`. The normative
design is [docs/SPEC.md](docs/SPEC.md) (v2.4 council baseline with the owner’s SaaS browser-vault update).

- Scope: build only the spec's Phase 0 and Phase 1A sections. Later phases get a paragraph
  in the spec and nothing in code. Appendix D is non-normative: build nothing from it.
- The spec wins over the inherited base guides below. §7.1 reverses two base rules
  deliberately: KyGuard has local TOTP (break-glass login and step-up) and per-route step-up.
- Where the spec is silent or contradicts itself, take the most secure reading and record it
  in [docs/DECISIONS.md](docs/DECISIONS.md) with the section number.
- Crypto is stdlib only (`crypto/mldsa`, `crypto/ed25519`, `crypto/hpke`, `crypto/hkdf`,
  `crypto/sha256`) plus `ky-primitives`; no `circl`, no custom primitives (§3.1).
- Every security property in the spec's acceptance tests has a test that fails without the fix.


# DOX framework

- DOX is highly performant AGENTS.md hierarchy installed here
- Agent must follow DOX instructions across any edits

## Core Contract

- AGENTS.md files are binding work contracts for their subtrees
- Work products, source materials, instructions, records, assets, and durable docs must stay understandable from the nearest applicable AGENTS.md plus every parent AGENTS.md above it

## Read Before Editing

1. Read the root AGENTS.md
2. Identify every file or folder you expect to touch
3. Walk from the repository root to each target path
4. Read every AGENTS.md found along each route
5. If a parent AGENTS.md lists a child AGENTS.md whose scope contains the path, read that child and continue from there
6. Use the nearest AGENTS.md as the local contract and parent docs for repo-wide rules
7. If docs conflict, the closer doc controls local work details, but no child doc may weaken DOX

Do not rely on memory. Re-read the applicable DOX chain in the current session before editing.

## Update After Editing

Every meaningful change requires a DOX pass before the task is done.

Update the closest owning AGENTS.md when a change affects:

- purpose, scope, ownership, or responsibilities
- durable structure, contracts, workflows, or operating rules
- required inputs, outputs, permissions, constraints, side effects, or artifacts
- user preferences about behavior, communication, process, organization, or quality
- AGENTS.md creation, deletion, move, rename, or index contents

Update parent docs when parent-level structure, ownership, workflow, or child index changes. Update child docs when parent changes alter local rules. Remove stale or contradictory text immediately. Small edits that do not change behavior or contracts may leave docs unchanged, but the DOX pass still must happen.

## Hierarchy

- Root AGENTS.md is the DOX rail: project-wide instructions, global preferences, durable workflow rules, and the top-level Child DOX Index
- Child AGENTS.md files own domain-specific instructions and their own Child DOX Index
- Each parent explains what its direct children cover and what stays owned by the parent
- The closer a doc is to the work, the more specific and practical it must be

## Child Doc Shape

- Create a child AGENTS.md when a folder becomes a durable boundary with its own purpose, rules, responsibilities, workflow, materials, or quality standards
- Work Guidance must reflect the current standards of the project or user instructions; if there are no specific standards or instructions yet, leave it empty
- Verification must reflect an existing check; if no verification framework exists yet, leave it empty and update it when one exists

Default section order:
- Purpose
- Ownership
- Local Contracts
- Work Guidance
- Verification
- Child DOX Index

## Style

- Keep docs concise, current, and operational
- Document stable contracts, not diary entries
- Put broad rules in parent docs and concrete details in child docs
- Prefer direct bullets with explicit names
- Do not duplicate rules across many files unless each scope needs a local version
- Delete stale notes instead of explaining history
- Trim obvious statements, repeated rules, misplaced detail, and warnings for risks that no longer exist

## Closeout

1. Re-check changed paths against the DOX chain
2. Update nearest owning docs and any affected parents or children
3. Refresh every affected Child DOX Index
4. Remove stale or contradictory text
5. Run existing verification when relevant
6. Report any docs intentionally left unchanged and why

## User Preferences
- SQLite remains a first-class single-server default. PostgreSQL migration is an explicit,
  verified maintenance command; multi-host replicas and worker election require no Kubernetes.
- KyIdentity directory synchronization uses its SCIM connector; the incompatible webhook is retired. The legacy HMAC-secret config remains accepted with a startup warning. KyGuard admin comes only from the per-app `roles` claim, recomputed at every sign-in; SCIM never grants it (spec §7.2). Account identity is `(issuer, subject)`. SCIM username adoption refuses a different nonempty `externalId` with 409.
- No bootstrap admin and no `init-admin`: break-glass administrators (at most five) are created and their TOTP reset only on the host (`kyguard-server break-glass create|reset-totp`, spec §7.4).

- KyGuard SaaS is API-first with browser vault workflows in Phase 1A and an optional user
  CLI after the API. Reuse KyIdentity's suite keyring app subkey for browser unlock.
  Deploy the credential-handling UI independently of the Control Plane and keep Custodian
  signatures offline. [docs/BROWSER-VAULT.md](docs/BROWSER-VAULT.md) owns deployment.

When the user requests a durable behavior change, record it here or in the relevant child AGENTS.md

- REUSE: `REUSE.toml` labels every file; `LICENSES/` holds the texts. Vendored fonts keep
  OFL-1.1 with their own copyright, and `web/dist/assets/*.js` names the bundled
  dependencies' licenses (MIT AND ISC today); re-check it against `web/package-lock.json`
  when production dependencies change. CI runs `reuse lint`.

- Container network IP configuration belongs to Compose: the optional
  `docker-compose.static-ip.yml` overlay requires `KY_CONTAINER_IP` and `KY_NETWORK_SUBNET`.
  Preserve existing overlays when updating `COMPOSE_FILE`; the base keeps automatic addressing.

- The runtime image is distroless static (no shell, `apk`, `wget` or coreutils), running as
  root (`USER 0:0`, as the Alpine image did). The server runs no external program; a new one
  needs a static build copied from a digest-pinned image. Directories are made in a builder
  stage and copied with `--chown`; the final stage has no `RUN`. Health checks (image, Compose,
  `e2e` probes) run `/app/kyguard-server healthcheck [path]`, a loopback GET on `KY_PORT`
  (default `/readyz`). Builder stages run on `$BUILDPLATFORM` and cross-compile for `$TARGETARCH`.

## Verification

CI (`.github/workflows/ci.yml`) runs on pushes to `main`, non-draft pull requests, and merge-queue candidates:
- `make lint` equivalent: gofmt, `go vet`, `go mod tidy`/`verify`, and `scripts/check-pqc-tls.sh` (refuses non-test `CurvePreferences` and `tlsmlkem` overrides, and verifies `GODEBUG=fips140=on` PQ TLS tests)
- `go test -race` with coverage on SQLite (`./...`) and `go test -race` against PostgreSQL 17 on every package whose tests use `internal/testdb`, plus `GODEBUG=fips140=on` passes on both backends without `-race`
- Frontend vitest suite, then typecheck/build plus a check that committed `web/dist` matches source (it is embedded in the binary)
- `govulncheck` and `npm run audit`: strict production audit plus full high/critical audit,
  with the single dated development-tool exception in `docs/NPM-AUDIT.md`
- `scripts/smoke-test.sh`: runs the built binary and asserts CLI, break-glass auth (password + TOTP via a stdlib Python helper), session, and SPA behavior
- Docker image build and container HTTP check
- Chromium regressions against the built server: production CSP/worker, themes, responsive layout and keyboard dialogs; the browser job gates publishing.
- On a push to `main` that passes every job (`reuse` included in `publish.needs`), `publish` pushes the exact image the Docker check ran against (handed over as an artifact, no rebuild) to `ghcr.io/busnes-app/kyguard-server:<commit sha>`, attests it and verifies the attestation pinned to this workflow on `main`; `promote` then moves `:latest` to that digest, only at the tip of `main`, and asserts the tag resolves to the attested digest. `docker-compose.yml` names the published image and never builds; source installs add `docker-compose.build.yml` to the `COMPOSE_FILE` chain in `.env` (overlay tags `kyguard-server:local`) so every compose command, recovery docs included, uses the local build.

- `replicas` (`needs: docker`): `scripts/check-replicas-compose.py` renders the replica overlay merges, then `e2e/compose_test.go` (`KY_E2E_COMPOSE=1`) drives `docker-compose.replicas.yml` with the exact image the `docker` job tested (its `tested-image` artifact, no rebuild): replica SIGKILL and graceful stop under load, elected-worker death, the shared capsule archive across retention, `down`/`up` and scaling, PostgreSQL pause (every in-flight request answered within 10 s) and stop, shared lockout/logout and a PostgreSQL restore drill with the runbook's own commands. It is in `publish.needs`.

Run the same checks locally with `make ci` (`notes-check tidy-check lint test-race test-web audit-web smoke`); add `make test-postgres` when a Postgres instance is available and `make test-replicas` (Docker) for the replica failure tests.
Release changes require a new Current source summary and upgrade impact in
`CHANGELOG.md`, including dependency, CI and documentation-only publications.
Archive the previous shipped summary under its known commit. `make notes-check`
uses Python 3 and compares against `HEAD^`; CI fetches two commits so the parent
is present. Review prose accuracy separately; the gate checks presence/freshness.
Run the suites with `GODEBUG=fips140=on` too; CI covers SQLite (`./...`) and
PostgreSQL (`internal/testdb`-backed packages) without `-race`, alongside the default `-race` runs. `python3 scripts/check-strong-crypto-compose.py` verifies actual
overlay merges with synthetic inputs and starts no containers.

## Child DOX Index

- [internal/worker/AGENTS.md](internal/worker/AGENTS.md): Built-in scheduled-worker election and failover.
- [internal/config/AGENTS.md](internal/config/AGENTS.md): Configuration management and environment loader.
- [internal/store/AGENTS.md](internal/store/AGENTS.md): Pluggable database abstraction layer (SQLite & PostgreSQL).
- [internal/crypto/AGENTS.md](internal/crypto/AGENTS.md): Cryptographic primitives (AES-256-GCM, HMAC, SHA-256, randomness, PKCE).
- [internal/pqcrypto/AGENTS.md](internal/pqcrypto/AGENTS.md): KyGuard wire format and crypto core (spec §3): JCS, D(obj), hybrid signatures, key IDs, AADs, DEK wrap, golden vectors.
- [internal/brokerproto/AGENTS.md](internal/brokerproto/AGENTS.md): Broker listener (spec §4.1): internal CA, TLS on both ends, pairing, control channel.
- [internal/broker/AGENTS.md](internal/broker/AGENTS.md): `kyguard-broker`: key file, journal, pairing, daemon (spec §4).
- [internal/connectors/AGENTS.md](internal/connectors/AGENTS.md): Target connectors (`ad_ldaps`, `ssh_passwd`, spec §4.4) and their Docker test targets.
- [internal/cptrust/AGENTS.md](internal/cptrust/AGENTS.md): Control Plane manifest admission against the imported bundle (spec §3.2, §3.7).
- [internal/vaultclient/AGENTS.md](internal/vaultclient/AGENTS.md): Browser vault cryptography and KyIdentity handoff.
- [internal/cli/AGENTS.md](internal/cli/AGENTS.md): `kyguard-cli` commands, key files and the persisted trust pin (spec §3.2).
- [internal/auth/AGENTS.md](internal/auth/AGENTS.md): Authentication, sessions, local TOTP step-up, client addresses and CAPTCHA.
- [internal/sso/AGENTS.md](internal/sso/AGENTS.md): Single Sign-On federation (KySignOn, generic OIDC).
- [internal/scim/AGENTS.md](internal/scim/AGENTS.md): SCIM 2.0 user and group provisioning engine.
- [internal/backup/AGENTS.md](internal/backup/AGENTS.md): Product-side adapters over `ky-primitives/recoveryclient`: payload collection, drill checks, settings and sealer glue.
- [internal/testdb/AGENTS.md](internal/testdb/AGENTS.md): Test-only isolated database provisioning (SQLite or PostgreSQL).
- [internal/api/AGENTS.md](internal/api/AGENTS.md): HTTP REST API endpoints, routing, and middleware.
- [internal/reporting/AGENTS.md](internal/reporting/AGENTS.md): Traffic-light scorecard, health overlay, filters and CSV/JSON export (spec §8).
- [web/AGENTS.md](web/AGENTS.md): React 19 + TypeScript + Vite PWA frontend and KySecurity design system.

`docs/REPLICAS.md` owns topology, shared secrets, health/drain, the Compose replica overlay
(`docker-compose.replicas.yml`, `deploy/replicas/haproxy.cfg`), the shared-configuration check,
the recovery key on replicas, worker failover, SQLite-to-PostgreSQL migration and the product
rollout contract. Application replicas never make PostgreSQL highly available; docs must not
say otherwise. Replicas share no data directory; the capsule archive (`./backups`) is the one
shared directory, because every write and prune in it runs under `backup-run`.

`cmd/server` supplies scheduled jobs to `internal/worker`, which elects one owner using
`store.Coordination().WithLock("scheduled-worker")`. SQLite keeps local in-memory security;
PostgreSQL persists admission and replay state. Schema migration and bootstrap are serialized; on
PostgreSQL `bootstrap` also checks the shared-configuration fingerprint (`cmd/server/replica.go`,
fields in `internal/config/replica.go`) and startup syncs `recovery.pub` from the pin
(`backup.SyncRecoveryKey`), refusing to start on either mismatch.
Manual and scheduled backup runs share `backup-run` ownership. SQLite server/migration
processes exclude each other with `store.WithSQLiteInstance`.

`cmd/server` owns the scheduler: `backupLoop` builds the `RunConfig` once and returns with
`scheduler disabled: ...` if that fails, because a run that never stamps its attempt would log
and audit the same failure every minute forever. Shutdown interrupts backup work instead of
waiting it out. On SIGTERM `gracefulStop` marks the server draining (`/readyz` 503), cancels the
loop's context and calls `api.Server.StopDetached()`, keeps serving for `readinessDrainDelay`
(5s), then calls `httpServer.Shutdown`; `backup.Run` aborts the snapshot or
upload, hands the attempt stamp back so the run is due again on the next start, and returns
`backup.ErrInterrupted`, which is audited. `runServer` then waits on the loop's `done` channel
and `api.Server.WaitDetached()` so the receipt, key pin and audit writes land before the store
closes. Both waits run under one `backupWaitTimeout` context (10s) -- a context, not a timer
channel, which delivers once and would leave the second wait unbounded; the HTTP drain is
`shutdownTimeout` (5s). With the drain delay the sum must stay within 20s, inside Kubernetes' default 30s
termination grace, and below `docker-compose.yml`'s `stop_grace_period` (30s);
`TestShutdownBudgetFitsTheGracePeriods` keeps them in step. Past the deadline the work is
abandoned with a log line rather than killed silently.

The KyRecovery wire contract is `kyrecovery-server/zero_code_pairing_handoff_spec.md` (v2.0.0, sealed-capsule deposit); the product half is `ky-primitives/recoveryclient`, wired through `internal/backup` and `internal/api` so every server built on this base inherits it. Operator documents: `docs/DISASTER-RECOVERY.md` (disaster recovery, every `KY_BACKUP_*` variable, the LAN DNS override) and `docs/RESTORE.md` (the restore runbook, proven against a scratch 2-of-3 kit). `restore` turns the restored database's backup schedule off (owner decision: a restored capsule never deposits on its own), deletes every restored session and the replica fingerprint, in one transaction (`prepareRestoredDatabase`). PostgreSQL capsules restore through `migrate-postgres` into an empty database.

Contributor documents: `CONTRIBUTING.md` (process, test policy, coding standard and the CI job enforcing each) and `docs/ASSURANCE-CASE.md` (threat model, trust boundaries, weaknesses table); a change that moves a trust boundary or security requirement updates the assurance case in the same pull request.

`docs/INTERFACES.md` owns the public HTTP, CLI and environment reference. Update it
when externally observable inputs, outputs, permissions or configuration change;
describe implemented scaffold behavior and explicitly identify unwired helpers.

`docs/STRONG-CRYPTO.md` owns the supported key/TLS profile and migration. The
opt-in Compose overlay preserves existing image/build, DNS, network and storage
settings while replacing the public HTTP port with loopback. Never regenerate
retained encryption/recovery keys to satisfy the profile.

`docs/NPM-AUDIT.md` owns frontend audit scope, temporary advisory acceptance and removal.
Keep new advisories/production exposure failing; exception expiry requires reviewed changes.

