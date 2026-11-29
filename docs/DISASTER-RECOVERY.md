# Backups and disaster recovery

[Product overview](../README.md) · [Restore runbook](RESTORE.md)

Commands and unlinked file paths below are relative to the repository root.

[Replica topology and database migration](REPLICAS.md) describes worker ownership, the
replica deployment and the SQLite-to-PostgreSQL cutover. Capsules cover both drivers; they
back up the database's contents and do not make PostgreSQL highly available.

## Disaster recovery

Every backup is one `.kycap` capsule: the database snapshot, the deployment's encryption key,
the settings that describe the deployment, and the pinned suite recovery public key. It is
sealed to the suite recovery key, which only the custodians' cards (k of n, split at the suite
ceremony) can reconstruct. Nothing on this server, and nothing on KyRecovery, can open one.
The mechanics are `github.com/Busnes-app/ky-primitives/recoveryclient`; this repository
supplies what it seals and how it checks a drill.

**Both drivers seal the same capsule.** On SQLite the snapshot is `VACUUM INTO` against the
local database file, which must be at `<KY_DATA_DIR>/ky_server.db`, the one path a capsule
restores to; a `KY_DB_DSN` naming any other file refuses to seal, and the Backup page and the
drill say so. On PostgreSQL every scaffold table is read in one `REPEATABLE READ READ ONLY`
transaction, one point in time, and written into a SQLite file in a private (0700) scratch
directory under `KY_DATA_DIR`, verified per table (row count and row digest), by
`PRAGMA integrity_check` and `foreign_key_check`, sealed as the same `data/ky_server.db`
member, and removed (or, after a crash, at the next start). A schema with tables, columns or a migration history the scaffold does
not know refuses with HTTP 412 naming the product adapter it needs; nothing partial is sealed.
The scheduled run holds three PostgreSQL connections at once (worker, backup run, snapshot),
so `KY_DB_MAX_OPEN_CONNS` must be at least 4 there. Restoring a PostgreSQL capsule goes
through `migrate-postgres` into an empty database: [RESTORE.md](RESTORE.md#restoring-a-postgresql-deployment).

The admin screen **Backup & recovery** shows four facts (recovery key, KyRecovery, local
copies, schedule) and the actions: Back up now, Download capsule, Run restore drill, the
schedule, pairing with Unpair, and pinning the key by hand.

### Two ways to get a key

Import the deployment's verified bootstrap bundle before setting up backups. Its signed
recovery manifest authorizes the ceremony's public key and exact threshold and total shares.
Pairing, manual pinning, exports and deposits require that match. On upgrade, an existing
matching pin works as-is. If the values differ, compare the pin, bundle and ceremony records
before proceeding. The restore drill still uses a disposable kit.

- **Pair with KyRecovery.** Its dashboard issues a six-digit code; entering it here hands this
  server the suite public key and a deposit credential. The key is pinned once and never
  replaced: a later pairing that returns a different key is refused.
- **Pin the key by hand.** For a server with no KyRecovery: paste the base64 public key the
  ceremony page shows, with its k-of-n. Capsules then go only to the local directory.

### Why TLS matters here

HTTPS protects the one-time pairing code, deposit credential and receipts. Pin the
bootstrap fingerprint through the Custodians' independent channel. The signed manifest
authenticates the recovery key that KyRecovery returns.

### One run, every destination

Back up now, the schedule and the `deposit` command all do the same thing: seal one capsule
and deliver it to every configured destination. A pinned key with no destination is refused
with a message that says so. A local write that fails does not stop the deposit, and a
refused deposit does not remove the local copy.

### Environment

| Variable | Default | Meaning |
|---|---|---|
| `KY_BACKUP_DIR` | empty (off) | Directory for sealed local copies, `<escaped app name>.<capsule-id>.kycap` at mode 0600 (`KyGuard.cap-KyGuard-<n>.kycap` by default: bytes outside `[A-Za-z0-9-]` in the app name are hex-escaped). Pruning removes only this application's own prefix. |
| `KY_BACKUP_KEEP` | `7` | Local copies to retain; below 1 refuses startup. |
| `KY_BACKUP_DEPOSIT_INTERVAL` | `24h` | Default schedule only. The admin screen's setting wins; `0` is off; 15 minutes to 366 days otherwise. |
| `KY_BACKUP_ALLOW_PRIVATE_RECOVERY` | `false` | Admit a KyRecovery on an RFC1918 or CGNAT address behind your own TLS proxy. Loopback, link-local and other reserved ranges stay refused; HTTPS stays required. Logged at startup and on the pairing audit row. |
| `KY_DNS` | unset | Only in `docker-compose.lan-dns.yml`: the container's resolver, for names that exist only on your LAN. |

Reach a KyRecovery that only your LAN's DNS knows:

The snippet appends `docker-compose.lan-dns.yml` to whatever `COMPOSE_FILE` chain `.env` already
holds (build overlay, local override) and leaves the rest of the chain alone; the resolver and the private-recovery flag
sit next to it: the resolver comes from an exported
`KY_DNS` (`export KY_DNS=<addr>`; fish: `set -x KY_DNS <addr>`) or, when that is unset, from the `KY_DNS` line
already in `.env`; there is no default, the block refuses to guess. An exported value overrides
`.env`, so re-running is a no-op only while `KY_DNS` is unset in your shell; the flag is set to true. One block for every install type:

```bash
(umask 077; touch .env \
  && cf=$({ grep '^COMPOSE_FILE=' .env || [ $? -eq 1 ]; } | tail -n1 | cut -d= -f2-) && cf=${cf:-docker-compose.yml} \
  && dns=${KY_DNS:-$({ grep '^KY_DNS=' .env || [ $? -eq 1 ]; } | tail -n1 | cut -d= -f2-)} \
  && : "${dns:?no resolver chosen: export KY_DNS=<your LAN resolver> (fish: set -x KY_DNS <addr>), then re-run this block}" \
  && case ":$cf:" in *:docker-compose.lan-dns.yml:*) ;; *) cf="$cf:docker-compose.lan-dns.yml";; esac \
  && t=$(mktemp ./.env.XXXXXX) && { grep -v -e '^COMPOSE_FILE=' -e '^KY_DNS=' -e '^KY_BACKUP_ALLOW_PRIVATE_RECOVERY=' .env || [ $? -eq 1 ]; } > "$t" \
  && printf 'COMPOSE_FILE=%s\nKY_DNS=%s\nKY_BACKUP_ALLOW_PRIVATE_RECOVERY=true\n' "$cf" "$dns" >> "$t" && mv "$t" .env)
docker compose up -d --force-recreate
docker inspect kyguard-server --format '{{.HostConfig.Dns}}'   # must print the resolver you chose
```

Turning it off: remove the resolver and the flag, strip only `docker-compose.lan-dns.yml` from
`COMPOSE_FILE` (a build overlay or local override in the chain survives), and recreate:

```bash
(umask 077; t=$(mktemp ./.env.XXXXXX) && touch .env \
  && cf=$({ grep '^COMPOSE_FILE=' .env || [ $? -eq 1 ]; } | tail -n1 | cut -d= -f2- | tr ':' '\n' | grep -vx docker-compose.lan-dns.yml | paste -sd: -) \
  && { grep -v -e '^COMPOSE_FILE=' -e '^KY_DNS=' -e '^KY_BACKUP_ALLOW_PRIVATE_RECOVERY=' .env || [ $? -eq 1 ]; } > "$t" \
  && { [ -z "$cf" ] || [ "$cf" = docker-compose.yml ] || printf 'COMPOSE_FILE=%s\n' "$cf" >> "$t"; } && mv "$t" .env)
docker compose up -d --force-recreate
```

`KY_DNS` takes effect only while `docker-compose.lan-dns.yml` is in `COMPOSE_FILE`, but
`KY_BACKUP_ALLOW_PRIVATE_RECOVERY` persists in `.env` on its own and keeps relaxing destination checks until you
remove it.

### Upgrading from plaintext local backups

Earlier builds wrote unencrypted backups into `KY_BACKUP_DIR`. The variable keeps its name and
now means sealed capsules. Retention deliberately never touches files it did not write, so old
plaintext backups stay where they are: move them out of the directory, keep them until a
restore from a capsule has been proven, then remove them securely. They are the live
directory in the clear.

### Restoring

[docs/RESTORE.md](RESTORE.md) is the runbook: opening a capsule with the custodians' cards, putting the
result in service, and what to distrust afterwards. Drill it once a quarter with real cards.
A restored copy starts with scheduled deposits off; turn them on once it is the server in
service. Its managed accounts start held: each takes no new work until its broker reconnects and
uploads the policies and receipt chains made after the capsule.
