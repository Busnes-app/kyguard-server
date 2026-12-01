# External interface reference

[Overview](../README.md) · [Backups and disaster recovery](DISASTER-RECOVERY.md) · [Restore runbook](RESTORE.md) · [Replicas](REPLICAS.md)

This describes the HTTP, command-line and environment interfaces of this scaffold.
Derived products can add routes and settings; consult their own references as well.
HTTP routing lives in [server.go](../internal/api/server.go), with handlers linked
below. [README.md](../README.md) covers installation, [DISASTER-RECOVERY.md](DISASTER-RECOVERY.md) backup configuration;
[RESTORE.md](RESTORE.md) covers recovery operations.

## HTTP conventions

Use the configured `KY_APP_URL` as the base URL and HTTPS at the production reverse
proxy. JSON requests use `Content-Type: application/json`; successful JSON responses
use the same media type. Request bodies are capped at 1 MiB, with smaller limits
for key pinning (8 KiB) and schedule updates (1 KiB). A decoding failure, including
an oversized JSON body, normally returns 400 rather than a dedicated 413.

Authenticate with the session cookie (`ky_session`, or `__Host-ky_session` on https; see
below) or `Authorization: Bearer <session-token>`.
The bearer token takes precedence. The session cookie is HttpOnly and SameSite=Lax;
`KY_COOKIE_SECURE` controls Secure. With an https `KY_APP_URL` (whose cookies are always
Secure) every cookie this server sets and reads carries the `__Host-` prefix
(`__Host-ky_session`, `__Host-ky_csrf`, and the KyIdentity sign-in's
`__Host-ky_pkce_<state>`/`__Host-ky_nonce_<state>`, all `Path=/` without `Domain`), so
another host under the same domain cannot plant one; the bare names are ignored there.
A plain-HTTP `KY_APP_URL` keeps the bare names. Changing `KY_APP_URL` between http and
https changes which names are read, so a browser holding only the other names must sign in
(sessions themselves are not revoked: returning to the earlier scheme within their lifetime
reuses them); the upgrade that introduced the prefix signs every https browser out once. Sessions expire after seven days. SCIM uses a
separate configured bearer token; it does not accept a login session as provisioning
authority.

For an unsafe method (anything except GET, HEAD or OPTIONS), sending a nonempty
session cookie requires `X-CSRF-Token` to equal the CSRF cookie (`ky_csrf`, or
`__Host-ky_csrf` with `__Host-` names). This also
applies when an Authorization header is present alongside the cookie. Login is exempt. A bearer-only client
should omit session cookies. CSRF failure is 403 `{"error":"Invalid CSRF token"}`.
Login instead refuses an unsafe request carrying `Sec-Fetch-Site: cross-site` or
`same-site`, or an `Origin` that is neither the request's host nor `KY_APP_URL`
(browsers omit Fetch Metadata over plain HTTP), with 403
`{"error":"Cross-site sign-in refused"}`; clients that send neither header are unaffected.

CORS permits credentials only for the exact configured application origin. An
OPTIONS request returns 200, or 403 plain text for a different nonempty origin.
Permitted request headers are Content-Type, Authorization, X-CSRF-Token and
X-KySignOn-Signature. Use same-origin browser calls for the alternate webhook
signature header.

Application errors normally have `{"error":"message"}`. Protected routes return
401 without a valid session, or 403 for insufficient privilege. Restricted local
sessions receive 403 with `code:"password_change_required"` on protected operations;
they may check identity, replace their password and sign out. Settings fall back
to their public tier. Account status must be `active` for session authentication.
Malformed input normally returns 400; throttling returns 429; internal failures
return 500. SCIM has its own error format, described below.

The tables name the intended methods. Some older read/SSO handlers are registered
without method restrictions; do not rely on extra methods. The SPA catch-all can
return HTML with 200 for an unknown path or wrong-method backup request. Check the
response media type and documented body, not just the status code.

## Health

Unauthenticated, registered ahead of the SPA, `Cache-Control: no-store`, nothing beyond the
status word. A proxy may keep them internal. Source: [health](../internal/api/health.go).

| Method and path | Output |
|---|---|
| GET or HEAD `/livez` | 200 `{"status":"ok"}`; never touches the database |
| GET or HEAD `/readyz` | 200 `{"status":"ready"}` when not draining and a database ping succeeds within 1 s; otherwise 503 `{"status":"unready"}`. One ping a second at most, cached behind a lock. On SIGTERM it turns 503 five seconds before the listener closes |

## Authentication

Sources: [auth handlers](../internal/api/auth_handlers.go),
[password handler](../internal/api/password_handlers.go),
[session cookies](../internal/auth/session.go), [PoW format](../internal/auth/pow.go).

| Method and path | Input and authority | Successful output |
|---|---|---|
| GET `/api/auth/pow-challenge` | Anonymous; no body | 200 challenge object described below |
| POST `/api/auth/login` | Anonymous JSON: `username`, `password`, `totp_code` (all required, else 400), optional `captcha_token`. Break-glass accounts only: an SSO account with a correct password gets 403 | 200 authenticated user and session/CSRF cookies; the session is active, stepped up and ends 30 minutes later |
| GET `/api/auth/me` | Optional session, pending included; no body | 200 `{"authenticated":false}` or `{"authenticated":true,"user":User}`; a pending session adds `stepup: {required, enrolled, can_enroll}`, a break-glass session `break_glass: {reason, expires_at}` |
| GET `/api/sso/{kysignon,oidc}/login?cli_port=P&cli_challenge=C` | Anonymous; started by `kyguard-cli login` with its loopback port (1024–65535) and an S256 PKCE challenge | As the browser login, but the callback sets no session: it redirects to `http://127.0.0.1:P/cb?code=…`, a one-time code valid 60 seconds and bound to the verified login (audited `auth.cli_code_issued`) |
| POST `/api/auth/cli/exchange` | Anonymous JSON `{"code","code_verifier"}` | 200 `{"token","stage":"pending"}`: a pending session for `Authorization: Bearer`, audited `auth.cli_login`. The code is spent by the first attempt; 401 for a wrong verifier, an expired or spent code, or a login the IdP ended |
| POST `/api/auth/stepup/totp` | Pending SSO session; JSON `{"code":"123456"}`; cookie CSRF applies | 200 `{"authenticated":true}` and new session/CSRF cookies: the pending session is deleted and a new active one issued; 401 for a refused code, an expired pending session or a login the IdP ended |
| (bearer callers) | The same routes with `Authorization: Bearer <pending token>` | The 200 body also carries `"token"`, the new active session's bearer token; cookie callers never get it in the body |
| POST `/api/auth/stepup/totp` (active session) | Active session; JSON `{"code":"123456"}` | 200 `{"stepped_up":true}`; refreshes the session's step-up time for routes with a window |
| DELETE `/api/admin/users/{id}/factor` | Administrator; JSON `{"code":"123456"}`, the administrator's own current code | 200 `{"factor_reset":true}`: the SSO user's factor and sessions are gone and the next sign-in enrolls again; 404 for break-glass or factor-less accounts; audited `admin.factor_reset` (`severity=critical`) |
| POST `/api/auth/stepup/enroll` | Pending SSO session of a user with no factor, whose ID token asserted MFA; no body | 200 `{"secret","otpauth_uri"}`; 403 without IdP MFA (audited `auth.enrollment_blocked`, `severity=critical`); 409 when a factor exists |
| POST `/api/auth/stepup/enroll/confirm` | The same pending session; JSON `{"code":"123456"}` from the offered secret | As `/stepup/totp`, storing the factor in the same transaction |
| POST `/api/auth/break-glass/reason` | Break-glass session (403 otherwise); JSON `{"reason":"…"}`, 1–500 characters; cookie CSRF applies | 200 `{"recorded":true}`; 409 when the session already has one; audited `break_glass.reason` |
| POST `/api/auth/change-password` | Break-glass session (also a restricted one); JSON: `current_password`, `new_password`, `totp_code`; cookie CSRF applies; 409 for an SSO account | 200 `{"password_changed":true,"login_required":true}`; replacement flag cleared; all sessions revoked |
| POST `/api/auth/logout` | Optional session; no body; cookie CSRF applies | 200 `{"logged_out":true}`; current session revoked and cookies expired |

A completed login returns `{"authenticated":true,"user":User}`. `User`
contains `id`, `username`, `email`, `display_name`, `role`, `status`, `sso_provider`,
`account_type` (`sso` or `break_glass`), `must_change_password`, `created_at` and `updated_at`; `sso_subject`,
`push_device_id` and `last_login_at` appear when set. User timestamps are RFC 3339
strings. Roles used by the scaffold are `admin`, `user` and `manager`; only `admin`
authorizes administrator routes. Password hashes are never included. Usernames are
unique regardless of letter case: creating or renaming to a case variant of another
account's name is refused (SCIM 409 `uniqueness`, KyIdentity sign-in 409). An
installation that already holds such duplicates keeps them, logs each clash at
startup and builds the case-insensitive unique index once they are resolved.

Every SSO sign-in ends in a pending session (spec §7.3): five minutes long, authenticating
only GET `/api/auth/me`, POST `/api/auth/logout` and `/api/auth/stepup/*`. Anything else
answers 403 `{"code":"stepup_required"}`, and `GET /api/settings` gives it only the public
payload, by cookie or Bearer. A TOTP code exchanges it for a new active session with a new
token, lasting 12 hours without sliding and still bound to the login's issuer, `sid` and
original ID-token `iat`, so back-channel logout reaches it; the pending token never becomes
active. Codes are single-use; five failed codes end the pending session, and past ten failed
codes per user in 15 minutes every code fails, even a correct one. Every failure is audited
(`auth.stepup_failed`). A user without a factor may enroll one only when the ID token asserted
MFA. Backup actions (drill, export, pairing, deposit, unpair, pin, schedule) also need a
step-up in the last five minutes: otherwise 403 `{"code":"stepup_stale"}`, cleared by a code at
`/api/auth/stepup/totp`.

Local sign-in is for break-glass accounts only (spec §7.4). They are created on the host
with `kyguard-server break-glass create` and carry a TOTP factor (`mfa_factors`, sealed under
the deployment key). The code is checked only after the password verifies, so a wrong
password never counts against the code limits. A code is accepted once (its counter must be
above the last accepted one). At most 10 failed codes per user per 15 minutes: past that every
code fails, even a correct one. Every sign-in attempt writes an `auth.break_glass_login`
audit record with `severity=critical` and its outcome; a failed audit write fails the sign-in
with 503. A break-glass session lasts 30 minutes from sign-in without sliding, and every
administrator route answers 403 `{"code":"break_glass_reason_required"}` until the session has
given its reason. The retired base columns `users.totp_secret_enc`, `totp_enabled`,
`totp_last_counter`, `recovery_codes_hash` and the `mfa_challenges` table stay unused.

Login allows 20 attempts per client per minute, and 10 failed attempts per account per
client per 15 minutes; an IPv6 client counts as its /64. An exhausted account window
answers the same 401 as a wrong password without checking the password, and only for
that client, so nobody elsewhere can lock an account out. Unknown names cost the same
password hashing as known ones. Invalid credentials and inactive or disabled accounts
both return 401 `{"error":"Invalid credentials"}`; a failed or reused CAPTCHA returns 403.

The PoW challenge has `algorithm:"SHA-256"`, `salt`, `challenge`, `maxnumber`,
`expires_at` (Unix seconds) and `signature`. Find an integer `number` from 1 through
`maxnumber` whose lowercase hex SHA-256 of UTF-8 `salt + decimal(number)` equals
`challenge`. Add `number` to the unchanged challenge object, encode that JSON in
standard Base64 (padding optional), and submit it as `captcha_token`. The signed
challenge expires after five minutes and each solved challenge is accepted once: a
second login with the same token returns 403. Login verifies it when the configured
provider is `pow`; no Turnstile/Friendly server-side verification is wired here.

A break-glass account can change its own password; an SSO account gets 409. The new
password is limited to 1024 bytes; it must differ and pass the policy (at least 16 bytes
after trimming surrounding whitespace). The current password must verify, then the TOTP code
(counted like a sign-in code). Limits are ten attempts per IP and five per account per minute.
Success requires signing in again with the replacement.

Every audit record is a link of a hash chain (spec §9.3): `seq`, `prev_hash` and `hash`
(HMAC-SHA256 under a key derived from `data/encryption.key`) over action, user, resource,
details, address and time, anchored in `audit_chain_head`. A request whose audit record cannot
be written fails, and its change is rolled back with it.

## Settings

Source: [settings handlers](../internal/api/settings_handlers.go).

| Method and path | Input and authority | Successful output |
|---|---|---|
| GET `/api/settings` | Optional session; no body | 200 tiered settings object |
| POST `/api/settings/theme` | Administrator; JSON `{"theme":"name"}`; cookie CSRF applies | 200 `{"theme":"name"}` |
| GET `/api/settings/rate-limit-networks` | Administrator; no body | 200 `{networks, environment, exempted}`: the stored list, the `KY_RATE_LIMIT_EXEMPT_NETWORKS` list (both comma-separated, canonical) and the requests that skipped a per-address limit since the list last changed or the server started |
| PUT `/api/settings/rate-limit-networks` | Administrator; JSON `{"networks":"203.0.113.0/24,2001:db8:1::/48"}` (empty clears); cookie CSRF applies | 200 as GET, with the list as stored; 400 with the reason for an invalid entry, a range broader than /16 (IPv4) or /48 (IPv6), loopback or more than 256 networks. Takes effect at once; audited as `admin.rate_limit_networks` |
| GET `/api/admin/users` | Administrator; query `offset` (default 0), `limit` (default 50, at most 200), optional `search` (substring of username, display name or email) | 200 `{users, total, offset, limit}`, newest first |

Public settings are `app_name`, `app_url`, `theme` (stored value or `patina`),
`captcha_provider` and `sso_enabled`. An unrestricted session additionally receives
`scim_enabled` and `db_driver`. Administrators receive an `extra_settings` map of
stored settings; it can contain sensitive configuration. All keys beginning with
`kyrecovery_token` are removed, including sealed/legacy token forms. Invalid theme
JSON or an empty name is 400; the handler stores a nonempty name without validating
it against the frontend theme list.

`/api/admin/users` is read-only and lists every account (local, KyIdentity and SCIM).
Each entry has `id`, `username`, `display_name`, `email`, `role`, `status`,
`sso_provider`, `scim_managed`, `created_at` and, when set, `last_login_at`; no
credential, MFA state or SSO subject. The Directory & SCIM screen uses it.

## Federation and directory synchronization

Sources: [SSO handlers](../internal/api/sso_handlers.go),
[KyIdentity client](../internal/sso/kysignon.go).

| Method and path | Input and authority | Successful output |
|---|---|---|
| GET `/api/sso/kysignon/login`, `/api/sso/oidc/login` | Browser; no body | 302 to the provider's authorization URL with PKCE S256, nonce, `max_age=0` and, when the profile has an MFA acr set, `acr_values`; five-minute HttpOnly PKCE/nonce cookies |
| GET `/api/sso/kysignon/callback`, `/api/sso/oidc/callback` | Provider query `code`, `state`; matching PKCE/nonce cookies | 302 to `/` and session/CSRF cookies |
| POST `/api/sso/kysignon/backchannel-logout` | Provider server; form body `logout_token` (≤16 KiB) | 200, `Cache-Control: no-store`; 400 `{"error":"invalid_request"}` for any token that fails verification |
| any `/saml/*` | Anonymous | 404: SAML is removed (spec §7.2) |

The callback verifies provider tokens, PKCE and nonce. Invalid state/nonce is 400; a failed
exchange is 401, and so is an ID token whose `auth_time` is missing, more than 120 seconds
old or in the future. An account's identity is the verified token's `(iss, sub)`; two issuers
with the same subject are two accounts. A SCIM account whose issuer (`KY_SCIM_ISSUER`) and
`externalId` match is adopted: it becomes a provider row (so back-channel logout reaches it)
and stays SCIM-managed, audited as `sso.scim_account_linked`. Otherwise an unprovisioned
account is 403 when automatic provisioning is off, and a username that another account
already holds (in any letter case) is 409 naming it. A disabled account is 403.

The role is recomputed from the token at every sign-in: `admin` in the per-app `roles`
array means `admin`; anything else, including no `roles` claim, means `user`. The IdP-wide
`role` claim is never used. A malformed `roles` claim (not an array, `null` included) fails
the sign-in (401). A role change revokes the account's other sessions in the same
transaction and is audited as `sso.role_changed`; a concurrent role or status change is 409
(sign in again).

The callback also records whether the token asserted MFA: `amr` contains `mfa`, or `acr` is
in the profile's MFA set (KySignOn: `urn:kysignon:acr:mfa`; generic OIDC:
`KY_OIDC_MFA_ACRS`). `otp`, `hwk` or `swk` alone is not MFA. TOTP step-up (spec §7.3) uses it.

Back-channel logout follows OpenID Connect Back-Channel Logout 1.0. The token must
carry KySignOn's signature, this client as audience, an unexpired `exp`, an `iat`, a
`sub` or `sid`, the `http://schemas.openid.net/event/backchannel-logout` event as a
JSON object and no `nonce`; a `typ` header, when present, must be `logout+jwt`. A
`sid` ends every session issued for that login and fences the `sid` for ten minutes,
so a callback still in flight for it answers 401 instead of signing in. A token with
only `sub` ends the subject's logins whose ID token was issued before the second
after its `iat`, and fences that cutoff for ten minutes by provider and subject, so
it also stops a callback in flight, including a first login still provisioning. Both fences
and the sessions they end are keyed by the logout token's issuer, so the same `sid` or `sub`
from another issuer is untouched. SSO
sessions are dated by their ID token's `iat`, not by when the callback finished. A
replay is harmless and acknowledged; an unknown subject is acknowledged. The route is
anonymous by design: the signature is its authority, and no session cookie means no
CSRF check applies. Register `<KY_APP_URL>/api/sso/kysignon/backchannel-logout` as the
client's back-channel logout URI in KyIdentity.

The incompatible KyIdentity directory webhook `/api/sso/kysignon/sync` is removed.
For directory synchronization, enable `KY_SCIM_ENABLED=true`, set a strong
`KY_SCIM_TOKEN`, and configure KyIdentity's existing **SCIM** connector (system type
`scim`) with base URL `<KY_APP_URL>/scim/v2` and the same bearer token. Disable
the old webhook connector in KyIdentity; it cannot synchronize this server.
`KY_KYSIGNON_HMAC_SECRET` and its stored configuration field remain accepted but
are ignored; a nonempty environment setting produces a startup migration warning
without logging its value. Remove it after migrating. Existing stored webhook-ordering
data is retained and unused. OIDC sign-in and back-channel logout are unchanged.

Register this application in KyIdentity and assign its explicit per-app `admin` role to each
KyGuard administrator: no other claim makes an administrator.

## SCIM 2.0

Base path: `/scim/v2`. Source: [SCIM adapter](../internal/scim/handler.go).
The pinned `github.com/elimity-com/scim` dependency owns protocol parsing and
[RFC 7643](https://www.rfc-editor.org/rfc/rfc7643) /
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644) serialization. Every endpoint,
including discovery, requires `Authorization: Bearer <KY_SCIM_TOKEN>` and SCIM
must be enabled. Use `application/scim+json` for request/response bodies. Do not send
browser session cookies; otherwise the shared CSRF rule also applies to writes.

SCIM sees only the accounts it created (`scim_managed`, kept when a KyIdentity sign-in
adopts one). Break-glass and other SSO accounts are absent
from lists and filters, 404 by id, and 400 `invalidValue` as group members. SCIM never
grants the `admin` role (400 `invalidValue`; there is no setting to allow it); an account
that is already an admin can still be updated, deactivated or demoted. SCIM accounts take
the issuer `KY_SCIM_ISSUER`. A
`userName` that another account holds in any letter case is 409 `uniqueness`.
`POST /Users` for someone who already signed in through KyIdentity takes that account
over instead: when `externalId` equals the subject of a KyIdentity account SCIM does not
manage yet, or, only when `externalId` is absent or empty, when `userName` names one, the account
becomes SCIM-managed and the create's attributes are applied as a PUT would (an omitted
`roles` keeps the role, and keeping an existing admin's role is no grant); the answer is
201 with the existing `id`, audited as `scim.user.adopt`. The account keeps its KyIdentity
subject and sign-in. Claim and attributes are written in one statement, so a take-over
that is refused (a taken `userName`, or the account changed meanwhile: 409) changes
nothing. An `externalId` whose KyIdentity account SCIM already manages is 409. Local
accounts are never taken over. A nonempty `externalId` that differs from the
username-matched account's KyIdentity subject returns 409 `uniqueness` and changes
nothing; the immutable identity wins over a reused username.

| Method and path | Input | Output |
|---|---|---|
| GET `/scim/v2/ServiceProviderConfig` | None | 200 capabilities and bearer authentication scheme |
| GET `/scim/v2/Schemas` | Optional SCIM query parameters | 200 schema ListResponse |
| GET `/scim/v2/Schemas/{id}` | Schema URN as ID | 200 schema resource |
| GET `/scim/v2/ResourceTypes` | None | 200 resource-type ListResponse |
| GET `/scim/v2/ResourceTypes/{id}` | `User` or `Group` | 200 resource-type description |
| GET `/scim/v2/Users` | `startIndex`, `count`, optional `filter` | 200 user ListResponse |
| POST `/scim/v2/Users` | Core User resource | 201 created User resource |
| POST `/scim/v2/Users/.search` | RFC 7644 SearchRequest | 501; search is not implemented, use GET with `filter` |
| GET `/scim/v2/Users/{id}` | User ID | 200 User resource |
| PUT `/scim/v2/Users/{id}` | Replacement User resource | 200 User resource |
| PATCH `/scim/v2/Users/{id}` | RFC 7644 PatchOp | 200 User resource |
| DELETE `/scim/v2/Users/{id}` | User ID | 204, no body |
| GET `/scim/v2/Groups` | `startIndex`, `count`, optional `filter` | 200 group ListResponse |
| POST `/scim/v2/Groups` | Core Group resource | 201 created Group resource |
| POST `/scim/v2/Groups/.search` | RFC 7644 SearchRequest | 501; search is not implemented, use GET with `filter` |
| GET `/scim/v2/Groups/{id}` | Group ID | 200 Group resource |
| PUT `/scim/v2/Groups/{id}` | Replacement Group resource | 200 Group resource |
| PATCH `/scim/v2/Groups/{id}` | RFC 7644 PatchOp; see limitations below | 200 Group resource |
| DELETE `/scim/v2/Groups/{id}` | Group ID | 204, no body |

List responses have `schemas`, `totalResults`, `startIndex`, `itemsPerPage` and
`Resources`; pagination is one-based and capped at 200 results per page. User
attributes persisted here are `userName`, `displayName`, `emails[].value`,
`roles[].value`, `active` and `externalId`; the first supplied email/role value is
used. A missing role on create, and an empty `roles` value sent in PUT or a roles
replace, mean `user`, so emptying the roles takes the role away; a PUT that omits
`roles` keeps the stored role. `externalId` (the KyIdentity subject adoption matches)
can be set or corrected by PUT or PATCH until a KyIdentity sign-in adopts the account;
after that the account keeps the subject it signs in with. A PUT without `externalId`
keeps the stored one. User resources return those
attributes, `id` and metadata, not passwords. `active:false` maps to local `inactive`.
Changing role/status invalidates sessions. Group resources persist `displayName`,
`externalId` and `members:[{"value":"user-id"}]`, with `id` and metadata on output.
Renaming a group onto a taken `displayName` is 409 `uniqueness`.

Adapter limits matter when configuring a provisioning connector:

- User list filtering accepts exactly one `userName`, `emails`/`emails.value`/`email`
  or `displayName` `eq` comparison with a quoted value and matches that attribute
  exactly, case-insensitively. A blank value or any other filter returns 400
  `invalidFilter`; an `emails` or `displayName` value whose substring matches more
  than 1000 accounts returns 400 `tooMany`.
- Group list filtering accepts exactly one `displayName eq "x"` (exact,
  case-insensitive) or `externalId eq "x"` (exact, case-sensitive) comparison. Any
  other filter returns 400 `invalidFilter`; an `externalId` filter over more than
  1000 groups returns 400 `tooMany`.
- User PATCH supports add/replace of active, displayName, userName, emails and
  roles. Filtered paths such as `emails[type eq "work"].value` or
  `roles[primary eq "True"].value` take one `eq` selector and apply when it matches
  the single stored value (the email is emitted as type `work`, primary; the role as
  primary). A replace whose emails/roles selector matches nothing is 400 `noTarget`;
  a filtered add creates a missing email. Remove clears `emails`, resets `roles` to
  `user`, sets `displayName` back to `userName` and clears `externalId` (an account a
  KyIdentity sign-in adopted keeps its subject). SCIM user writes are applied one at a
  time, so concurrent PATCHes of different attributes all take effect. Paths into attributes not stored
  here (`name.*`, `phoneNumbers`, `addresses`, email/role `type`/`primary`/`display`)
  are ignored with 200.
- Group PATCH applies each op by type to displayName, externalId and members:
  add merges members, remove drops the listed members (or `members[value eq "id"]`,
  or all members when `members` has no value), replace sets them. A member
  sub-attribute path (`members.display`, `members[value eq "id"].display`) or any
  other member filter is 400 `invalidPath`. An unknown member id on create, replace
  or PATCH is 400 `invalidValue`. Either error leaves the group unchanged.
- Cross-resource root list/search has no configured root-query handler; `/scim/v2/Me`
  is 501. Bulk is not enabled. Discover capabilities before using optional operations.

Disabled SCIM returns 403. Missing/invalid bearer returns 401 with
`WWW-Authenticate: Bearer error="invalid_token"`. SCIM errors have the standard Error
schema, `status` (string), `detail` and optional `scimType`. Missing resources return
404; duplicate resources 409 `uniqueness`; invalid protocol input 400.


KyGuard registers the Enterprise User extension
(`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User`). Core `title` and the
extension's `department` and `manager.value` become read-only user attributes
(`source: "scim"`, spec §8.2) that the scorecard filters on as `owner.<key>`. Deleting a
user leaves the accounts it owned unowned.

## Recovery and backups

All routes below require an unrestricted administrator session. Cookie CSRF applies
to every write, including the export download. This is the product's administration
API, not KyRecovery's bearer-token deposit API. No route accepts custodian shares.
Source: [backup handlers](../internal/api/backup_handlers.go).

| Method and path | Input | Successful output |
|---|---|---|
| GET `/api/backup/status` | No body | 200 status object described below |
| POST `/api/backup/drill` | No body | 200 `{passed, checks:[{name,passed,message?}], duration_ms, error_message?}` |
| POST `/api/backup/export-capsule` | No body | 200 sealed bytes, `application/octet-stream`, attachment `<capsule-id>.kycap`, `X-Recovery-Key-ID` header |
| POST `/api/backup/pair-remote` | JSON `{recovery_url, pairing_code}` | 200 `{recovery_key_id, threshold, total_shares}` |
| POST `/api/backup/deposit` | No body; collects the configured local payload | 200 backup result described below |
| DELETE `/api/backup/pairing` | No body | 200 `{"paired":false}` |
| POST `/api/backup/pin-key` | JSON `{public_key, threshold, total_shares}` | 200 `{recovery_key_id, threshold, total_shares}` |
| PUT `/api/backup/schedule` | JSON `{interval_sec}` | 200 stored `{interval_sec}` |

Pairing uses a six-digit code from the KyRecovery administrator. The recovery URL
must be HTTPS; redirects and reserved destinations are refused, with an explicit
opt-in for private/CGNAT LAN destinations. Verify the bootstrap fingerprint out of band.
Manual pinning uses standard Base64 of the 1216-byte suite public key and the ceremony's
topology (`2 <= threshold <= total_shares <= 255`). Pinning, pairing, export and deposit
require the signed recovery key and topology. A missing bootstrap bundle is 412, a key
or topology mismatch is 409, and a failed authority read or verification is 503.
Pins and pairings take a database-wide lock and are read back. Another
replica holding the lock past 10 seconds, or an unconfirmed operation after lock loss, is
503. Some write-once rows may already have committed: inspect status/audit and retry with
the same key and topology to complete them. Pairing/pinning are write-once; unpair deletes only the URL and
sealed token, leaving the pin, receipts and local copies. A KyRecovery administrator
must separately revoke the remote token. See the [operational guide](DISASTER-RECOVERY.md#disaster-recovery).

Pairing refresh commits the URL and sealed token together; a failed write keeps the
previous pairing. Unpair removes both together. Each backup operation reads a coherent
pair, including when another replica changes it. An operation already in flight may
finish with its earlier pairing; unpair does not revoke the remote token.

Schedule seconds must be zero (off) or at least 900; invalid values return 400.
The stored setting overrides the environment default. A drill's HTTP 200 describes
completion of the request, not success of restoration: inspect `passed` and each
check. Drills use a throwaway key and do not prove access to the custodian cards.
Another drill in progress is 409.

Backup results contain `manifest`, `size_bytes`, optional `local_path`, optional
`local_error`, and optional `receipt`. The manifest identifies `capsule_id`,
`service_name`, `app_version`, `created_at`, `payload_hash`, `threshold`,
`total_shares`, `recovery_key_id`, `encapsulated_key` and optional dependency/recipe
metadata. It does not expose the sealed member list. A receipt has `capsule_id`,
`digest`, `size_bytes`, `deposited_at`; the client checks the received SHA-256 digest
against the bytes sent. Timestamps are RFC 3339. Save the receipt for restore
freshness checks. `receipt_unrecorded:true` on a 200 means the remote capsule was
accepted but its local receipt was not recorded; reconcile before claiming a fully
recorded backup. A deposit in flight when the server is told to stop answers 503: the
snapshot or upload is cancelled, the interruption is audited, and the scheduled backup
runs again after the restart. These shared formats are supplied by the pinned ky-primitives module.

Status returns 503 when settings cannot be read or its deadline expires; it never reports
missing pairing or key state based on a failed read. Retry while retaining the last good
status. A successful status always includes `paired`, `key_pinned`, `app_name`, `app_version`,
`allow_private_recovery`, `database_driver` and `members` (payload names).
Conditional fields are `recovery_url`, `recovery_key_id`, `threshold`, `total_shares`,
`recovery_key_error`, `database_path_error` (the SQLite database is not `<KY_DATA_DIR>/ky_server.db`, so nothing is sealed), `last_deposit` (receipt), `local_dir`, `local_keep`,
`local_copies:[{name,size_bytes,created_at}]`, `local_error`, `interval_sec`,
`min_interval_sec` and `next_run_at`. The recovery bearer token is never returned.

On SQLite, capsule creation requires the database at `<KY_DATA_DIR>/ky_server.db`, the only
path a capsule restores; a `KY_DB_DSN` pointing elsewhere refuses to seal (412, failed
drill). On PostgreSQL the database is snapshotted from one read-only transaction into the same
member; a schema with unknown tables, columns or migration history refuses (412, failed
drill) naming the product adapter it needs. Export/deposit return 412 for missing
prerequisites (key, destination, database snapshot, or disallowed private destination as
applicable); a drill without a snapshot returns 200 with `passed:false`. A changed pin or concurrent deposit is 409;
capsule size-cap failure is 413; remote deposit refusal is 502, which may still
report a successful local copy. Other local failures are 500. Pairing with invalid
input or a failed remote claim is 400; unpair while unpaired is 412. Pair, pin and
deposit may finish after the caller disconnects; read status/audit records before
retrying after an interrupted response.

## Command-line interface

Source: [command dispatcher](../cmd/server/main.go). Commands use the same environment
and data directory as the server unless noted. Do not run them against a live data
directory without following the [restore runbook](RESTORE.md). Diagnostic messages
normally go to stderr. Setup/operational failures return a nonzero exit status.

| Invocation after `kyguard-server` | Inputs and effect | Output |
|---|---|---|
| No subcommand | Load environment, open store, serve HTTP and run configured backup schedule. An empty database stays empty: there is no bootstrap admin | Startup/operation logs; listener defaults to `:8080` |
| `migrate-postgres [--source PATH] [--check]` | Stopped SQLite source and empty PostgreSQL target from `KY_MIGRATE_POSTGRES_DSN`; the source directory must be writable (lock and private snapshot); verify a private snapshot and copy transactionally; check-only rolls back target rows. A source pin with no `recovery_public_key` record is recorded from the `recovery.pub` beside the source; a pin without that file is refused before anything is copied | JSON row counts and a cutover reminder on stdout; nonzero on failure |
| `accept-replica-config` | PostgreSQL only (refused on SQLite); under the bootstrap lock, rewrite the shared-configuration fingerprint from this process's environment after a deliberate change; audited as `admin.replica_config_accepted` with the changed field names. A differing `KY_ENCRYPTION_KEY` is refused, never recorded | The changed field names on stdout; never values or fingerprints |
| `init` | Create the internal broker CA (`<data-dir>/broker-ca.key`, 0600, and `broker-ca.crt`); refuses to replace an existing one. Creates no signing key (spec §3.2 rule 2) | `broker_ca_sha256` on stdout |
| `import-bundle --bundle FILE --fingerprint HEX` | Verify the bootstrap bundle from `kyguard-cli init` against the fingerprint the custodians printed and store it once; a different bundle is refused; audited as `trust.bundle_imported` | `deployment_id` and `bootstrap_fingerprint` on stdout |
| `healthcheck [PATH]` | `KY_PORT` (else `PORT`, else 8080), as the server reads it; no data-directory access. GET `http://127.0.0.1:<port><PATH>` (default `/readyz`), no proxy, 4 s timeout. The image's `HEALTHCHECK` and the Compose health check | Exit 0 on 200; otherwise nonzero with the path and status (or the connection error) on stderr |
| `version` | No inputs or data-directory access | Version text on stdout; use the source commit/image digest for exact build identity |
| `break-glass create -username NAME` | Create a break-glass administrator with a generated 24-character password and a new TOTP secret; refused for a taken name, an invalid name or a sixth account. Audited `break_glass.created` (`severity=critical`) | The password and the `otpauth://` provisioning URI on stdout, once; nothing shows them again |
| `break-glass reset-totp -username NAME` | Replace a break-glass account's TOTP secret and revoke its sessions; refused for any other account. Audited `break_glass.totp_reset` | The new provisioning URI on stdout, once |
| `backup-drill` | Collect the payload (SQLite file, or a PostgreSQL snapshot); seal/open with throwaway keys and check restore recipe | Human summary on stdout with PASSED/FAILED and per-check results; exit status 1 when the drill FAILED |
| `export-capsule [-out PATH]` | Require a suite pin matching the signed recovery manifest; default output `<capsule-id>.kycap` | File plus capsule/key/size confirmation on stderr |
| `deposit` | Seal once and deliver to configured destinations | Audit record; remote success logs capsule/time/digest on stderr; failures on stderr; no JSON stdout contract |
| `restore -capsule PATH -to DIRECTORY [-service NAME]` | Read custodian shares from stdin, one `ky2-…` line each; target must be empty; expected service defaults to `KY_APP_NAME`, then `KyGuard` | Authenticated manifest/restore result on stdout; optional terminal prompt on stderr. In the restored database, in one transaction: the backup schedule off (`backup_interval_sec` = 0), every `sessions` row, every CLI login code and every unconsumed broker pairing token deleted, and the `replica_config_fingerprint` row deleted; it prints what it did. The admin turns the schedule back on |

No command takes a secret in argv. Custodian shares are accepted only on stdin. `backup-drill`
exits 1 when the drill FAILED, so cron and monitoring see a failed recovery check. An unknown
subcommand exits 1 without starting the server; there is no top-level help command. Flag-bearing subcommands
support `-h`/`-help` without operating on data.

## Environment configuration

Source: [environment loader](../internal/config/config.go). Unless stated otherwise,
nonempty string values are trimmed; invalid integer values use their default.
Booleans accept `true`, `1`, `yes` or `on` (case-insensitive); other explicitly set
values are false. Environment variables configure the process; there is no `.env`
reader in the binary. The shipped `docker-compose.yml` passes its `.env` to the container
(optional `env_file`), so every variable below can be set there; the values its
`environment` list sets explicitly (`KY_PORT`, `KY_DATA_DIR`, `KY_DB_DRIVER`,
`KY_SSO_ENABLED`, `KY_SCIM_ENABLED`, ...) win over `.env`.

| Variable | Default | Meaning |
|---|---|---|
| `KY_HOST` | `0.0.0.0` | HTTP listener address; use network/proxy controls in production |
| `KY_PORT` / `PORT` | `8080` | Integer listener port; KY_PORT wins |
| `KY_BROWSER_VAULT` | `false` | Enable the [independently deployed browser vault](BROWSER-VAULT.md) on HTTPS with `KY_CAPTCHA_PROVIDER=pow` or `none`. |
| `KY_KYSIGNON_KEYRING_ORG_ID` | empty | Enable the KyIdentity keyring handoff for this opaque organization ID. |
| `KY_APP_URL` | `http://localhost:<port>` | External application origin, redirects and SCIM base URL. Set it to the public URL: behind a proxy that rewrites `Host`, a browser sign-in whose `Origin` matches neither is refused as cross-site |
| `KY_APP_NAME` | `KyGuard` | Application and capsule service identity; preserve it for restore |
| `KY_ENV` | `development` | `production` requires a session secret and defaults to Secure cookies |
| `KY_DB_DRIVER` | `sqlite` | Persistent-file SQLite (`sqlite3` alias) or `postgres` (`postgresql`/`pgx` aliases); other drivers are not implemented |
| `KY_DATA_DIR` | `./data` | Local database/key directory |
| `KY_DB_DSN` | SQLite file under data dir; development PostgreSQL URL when selected | Store connection string; configure production PostgreSQL credentials and TLS explicitly. A SQLite DSN other than `<KY_DATA_DIR>/ky_server.db` disables backups |
| `KY_MIGRATE_POSTGRES_DSN` | Empty | Target DSN read only by `migrate-postgres`; keep in a protected environment file |
| `KY_DB_MAX_OPEN_CONNS` | `25` | Database pool maximum open connections; PostgreSQL requires at least 4 (worker lock, backup-run lock, snapshot transaction, one for requests and probes); lower refuses startup |
| `KY_DB_MAX_IDLE_CONNS` | `5` | Database pool idle connections |
| `KY_BROKER_LISTEN` | `:8443` | Address of the separate broker TLS listener (`/broker/v1/*`). TCP passthrough only: a proxy must never terminate its TLS |
| `KY_BROKER_HOSTNAME` | Empty (listener off) | Hostname brokers dial; the only SAN of the listener certificate, issued from the broker CA at every start, and the host in pairing tokens |
| `KY_MIN_BROKER_VERSION` | `0.1.0` | `min_broker_version`: the channel refuses older brokers with 426 |
| `KY_SESSION_SECRET` | Fresh 32-byte random hex on development SQLite | Required in production and with PostgreSQL; same value on every replica. PoW signing secret; supplied values below 16 bytes fail startup |
| `KY_ENCRYPTION_KEY` | Persistent `<data-dir>/encryption.key` | Exactly 32 bytes as hex or standard Base64; encrypts secrets/pairing token; preserve for restore |
| `KY_COOKIE_SECURE` | true in production or when `KY_APP_URL` starts with `https://` | Secure flag and HSTS response header. `false` with an https `KY_APP_URL` stops startup: its cookies are `__Host-` cookies, which must be Secure |
| `KY_COOKIE_DOMAIN` | Empty (host-only) | Session/CSRF cookie domain, plain HTTP only: set with an https `KY_APP_URL` it stops the server, and every command that loads the configuration, at startup, because the cookies there are `__Host-` cookies, which take no domain. Never give two suite apps the same domain: they all use the cookie names `ky_session` and `ky_csrf`, so each would overwrite the other's sign-in and receive its session token |
| `KY_TRUSTED_PROXIES` | Empty | Comma-separated proxy IPs/CIDRs allowed to supply client forwarding headers; invalid entries and `/0` fail startup. Set it behind a reverse proxy, or every client counts as the proxy for sign-in limits; startup logs a warning when `KY_APP_URL` is https and this is empty |
| `KY_RATE_LIMIT_EXEMPT_NETWORKS` | Empty | Comma-separated office networks (CIDR or single address) whose requests skip the per-address sign-in and password-change limits, up to 300 a minute each across all listed networks, after which the per-address limits apply to them again; per-account limits and the CAPTCHA still apply. Combined with the list an administrator saves under Settings. Ranges broader than /16 (IPv4) or /48 (IPv6), loopback and invalid entries fail startup. List only networks you control, never the reverse proxy, guest Wi-Fi or a VPN exit |
| `KY_SSO_ENABLED` | `true` | Advertised SSO setting; does not by itself configure an identity provider |
| `KY_KYSIGNON_ISSUER` | Empty | KySignOn OIDC issuer |
| `KY_KYSIGNON_CLIENT_ID` | Empty | Registered KySignOn client ID |
| `KY_KYSIGNON_SECRET` | Empty | Registered client secret |
| `KY_KYSIGNON_HMAC_SECRET` | Empty | Deprecated, accepted and ignored; a nonempty value logs a startup warning to migrate KyIdentity to the SCIM connector |
| `KY_SSO_AUTO_PROVISION` | `true` | Allow a validated KySignOn login to create a local user |
| `KY_OIDC_ISSUER`, `KY_OIDC_CLIENT_ID`, `KY_OIDC_SECRET` | Empty | Generic OIDC profile behind `/api/sso/oidc/login` and `/callback` |
| `KY_OIDC_MFA_ACRS` | Empty | Comma- or space-separated acr values that mean MFA for the generic profile; sent as `acr_values` |
| `KY_SCIM_ENABLED` | `true` | Enable authenticated provisioning |
| `KY_SCIM_TOKEN` | Fresh random 24-byte hex on each SQLite load | Provisioning bearer credential; required explicitly with PostgreSQL when SCIM is enabled, identical across replicas |
| `KY_SCIM_ISSUER` | `KY_KYSIGNON_ISSUER` | SSO issuer of SCIM-created accounts; a sign-in from it adopts them by `(issuer, externalId)` |
| `KY_CAPTCHA_PROVIDER` | `pow` | Enforce the built-in login proof-of-work challenge with `pow`. Use `none` to disable enforcement. Vault startup rejects other values. |
| `KY_CAPTCHA_SITE_KEY`, `KY_CAPTCHA_SECRET_KEY` | Empty | Reserved provider configuration; not used by the current PoW verifier |
| `KY_CAPTCHA_POW_DIFFICULTY` | `500000` | Maximum puzzle candidate number; nonpositive values fall back to the default. The default solves in about one second (median) in a desktop browser |
| `KY_BACKUP_DIR` | Empty | Optional local sealed-capsule destination |
| `KY_BACKUP_KEEP` | `7` | Local retention count; must be at least one |
| `KY_BACKUP_DEPOSIT_INTERVAL` | `24h` | Go duration; zero disables; minimum nonzero `15m`; malformed/negative values fail startup |
| `KY_BACKUP_ALLOW_PRIVATE_RECOVERY` | `false` | Permit private/CGNAT HTTPS KyRecovery destinations; loopback/reserved addresses remain refused |

Loading configuration can create the encryption-key file. The fixed read/write
timeouts are 15 seconds, session lifetime seven days and database connection lifetime
15 minutes; these are not environment options. Ordinary requests, including backup status
and management, end after 14 seconds, leaving one second to write an error before the
listener deadline. Only `/api/backup/deposit`, `/api/backup/export-capsule` and
`/api/backup/drill` extend their response write deadline to 16 minutes. On SIGTERM the server drains HTTP for 5 seconds and waits
at most 10 more for interrupted backup work to record its outcome, so a 30-second stop
grace period is enough. The [disaster recovery guide](DISASTER-RECOVERY.md#disaster-recovery) describes
stored schedule precedence, container DNS overrides and backup retention. Compose's
`KY_IMAGE`, `KY_CONTAINER_IP`, `KY_NETWORK_SUBNET` and `KY_DNS` are deployment inputs,
not additional environment-loader options in the binary.

The optional [strong-key configuration](STRONG-CRYPTO.md) supplies the Go runtime
setting `GODEBUG=fips140=on`. It is read by Go, not this environment loader.
Selected mode requires HTTPS OIDC endpoints without redirects; the standard
verifier still checks signatures, issuer, audience, expiry and nonce. In every
mode, JWKS fetching refuses redirects and RSA members below 2048 bits.

## Broker pools and listener

Sources: [broker handlers](../internal/api/broker_handlers.go),
[broker listener](../internal/brokerproto/listener.go). Spec §4.1.

| Route | Authentication and input | Success |
|---|---|---|
| POST `/api/broker-pools` | Administrator; JSON `{"name":"dc1"}`; cookie CSRF applies | 201 pool `{id, name, created_at}`; 409 for a used name |
| POST `/api/broker-pools/{id}/pairing-tokens` | Administrator; cookie CSRF applies; needs `kyguard-server init`, `KY_BROKER_HOSTNAME` and an imported bundle (503 otherwise) | 201 `{"token":"kgp1.…","expires_at"}`: one-time, 10 minutes, stored as a SHA-256 hash; encodes the listener URL, the secret and the broker CA SHA-256 |
| POST `/api/manifests` | Any session; body is one Custodian-signed manifest (≤512 KiB) | 201 `{type, scope_id, epoch, digest}` when new, 200 when already held; 422 `{"code"}` for a manifest that fails verification, a lower epoch (`epoch_rollback`) or a same-epoch fork (`epoch_equivocation`, also audited as `trust.equivocation`); 503 before `import-bundle` |
| POST `/broker/v1/pair` (broker listener) | No client certificate; JSON pairing request with the token secret, an Ed25519 CSR, both broker public keys and its version | 200 broker certificate (`urn:uuid:<broker_id>` URI SAN), CA certificate and bundle; 403 for an unknown, used or expired token. A response that cannot be written leaves the pairing intent `outcome_unknown` (audited); startup and a once-a-minute sweep settle intents pending over 2 minutes the same way |
| GET `/broker/v1/channel` (broker listener) | Internal-CA client certificate of a broker listed `active` with that certificate's SHA-256 in its pool's current manifest; `KyGuard-Broker-Version` header | 101 WebSocket; 403 otherwise; 426 below `KY_MIN_BROKER_VERSION` |

### kyguard-broker

Source: [cmd/broker](../cmd/broker/main.go). State lives in `KYGUARD_BROKER_DIR` (default
`/var/lib/kyguard-broker`): `broker.key` (0600) and `journal.db` (bbolt, 0600, exclusive
lock). The systemd unit is [deploy/broker/kyguard-broker.service](../deploy/broker/kyguard-broker.service).

| Invocation | Effect | Output |
|---|---|---|
| `kyguard-broker pair --token T (--bootstrap-fingerprint HEX \| --bootstrap-bundle FILE)` | Generate the keys locally (or reuse an unpaired key file), pair over the pinned CA and hostname, verify the bundle against the fingerprint and record the pairing; refused when already paired | `broker_id`, `sig_key_id`, `enc_key_id`, `cert_sha256` for the Custodian check |
| `kyguard-broker run` (default) | Hold the control channel, reconnecting with backoff (1 s to 1 min) | Logs |
| `kyguard-broker version` | None | Version |

The token on the command line is one-time and expires after 10 minutes.

### Enrollment (spec §4.5)

Source: [enrollment handlers](../internal/api/enroll_handlers.go).

| Route | Authentication and input | Success |
|---|---|---|
| POST `/api/accounts/{id}/enrollments` | Session (step-up classification pending); JSON `EnrollReservation` from `kyguard-cli`: `request_id` (UUIDv7), `principal_id`, `issued_at` (within 5 minutes), `sig_key_id` and a hybrid signature by that principal's active key; 403 unless the principal is in the current policy's `enroller_principal_ids` | 201 `{operation_id, secret_version, broker_id}`; 409 while a rotation is open on a healthy account or another enrollment holds the lock, or while a restore holds the account until its broker reconciles it. Audited as `vault.enrollment_reserved`. The reservation expires after 15 minutes unless the broker accepts it |
| POST `/api/accounts/{id}/enrollments/{request_id}` | Session; JSON `{"tx", "envelope"}` (base64url canonical bytes) | 202 relayed; 422 `{"code"}` when the transaction or candidate fails verification; 409 without a matching reservation; 503 when the broker is not connected (the candidate is stored; submit again) |
| GET `/api/accounts/{id}/enrollments/{request_id}` | Session | 200 `{"state"}`: `reserved`, `accepted`, `committed`, `failed` or `expired` |

### Transactions and checkout (spec §3.4, §3.6)

Source: [transaction handlers](../internal/api/tx_handlers.go). The Control Plane relays and
holds a mailbox; the broker decides. A delivery is sealed to the requester's key.

| Route | Authentication and input | Success |
|---|---|---|
| POST `/api/accounts/{id}/transactions` | Session; JSON `{"tx"}`: a signed `vault_checkout` or `manual_rotation` | 202 relayed; 422 `{"code"}` on a signature, policy or validity failure, and `unsupported_action` for `standing_release`, which the broker does not run yet; 409 while a restore holds the account until its broker reconciles it; 503 when the broker is not connected. Audited as `vault.transaction_relayed` |
| GET `/api/transactions/{request_id}` | Session | 200 `{"challenge", "purpose", "delivery", "result"}`: the broker's single-use challenge, the checkout wrap, or a refusal code |
| POST `/api/transactions/{request_id}/proof` | Session; JSON `{"proof"}`: a possession proof over the challenge | 202 relayed |
| POST `/api/transactions/{request_id}/checkin` | Session | 202; the broker posts a `checkin` challenge |

The listener is TLS 1.3 only with `X25519MLKEM768` preferred. Startup refuses a broker CA
whose SHA-256 differs from the one any paired broker pinned.

## Browser vault

These routes are enabled by `KY_BROWSER_VAULT=true` on an HTTPS deployment with
[an independent browser client](BROWSER-VAULT.md). The private key and its
wrapping secret never reach these routes.

| Route | Authentication and input | Success |
|---|---|---|
| GET `/api/user/vault-key` | Active SSO session | `{issuer, subject, bundle, manifests}` and the user's `{enrollment, sealed}` when set. Bundle, manifests and enrollment are unpadded base64url of canonical bytes. |
| PUT `/api/user/vault-key` | Active SSO session and five-minute step-up. JSON `{enrollment, sealed}`. The enrollment is a self-signed epoch-1 draft matching the session's issuer and subject. | 204 for creation or an identical retry. 409 on conflicting enrollment. Creation and its audit commit together. |
| GET `/api/accounts/{id}/vault-context` | Active SSO session matching an enroller, user or approver in the account's current policy | `{manifests, target, envelope?, receipts?}` as unpadded base64url. Manifests include the broker pools referenced by this account’s signed policies. The browser verifies them against the pinned bundle. 404 for inaccessible or inactive accounts. |
| POST `/api/sso/kysignon/keyring/start` | Same-origin sign-in JSON `{keyring_pk}` with a canonical X-Wing public key. Needs `KY_KYSIGNON_KEYRING_ORG_ID`. | Authorization URL, state, nonce, redirect URI, issuer and client ID, with an HTTP-only PKCE cookie. |
| POST `/api/sso/kysignon/keyring/exchange` | Same-origin callback JSON `{code, state}` and matching PKCE cookie | Verified issuer, subject and organization, app client ID, nonce and local user ID. Issues the normal pending SSO session. The browser keeps keyring fragments local. |

`sealed` is the version 1 envelope described in [spec §10.1](SPEC.md#101-browser-vault).
The privacy-sensitive responses use `Cache-Control: no-store`. The transaction mailbox
also returns `lease_state` when a lease has been mirrored and `expires_at` for a live
lease. The browser reveals a delivery only during the active lease.

## Inventory and attributes

Source: [inventory handlers](../internal/api/inventory_handlers.go). Spec §8.2, §10. Writes
are administrator only, audited in the same transaction, and use cookie CSRF. Every route
is session class; the writes need a step-up within five minutes (decision 204b).

| Route | Authentication and input | Success |
|---|---|---|
| GET `/api/assets` | Administrator | 200 `[{ID, Name, CreatedAt}]` |
| POST `/api/assets` | Administrator; JSON `{"name"}` (1–128 characters) | 201 asset (UUIDv7 id); audited `inventory.asset_created` |
| POST `/api/accounts` | Administrator; JSON `{"asset_id","name","account_kind":"managed"\|"vaulted","pool_id"?,"owner_user_id"?}`; unknown fields refused | 201 account, status `active`; 400 for an unknown asset, pool or owner; audited `inventory.account_created` |
| GET `/api/accounts?status=active\|decommissioned` | Administrator | 200 inventory rows with that status (default `active`); the way back to a decommissioned account |
| GET `/api/accounts/{id}` | Administrator | 200 `{account, descriptors, attributes}`; descriptors show connector, identity, host, port, the SSH host-key SHA-256 and the SHA-256 of the pinned CA PEM |
| PATCH `/api/accounts/{id}` | Administrator; any of `name`, `owner_user_id` (`""` clears), `status` (`active`\|`decommissioned`); asset, kind and pool never change; only the named fields are written | 200 account; audited `inventory.account_updated` |
| PUT `/api/accounts/{id}/target-descriptor` | Administrator; body is one `TargetDescriptor` (≤64 KiB) for a managed account | 200 `{"digest"}`, stored as canonical JSON; 400 for an out-of-slice descriptor (§3.3) or one naming another deployment, account or asset; 409 when the digest belongs to another account; 413 over 64 KiB; 503 before `import-bundle`; audited `inventory.descriptor_uploaded` |
| GET `/api/attributes` | Any active session | 200 `{"account":[definition],"user":[definition]}` |
| POST `/api/attributes` | Administrator; JSON `{"entity":"account"\|"user","key":"^[a-z][a-z0-9_]{0,63}$","label","type":"string"\|"enum","enum_values"?}` (enum: 1–64 distinct values) | 201 definition, `source: "admin"`; 400 for the SCIM user keys `department`, `manager`, `title`; 409 for a used key |
| PATCH `/api/attributes/{id}` | Administrator; JSON `{"label","enum_values"?}` (omitted keeps the list) | 200; 400 for a SCIM definition; 409 when an enum value still in use would be removed |
| DELETE `/api/attributes/{id}` | Administrator | 204; the values go with it; 400 for a SCIM definition |
| PUT `/api/attributes/{id}/values/{entity_id}` | Administrator; JSON `{"value"}` (≤256 printable characters, `""` clears) | 200; 400 for a SCIM attribute, an enum value outside the list or an unknown account or user; audited `attribute.value_set` |

### Scorecard and jobs (spec §8.1–§8.3, §10)

Source: [report handlers](../internal/api/report_handlers.go), [reporting](../internal/reporting/reporting.go).

| Route | Authentication and input | Success |
|---|---|---|
| GET `/api/reports/scorecard` | Any active session; filters `class`, `health`, `pool`, `attr.<key>`, `owner.<key>` (equality) | 200 `{generated_at, totals:{active, decommissioned, classes, percent, health}, account_attribute_keys, owner_attribute_keys, rows}`; admins see every account, others the accounts they own or are listed on in the current policy |
| GET `/api/reports/scorecard?format=json\|csv` | Same | 200 download (`Content-Disposition: attachment`, `no-store`) with the same rows and totals; CSV has the fixed columns, then `attr.<key>` and `owner.<key>`. Audited `report.exported` (format, row count, filter) before the body is sent; 500 and no body if the audit fails |
| GET `/api/jobs` | Administrator | 200 `{runs, leases}`: the 200 newest rotation runs and checkout leases, open leases first |

### Policy drafts and Custodian signing (spec §3.2, §3.3, §10)

Source: [draft handlers](../internal/api/draft_handlers.go). The Control Plane holds no
signing key: it builds and checks the unsigned object, relays it and admits it only at quorum.

| Route | Authentication and input | Success |
|---|---|---|
| PUT `/api/accounts/{id}/policy-draft` | Administrator (step-up window pending §7.5); JSON policy body: `checkout_mode`, `target_descriptor_digest` (an uploaded descriptor of this account), principal lists, `required_approver_count`, `max_checkout_ttl_seconds`, `rotation_schedule`, `recovery_escrow_enabled`, `auto_standing_release`; kind and pool come from the account | 201 `{id, account_id, epoch, digest}` for the next epoch, replacing any earlier draft and its signatures; 400 for a field the kind forbids or an unknown descriptor; 422 `{"code"}` when it could never be accepted (`unknown_principal`, `unsupported` for `proxy_only`, …). Audited `policy.draft_saved` |
| GET `/api/policy-drafts` | Any session | 200 `[{…draft, account, signatures, status: needs_signatures\|ready\|stale, code?}]` |
| GET `/api/policy-drafts/{id}` | Any session | 200 `{draft, object, target, labels}`: the canonical object to sign, the descriptor it pins and unverified labels |
| POST `/api/policy-drafts/{id}/signatures` | Any session; body is the object with more Custodian signatures | 200 `{accepted:false, signatures}` below quorum; 201 `{accepted:true, epoch, digest}` at quorum, when it is submitted as a manifest and the draft removed (also when that policy was already admitted and only the removal was lost); 409 for another digest or a dropped signature; 422 `{"code"}` for a bad signature. Audited `policy.draft_signed` |
| DELETE `/api/policy-drafts/{id}` | Administrator | 204 |
| GET `/api/principals` | Administrator | 200 `[{principal_id, issuer, subject, active_keys}]` from verified key enrollments |
| GET `/api/trust` | Any session | 200 `{imported, fingerprint, threshold, custodians, escrow_default_enabled}`; the dashboard warns at 1 of 1 |

## Replicas and database migration

[Replication and migration](REPLICAS.md) owns deployment requirements and the cutover runbook.
PostgreSQL login limits/office budgets and CAPTCHA replay records are shared; storage failure
refuses admission. PostgreSQL office-exemption decisions read the current database setting.
SQLite retains local security state and a single-server instance lock. Every server embeds
an elected scheduled worker; no Kubernetes API is required.

`migrate-postgres [--source <SQLite file>] [--check]` requires `KY_MIGRATE_POSTGRES_DSN`
from the environment and stopped servers. The default source is
`<KY_DATA_DIR>/ky_server.db` (`./data/ky_server.db` when unset). Relative source paths resolve
from the command's working directory before the read-only preflight and copy. It verifies a
private snapshot's contents against the empty target before committing, prints JSON row
counts followed by a cutover reminder, and exits
nonzero on failure. `--check` rolls back copied rows but may initialize empty target tables.
Unknown product tables/columns require an adapter. Original SQLite, keys and configuration
stay in place. PostgreSQL capsules snapshot the database from one read-only transaction into
the same `data/ky_server.db` member; an unknown schema answers 412 (`ErrNoDatabaseSnapshot`).
With PostgreSQL, `KY_SESSION_SECRET` and (if SCIM is enabled) `KY_SCIM_TOKEN` must be explicit,
identical across replicas; `KY_DB_MAX_OPEN_CONNS` must be at least 4. On PostgreSQL every
start compares the shared settings with the recorded fingerprint and refuses, naming the
fields, when they differ; `accept-replica-config` records a deliberate change. A replica
writes its missing `recovery.pub` from the pin in the database (`recovery_public_key`
setting, public data) under the `recovery-pin` lock and refuses to start when its file
names another key; a pin no replica has published is reported on the status route
(`recovery_key_error`), at startup and in scheduled-run audit rows, and export/deposit
answer 412 with the repair. Startup removes leftover `snapshot-*` scratch directories.
`docker-compose.replicas.yml` adds `KY_REPLICAS`, `KY_DB_DSN`, `KY_POSTGRES_PASSWORD`,
`KY_ENCRYPTION_KEY`, `KY_PROXY_IP`, `KY_REPLICA_SUBNET`, `KY_EDGE_TRUSTED_PROXIES` (refused
together with `KY_PROXY_BIND`), `KY_PROXY_BIND` and `KY_PROXY_PORT`
([Replicas](REPLICAS.md#compose-replicas-on-one-host)).
