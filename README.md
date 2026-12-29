# kanidm-admin

kanidm-admin is a small, security-conscious web panel for routine Kanidm 1.12.4 administration. It is a server-rendered Go application using templ, HTMX, and pinned Tabler assets. The production artifact is one `CGO_ENABLED=0` native executable.

It is not a general IAM platform, Keycloak/authentik replacement, REST explorer, local identity database, or credential-management tool.

## Features

- Native Kanidm stepped login: password and password + TOTP
- Exact principal/SPN and group admission gates
- Isolated, in-memory, per-browser sessions with one operator UAT each
- Real server status, visible people/group counts, and session context
- People list/filter/sort, create, detail, rename/display-name/legal-name/email edit, account validity (valid-from, expiry, immediate epoch lock), and recycle-bin deletion with typed confirmation
- Group list/filter/sort, create, detail, rename/description/email/entry-manager edit, member add/remove, and recycle-bin deletion with typed confirmation
- CSRF and Origin protection on mutations
- Append-only JSONL supplemental mutation audit
- Embedded Tabler 1.4.0 and HTMX 2.0.10; no runtime CDN or Node dependency
- OAuth2/OIDC public and confidential client administration with rename, scopes, claims, redirects, deliberate secret reveal and rotation, and deletion
- Service-account administration with rename, email, validity, one-time password generation, session revocation, and one-time API-token generation and revocation
- SSH public-key validation (including FIDO2 `sk-*` keys) and local SHA-256 fingerprints for people and service accounts
- Unix extension for people, groups, and service accounts without Unix-password controls
- Per-session five-minute recent reauthentication for sensitive actions
- Person credential status and native Kanidm recovery-link/email intents
- Optional transactional administrator-assisted password, TOTP, backup-code, and passkey updates
- Kanidm user-session listing and revocation
- Recycle-bin inspection and restoration

Administrator-assisted credential changes are disabled by default; native Kanidm recovery intents are the recommended recovery path. Service-account password generation is protected by CSRF, recent per-session reauthentication, audit logging, and one-time `no-store` display. The panel does not edit arbitrary attributes or expose raw endpoints.

## Authentication and isolation

The panel calls Kanidm's `POST /v1/auth` flow for the operator's own account, validates the returned UAT, resolves `/v1/self`, and applies the configured admission gate. The UAT remains server-side inside that browser's opaque panel session. A second browser gets a different opaque cookie, CSRF value, identity, and UAT. No administrator token is shared between users.

Kanidm ACLs remain authoritative. Panel admission does not grant rights that Kanidm denies.

## Requirements and build

- Go 1.26.4 or compatible
- A reachable Kanidm 1.12.4 server
- At least one allowed principal/SPN or group

```sh
make generate
make fmt
make vet
make test
make build
```

The generated templ Go file is committed. `make cross-build` creates Linux and macOS amd64/arm64 binaries under `dist/`.

## Local use

Loopback HTTP is the safe default:

```sh
export KANIDM_ADMIN_KANIDM_URL=https://idm.example.test
export KANIDM_ADMIN_ALLOWED_PRINCIPALS=admin@example.test
export KANIDM_ADMIN_AUDIT_LOG="$PWD/kanidm-admin-audit.jsonl"
make run
```

Open `http://127.0.0.1:8080`. Use the exact SPN/name or exact `memberof` identifier returned by Kanidm when configuring admission; there is no substring matching.

For a private CA, set `KANIDM_ADMIN_CA_FILE=/path/to/ca.pem`. The CA is added to normal system trust validation. `KANIDM_ADMIN_INSECURE_SKIP_VERIFY=true` is a loud development-only escape hatch and must not be used in production.

## Configuration

Environment variables have matching kebab-case command-line flags (for example `KANIDM_ADMIN_KANIDM_URL` → `--kanidm-url`). Comma-separated values are trimmed but otherwise matched exactly.

| Variable | Default | Purpose |
|---|---:|---|
| `KANIDM_ADMIN_LISTEN` | `127.0.0.1:8080` | Listen address |
| `KANIDM_ADMIN_EXTERNAL_URL` | local listen URL | Canonical browser origin; required off loopback |
| `KANIDM_ADMIN_KANIDM_URL` | required | Kanidm base URL |
| `KANIDM_ADMIN_ALLOWED_PRINCIPALS` | required unless groups set | Exact comma-separated principal/SPN gate |
| `KANIDM_ADMIN_ALLOWED_GROUPS` | required unless principals set | Exact comma-separated `memberof` gate |
| `KANIDM_ADMIN_SESSION_IDLE_TIMEOUT` | `30m` | Idle expiry |
| `KANIDM_ADMIN_SESSION_ABSOLUTE_TIMEOUT` | `8h` | Absolute expiry |
| `KANIDM_ADMIN_PREAUTH_TIMEOUT` | `5m` | Incomplete-login expiry |
| `KANIDM_ADMIN_AUDIT_LOG` | `kanidm-admin-audit.jsonl` | Append-only JSONL path |
| `KANIDM_ADMIN_AUDIT_DISABLED` | `false` | Development-only audit disable |
| `KANIDM_ADMIN_ENABLE_ASSISTED_CREDENTIAL_UPDATES` | `false` | Enable advanced transactional administrator-assisted credential changes |
| `KANIDM_ADMIN_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |
| `KANIDM_ADMIN_TRUSTED_PROXY_CIDRS` | empty | Direct peers trusted for forwarded client IP |
| `KANIDM_ADMIN_CA_FILE` | empty | Additional CA PEM |
| `KANIDM_ADMIN_TLS_CERT`, `KANIDM_ADMIN_TLS_KEY` | empty | Optional direct TLS pair |
| `KANIDM_ADMIN_INSECURE_HTTP` | `false` | Development-only non-loopback HTTP override |
| `KANIDM_ADMIN_INSECURE_SKIP_VERIFY` | `false` | Development-only Kanidm TLS bypass |

No password, TOTP seed/code, UAT, or permanent operator token is accepted through configuration.

## Hosted behind a reverse proxy

Use a stable HTTPS external URL and keep the upstream hop private:

```sh
KANIDM_ADMIN_LISTEN=0.0.0.0:8080
KANIDM_ADMIN_EXTERNAL_URL=https://kanidm-admin.example.test
KANIDM_ADMIN_TRUSTED_PROXY_CIDRS=10.20.0.0/16
KANIDM_ADMIN_KANIDM_URL=https://idm.example.test
KANIDM_ADMIN_ALLOWED_GROUPS=idm_admins@example.test
KANIDM_ADMIN_AUDIT_LOG=/var/lib/kanidm-admin/audit.jsonl
```

The proxy must terminate HTTPS, restrict direct upstream access, preserve the configured host/origin, and set forwarded client IP only from a trusted address. Forwarded scheme/host values are never blindly trusted. Secure-cookie and Origin behavior derives from `KANIDM_ADMIN_EXTERNAL_URL`.

## Container

```sh
docker build --build-arg VERSION=0.1.0 -t kanidm-admin:0.1.0 .
docker run --read-only --tmpfs /tmp \
  -p 127.0.0.1:8080:8080 \
  -v "$PWD/audit:/var/lib/kanidm-admin" \
  -e KANIDM_ADMIN_EXTERNAL_URL=https://kanidm-admin.example.test \
  -e KANIDM_ADMIN_KANIDM_URL=https://idm.example.test \
  -e KANIDM_ADMIN_ALLOWED_GROUPS=idm_admins@example.test \
  kanidm-admin:0.1.0
```

The runtime is distroless and non-root. Mount the audit directory writable and mount a CA file read-only when needed. The image health check calls the binary's local `/healthz` probe.

## Real-server validation checklist

1. Start on loopback with an allowed test administrator and a writable audit path.
2. Sign in once with password and once with password + TOTP where available.
3. Confirm a non-admitted Kanidm user is denied after valid authentication.
4. Open two private browser profiles as different users; verify identity/data separation and independent logout.
5. Confirm dashboard health and counts reflect objects visible under each operator's Kanidm ACLs.
6. Create a uniquely named temporary person, change only its display name, then delete it and confirm it appears in Kanidm's recycle bin using Kanidm tooling.
7. Create a temporary group, add/remove the temporary person, then clean it up with Kanidm tooling if desired.
8. Cause a Kanidm ACL denial and verify the panel shows a permission error.
9. Make the audit path unwritable and verify reads continue while a mutation is blocked.
10. Inspect structured/application audit logs and browser storage; verify credentials, UATs, session IDs, and CSRF values are absent.
11. Create temporary public and confidential OAuth2 clients; verify strict redirects, mappings, deliberate secret reveal, and cleanup.
12. Create a temporary service account; generate a short-lived read-only API token, copy it once, revoke by UUID, and delete the account.
13. Add/remove an Ed25519 SSH key on a test person and service account; compare the fingerprint with `ssh-keygen -lf`.
14. Extend temporary person, group, and service-account entries with Unix attributes and confirm returned values.
15. Use two browser profiles and confirm recent authentication and secret responses never cross sessions.
16. Create a native recovery link and verify it targets the configured Kanidm `/ui/reset` page and is not revealable again.
17. With assisted updates explicitly enabled, stage and cancel a test-account credential change, then stage and commit one while physically controlling the test account.
18. List and revoke a disposable Kanidm user session; verify current-session revocation immediately logs the panel out.
19. Delete and restore a disposable entry through Recycle Bin.

See [architecture](docs/architecture.md), [security](docs/security.md), [credential administration](docs/credentials.md), [session administration](docs/sessions.md), [recycle-bin restoration](docs/recycle-bin.md), [OAuth2 administration](docs/oauth2.md), and [service accounts, SSH, and Unix](docs/service-accounts.md). The pinned source schema is preserved unchanged at `docs/kanidm-openapi-1.12.4.json`.
