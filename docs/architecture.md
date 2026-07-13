# Architecture

kanidm-admin is a server-rendered Go application. The browser never talks directly to Kanidm and never receives a Kanidm User Auth Token (UAT).

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as kanidm-admin
    participant S as In-memory sessions
    participant K as Kanidm 1.10.3
    B->>P: Opaque panel cookie + form/HTMX request
    P->>S: Resolve this browser's session
    S-->>P: This operator's UAT + identity + CSRF
    P->>K: Explicit REST method with that UAT
    K-->>P: Kanidm result governed by Kanidm ACLs
    P-->>B: Escaped HTML (never the UAT)
```

## Authentication and per-session UATs

Login uses `POST /v1/auth` with `init2`, `issue: token`, and `privileged: true`. The panel follows server-provided `choose` and `continue` states for password and password-plus-TOTP. An opaque, short-lived pre-authentication cookie addresses server-side flow state. Passwords and TOTP codes are used for one request and are never retained.

After success, the panel validates the UAT with `/v1/auth/valid`, resolves `/v1/self`, applies the configured exact principal/group admission gate, then creates an independent browser session. Each session stores only its own operator's UAT. There is no process-global token or shared administrator identity.

## Boundaries

- `internal/kanidm`: narrow REST client, wire models, response categories
- `internal/domain`: typed people, group, OAuth2, service-account, API-token, SSH-key, Unix, and identity models plus validation/conversion
- `internal/auth`: stepped authentication and admission checks
- `internal/session`: concurrent in-memory authenticated and pre-auth stores
- `internal/credentialupdate`: isolated transactional credential-flow storage and exact request serialization
- `internal/audit`: append-only JSON Lines mutation audit
- `internal/httpapp`: routes, handlers, CSRF/origin/session middleware, rate limiting
- `web/templates`: templ components and generated Go
- `web/static`: pinned embedded Tabler, HTMX, and minimal application CSS

No generic proxy exists. Every operation maps to a named client method. The client contains no raw, schema, system, domain, SCIM, sync-account, generated-password, or Unix-password routes.

## Domain conversion

Kanidm `Entry.attrs` maps remain inside the client/domain boundary. Phase 2 scalar conversions reject unexpected multiple values. Read-only raw views are available for troubleshooting; generic attribute writes are not exposed.

## Sensitive actions

`POST /v1/reauth` begins Kanidm's password or password-plus-TOTP sequence. The panel stores only a successful timestamp on the calling session. A five-minute guard covers secret reveal, token generation/revocation, and OAuth2/service-account deletion.

Secret actions are authenticated POST responses with CSRF and Origin validation, `Cache-Control: no-store`, and `Pragma: no-cache`. OAuth2 secrets and newly generated API tokens pass directly from Kanidm to one escaped response and never enter redirects, sessions, logs, or audit metadata.

## Local and hosted modes

Local mode defaults to loopback HTTP at `127.0.0.1:8080`. Non-loopback mode requires an external URL and HTTPS unless the explicit unsafe development override is enabled. Cookie security and Origin validation derive from the configured external URL. Forwarded client IP data is accepted only when the direct peer belongs to a configured proxy CIDR.

Templates and static files are compiled into one `CGO_ENABLED=0` executable. Restarting the process intentionally invalidates all browser, pre-authentication, and uncommitted credential-update sessions.

## Credential transactions

Credential recovery has two deliberately separate paths. Native recovery intents return or send a bearer link for Kanidm's `/ui/reset` interface; the panel never exchanges that intent token. Administrator-assisted updates are an explicitly enabled advanced workflow. Kanidm's credential-update token remains only in a dedicated in-memory store, while the browser sees an independent 256-bit opaque flow ID.

Each flow is bound to one panel session, operator, and target person. It has a ten-minute idle timeout and thirty-minute absolute timeout, permits at most one flow per session/target pair, and is best-effort cancelled on explicit cancel, logout, authenticated-session expiry, periodic expiry, and process shutdown. Staged changes become active only after a fresh server status permits commit and Kanidm commit succeeds.

One-time TOTP secrets and backup codes are rendered only in the mutation response that produced them, then removed from cached status. Passwords, TOTP codes, and WebAuthn registration responses are request-local and never enter flow state. Passkey challenges remain only while the corresponding short-lived flow expects registration.

## User sessions and recycle bin

Session administration uses the operator's own UAT to list and revoke Kanidm UAT metadata. `/v1/self/_uat` is used only to identify the current panel-backing Kanidm session when the server makes that reliable. Recycle-bin reads and revival also use the current operator UAT; Kanidm ACLs remain authoritative.
