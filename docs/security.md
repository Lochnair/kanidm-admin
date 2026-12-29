# Security model

## Threat model

The panel protects administrative operations from unauthenticated clients, non-admitted accounts, cross-site submission, browser-session crossover, secret/token disclosure, malicious SSH-key and WebAuthn input, privilege misuse, untrusted proxy headers, reverse-proxy caching of secrets, and mutation without an audit sink. Phase 3 additionally considers recovery-token theft, TOTP-secret and backup-code disclosure, cross-session credential-flow access, stale credential-update tokens, an administrator enrolling their own factor on another person's account, accidental revocation of the current session, and restoration of deleted privileged entries. It assumes the host, process memory, reverse proxy, CA material, and Kanidm server are trusted. A stolen panel cookie remains a bearer credential until expiry or logout; TLS and host security are mandatory for hosted use.

## Secret handling and sessions

Kanidm passwords and TOTP values are never retained. UATs, panel session IDs, pre-auth flow tokens, CSRF tokens, cookies, and Authorization headers are excluded from structured logs by design and by reusable redaction helpers. Browser cookies contain only a cryptographically random 256-bit opaque identifier and use `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure`, and the `__Host-` cookie prefix when the external URL is HTTPS. Pre-authentication entries are bounded in memory (evicting expired and oldest entries at capacity) to prevent unauthenticated memory exhaustion.

Authenticated sessions are held in a mutex-protected in-memory map. They include the operator identity, individual UAT, creation/last-activity/absolute-expiry times, and an independent CSRF token. Defaults are a 30-minute idle timeout, 8-hour absolute timeout, and 5-minute pre-auth timeout. Cleanup is periodic and logout deletes only the calling browser's session.

Sensitive Phase 2 actions require Kanidm reauthentication during the previous five minutes. The timestamp is per session, so one browser cannot elevate another. Password/TOTP inputs and flow tokens are discarded. OAuth2 secrets and generated API tokens are non-cacheable response-only values: never fetched on list/detail pages, persisted, placed in URLs, logged, or audited.

Credential-update sessions use a separate mutex-protected, memory-only store. Flow IDs have 256 bits of cryptographic entropy and are bound to the initiating panel session, operator, and immutable target. Kanidm credential-session tokens never reach the browser. Idle, absolute, logout, authenticated-session-expiry, and shutdown cleanup delete local secrets and best-effort cancel Kanidm transactions. Restarting loses uncommitted work by design.

Recovery intent tokens are bearer secrets shown only in their creation response; the audit contains TTL and expiry but not the token or URL. TOTP seeds/URIs and backup codes use one-time non-cacheable responses and locally generated QR images. Passwords, verification codes, WebAuthn challenges/responses, UATs, credential-session tokens, and flow IDs are excluded from logs and audit metadata. Assisted updates remain disabled unless `KANIDM_ADMIN_ENABLE_ASSISTED_CREDENTIAL_UPDATES=true`.

The panel deliberately does not use a shared service-account token: doing so would collapse operator identity, make browser isolation impossible, and cause every mutation to run with the same privilege. Kanidm's own ACL evaluation remains authoritative for every request.

## Admission and authorization

Authentication alone is insufficient. At least one exact allowed principal/SPN or group identifier must be configured. `/v1/self` must provide enough information to confirm a match; otherwise admission fails closed. There is no substring matching. Admission permits entry to the UI, while Kanidm ACLs decide each read and mutation. HTTP 403 responses are shown as permission errors and are never bypassed.

## Browser protections

All non-safe requests require an exact Origin match. Authenticated mutations also require the random session CSRF value compared in constant time as a form field. HTMX is used only for safe server-side list filtering. Security headers set a self-only CSP with `frame-ancestors 'none'`, `nosniff`, `same-origin` Referrer Policy, a restrictive Permissions Policy, and `Strict-Transport-Security` when served over HTTPS. Templates escape Kanidm and operator-controlled values (including URL path segments); no Kanidm value is treated as trusted HTML.

Login and reauthentication endpoints enforce in-memory five-minute rate limiters keyed both by direct/trusted-forwarded IP and by IP plus principal (with oldest-entry eviction at capacity rather than global lockout), returning generic failures. They supplement rather than replace Kanidm's authentication controls.

## Reverse proxies and TLS

Non-loopback binding requires an explicit external URL. HTTPS is mandatory unless `KANIDM_ADMIN_INSECURE_HTTP=true` is knowingly set. `X-Forwarded-For` affects rate-limit client identity only when the immediate peer matches `KANIDM_ADMIN_TRUSTED_PROXY_CIDRS`; forwarded scheme/host values never override the configured external origin. TLS verification for Kanidm is enabled by default. A custom CA augments the system pool; it does not disable verification.

## Audit behavior

Mutations are checked against an appendable audit file before reaching Kanidm, then receive a success/failure JSONL event containing operator and target identifiers, request ID, safe metadata, and API category. If the audit destination cannot be opened, mutations fail closed while reads continue. The development-only audit-disable setting is explicit. This supplemental file does not replace Kanidm's own audit facilities.

## Phase 3 destructive-action controls

All credential-material staging and commit operations require recent per-session reauthentication, server-side credential-state enforcement, audit preflight, and the applicable explicit confirmations. Flow cancellation remains available to the owning session without forcing reauthentication so uncommitted state can always be discarded. Commit refreshes Kanidm status and trusts only server-side `can_commit`. Passkey enrollment additionally requires a secure browser context and an exact or DNS-label-boundary subdomain relationship between the panel hostname and Kanidm's RP ID; no insecure override exists.

User-session revocation uses the exact UUID and DELETE method validated from the tagged client. If `/v1/self/_uat` proves that the target is the UAT backing the panel session, stronger typed confirmation is required and successful revocation immediately removes the panel session and cookie. Recycle revival requires typed name/UUID confirmation and never exposes permanent deletion.

## Known boundaries

Attested passkey mutation, deprecated security-key enrollment, and OAuth2 compatibility downgrades are unsupported. Deprecated security keys and attested passkeys are read-only when returned. Operators whose accounts offer only unsupported login methods cannot sign in. Service-account password generation requires CSRF validation, recent per-session reauthentication, audit preflight, and one-time `no-store` display; generated passwords are never logged or written to the audit sink.

Delete-person and delete-group behavior was validated against Kanidm 1.12.4: REST delete moves the entry to Kanidm's recycle bin and requires typed confirmation and recent per-session reauthentication. Restoration is available, but restored references and privileges follow Kanidm behavior. Generic attributes and group policy objects remain omitted.

IAM tools assembled without careful schema and security-boundary review can silently grant broad privilege, leak bearer tokens, or invent destructive semantics. This project reduces that risk with a pinned schema, explicit client methods, domain conversion, fail-closed admission/audit behavior, and regression tests. It cannot replace Kanidm's authentication correctness, ACLs, server audit, data integrity, TLS configuration, backup strategy, or operational hardening.

SSH input is limited to supported one-line OpenSSH public keys. Private-key headers, bad base64, algorithm/blob mismatches, control characters, and invalid tags are rejected; fingerprints are calculated locally and only tags/fingerprints are audited.

Kanidm 1.12.4 exposes no dedicated Unix-extension removal operation, so removal is absent. Device-flow mutation remains behind Kanidm's `dev-oauth2-device-flow` feature; returned state is displayed but no toggle is offered. Compact API tokens, PKCE disabling, and legacy JWT crypto are intentionally unavailable.
