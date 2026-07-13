# Security model

## Threat model

The panel protects administrative operations from unauthenticated clients, non-admitted accounts, cross-site submission, browser-session crossover, secret/token disclosure, malicious SSH-key input, privilege misuse, untrusted proxy headers, reverse-proxy caching of secrets, and mutation without an audit sink. It assumes the host, process memory, reverse proxy, CA material, and Kanidm server are trusted. A stolen panel cookie remains a bearer credential until expiry or logout; TLS and host security are mandatory for hosted use.

## Secret handling and sessions

Kanidm passwords and TOTP values are never retained. UATs, panel session IDs, pre-auth flow tokens, CSRF tokens, cookies, and Authorization headers are excluded from structured logs by design and by reusable redaction helpers. Browser cookies contain only a cryptographically random 256-bit opaque identifier and use `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure` when the external URL is HTTPS.

Authenticated sessions are held in a mutex-protected in-memory map. They include the operator identity, individual UAT, creation/last-activity/absolute-expiry times, and an independent CSRF token. Defaults are a 30-minute idle timeout, 8-hour absolute timeout, and 5-minute pre-auth timeout. Cleanup is periodic and logout deletes only the calling browser's session.

Sensitive Phase 2 actions require Kanidm reauthentication during the previous five minutes. The timestamp is per session, so one browser cannot elevate another. Password/TOTP inputs and flow tokens are discarded. OAuth2 secrets and generated API tokens are non-cacheable response-only values: never fetched on list/detail pages, persisted, placed in URLs, logged, or audited.

The panel deliberately does not use a shared service-account token: doing so would collapse operator identity, make browser isolation impossible, and cause every mutation to run with the same privilege. Kanidm's own ACL evaluation remains authoritative for every request.

## Admission and authorization

Authentication alone is insufficient. At least one exact allowed principal/SPN or group identifier must be configured. `/v1/self` must provide enough information to confirm a match; otherwise admission fails closed. There is no substring matching. Admission permits entry to the UI, while Kanidm ACLs decide each read and mutation. HTTP 403 responses are shown as permission errors and are never bypassed.

## Browser protections

All non-safe requests require an exact Origin match. Authenticated mutations also require the random session CSRF value as a form field. HTMX is used only for safe server-side list filtering. Security headers set a self-only CSP with `frame-ancestors 'none'`, `nosniff`, no-referrer, and a restrictive Permissions Policy. Templates escape Kanidm and operator-controlled values; no Kanidm value is treated as trusted HTML.

Login endpoints have an in-memory five-minute limiter keyed by direct/trusted-forwarded IP plus username and return generic failures. It supplements rather than replaces Kanidm's authentication controls.

## Reverse proxies and TLS

Non-loopback binding requires an explicit external URL. HTTPS is mandatory unless `KANIDM_ADMIN_INSECURE_HTTP=true` is knowingly set. `X-Forwarded-For` affects rate-limit client identity only when the immediate peer matches `KANIDM_ADMIN_TRUSTED_PROXY_CIDRS`; forwarded scheme/host values never override the configured external origin. TLS verification for Kanidm is enabled by default. A custom CA augments the system pool; it does not disable verification.

## Audit behavior

Mutations are checked against an appendable audit file before reaching Kanidm, then receive a success/failure JSONL event containing operator and target identifiers, request ID, safe metadata, and API category. If the audit destination cannot be opened, mutations fail closed while reads continue. The development-only audit-disable setting is explicit. This supplemental file does not replace Kanidm's own audit facilities.

## Known boundaries

Passkeys, WebAuthn/security keys, backup codes, credential changes, password setting, service-account generated passwords, Unix passwords, and OAuth2 compatibility downgrades are unsupported. Operators whose accounts offer only unsupported login methods cannot sign in.

Delete-person behavior was validated against Kanidm 1.10.3's client and recycle lifecycle test: the REST delete moves the entry to Kanidm's recycle bin. The panel does not expose recycle-bin recovery. Email changes, generic attributes, group policy objects, disable operations, and credential workflows are omitted because Phase 1 does not need them or their safe semantics were not part of the narrow validated surface.

IAM tools assembled without careful schema and security-boundary review can silently grant broad privilege, leak bearer tokens, or invent destructive semantics. This project reduces that risk with a pinned schema, explicit client methods, domain conversion, fail-closed admission/audit behavior, and regression tests. It cannot replace Kanidm's authentication correctness, ACLs, server audit, data integrity, TLS configuration, backup strategy, or operational hardening.

SSH input is limited to supported one-line OpenSSH public keys. Private-key headers, bad base64, algorithm/blob mismatches, control characters, and invalid tags are rejected; fingerprints are calculated locally and only tags/fingerprints are audited.

Kanidm 1.10.3 exposes no dedicated Unix-extension removal operation, so removal is absent. Device-flow mutation remains behind Kanidm's `dev-oauth2-device-flow` feature; returned state is displayed but no toggle is offered. Compact API tokens, PKCE disabling, and legacy JWT crypto are intentionally unavailable.
