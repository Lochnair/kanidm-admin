# Credential administration

## Recovery intents are the default

The recommended workflow creates a short-lived recovery link or asks Kanidm to email one. The link always uses the configured Kanidm base URL and `/ui/reset`; it never uses the panel's hostname. The target person controls password, TOTP, passkey, and backup-code material in Kanidm's native reset UI. The panel does not exchange the intent token.

A generated link is a bearer recovery secret. It appears only in the POST response that created it, with `Cache-Control: no-store` and `Pragma: no-cache`. It is absent from redirects, panel sessions, credential flows, logs, and audit records. Only the requested TTL and returned expiry are audited. Email requests support Kanidm's default account destination or an explicitly confirmed alternate address; the audit stores only a redacted destination.

## Administrator-assisted updates

Set `KANIDM_ADMIN_ENABLE_ASSISTED_CREDENTIAL_UPDATES=true` to expose this advanced workflow. The default is false, and every direct handler rejects requests while disabled. Use it only for physically present recovery, test-account provisioning, or immediate credential removal. The operator may see or control sensitive material and could otherwise enroll their own factor on another person's account.

Starting requires recent reauthentication and typed target confirmation. Kanidm returns a credential-session token plus status. The token stays in a dedicated memory-only store; the browser receives a separate random flow ID. Each flow belongs to exactly one panel session and target and expires after ten idle minutes or thirty total minutes.

Updates are transactional. Password, TOTP, backup-code, and passkey operations are staged. The page displays Kanidm's `Modifiable`, `DeleteOnly`, `AccessDeny`, or `PolicyDeny` state. Commit refreshes status, requires `can_commit=true`, recent authentication, typed confirmation, and an audit preflight. Closing a page never commits. Cancel calls Kanidm and deletes local state even if remote cancellation fails after audit preflight.

These modification states come from the assisted credential-update transaction status. The ordinary credential-status endpoint does not provide equivalent mutation authorization, so the panel never infers it from credential presence.

## Secret handling

- Password quality checking does not set the password. The candidate must be entered again; no password is stored in a flow, response, flash, log, or audit event.
- TOTP uses the account, issuer, secret bytes, algorithm, digits, and step returned by Kanidm. The QR is generated locally. The URI and seed are shown once and then cleared from cached status.
- SHA-1 compatibility is never accepted silently. Kanidm's `TotpInvalidSha1` state exposes a separate warned action.
- Backup-code generation warns that earlier codes may be invalidated. Codes are shown once, are non-cacheable, and are removed from cached state after rendering.
- WebAuthn challenges and responses are never logged. Registration payload shape and size are validated before forwarding.

## Passkey origin constraints

WebAuthn requires a secure context: HTTPS, except browser-recognized localhost development. The backend and browser require the panel hostname to equal the challenge RP ID or be its DNS subdomain at a label boundary. `admin.idm.example` may use RP ID `idm.example`; `evilidm.example` may not. IP/RP combinations are rejected. There is no override.

Localhost can enroll only when the RP ID is also compatible with localhost; it cannot relay registration for a remote Kanidm RP ID. When incompatible, use a native recovery link. Passkey removal remains available. Attested-passkey and deprecated security-key mutation are unsupported; Unix passwords and SSH changes through credential sessions are also intentionally absent.

Kanidm 1.10.3's non-transactional credential-status response exposes passkey labels but not each passkey UUID. The panel does not invent UUIDs; exact passkey UUIDs appear when Kanidm returns them in an assisted transaction status.
