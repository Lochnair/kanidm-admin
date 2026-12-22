# Service accounts, API tokens, SSH keys, and Unix attributes

Service-account creation requires name, display name, and an existing managing group because Kanidm 1.12.4 includes `entry_managed_by`. No password or API token is generated automatically. Editing supports name (rename), display name, managing group, email addresses, and account validity (`account_valid_from`, `account_expire`, and immediate epoch lock).

## API-token lifecycle

Token metadata comes from `_api_token` (with Unix-second timestamps on the wire in Kanidm 1.12.4). Generation requires a label, an explicit future RFC3339 expiry or explicit no-expiry choice, and recent reauthentication. Read-only is the default; read-write must be selected. Compact mode is unavailable because there is no validated operator need for it.

The generated token is shown once in a non-cacheable response and is not retained. Revocation uses the token UUID, never the secret. Creation, revocation, validity changes, and service-account deletion require CSRF, Origin validation, recent reauthentication, and audit preflight.

## SSH public keys

People and service accounts accept Ed25519, RSA, NIST P-256/P-384/P-521 ECDSA, and FIDO2 (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) OpenSSH public keys. Validation rejects private-key headers, multi-line input, malformed base64, unsupported algorithms, algorithm/blob mismatches, and invalid tags. The panel calculates the OpenSSH-style SHA-256 fingerprint locally and audits only tag/fingerprint metadata.

## Unix extension

People and service accounts may be extended with an optional uint32 GID and absolute shell path; groups accept an optional uint32 GID. Zero, negative, overflow, control-character, relative, and traversal-like values are rejected locally. Kanidm remains authoritative for reserved-range policy.

Returned UID, GID, shell, and home-directory values are displayed without invented defaults. Unix passwords and extension removal are absent because the schema exposes no validated dedicated removal operation.
