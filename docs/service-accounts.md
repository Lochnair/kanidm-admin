# Service accounts, API tokens, SSH keys, and Unix attributes

Service-account creation requires name, display name, and an existing managing group because Kanidm 1.10.3 includes `entry_managed_by`. No password or API token is generated automatically. Editing is limited to display name and manager.

## API-token lifecycle

Token metadata comes from `_api_token`. Generation requires a label, an explicit future RFC3339 expiry or explicit no-expiry choice, and recent reauthentication. Read-only is the default; read-write must be selected. Compact mode is unavailable because Phase 2 has no validated operator need for it.

The generated token is shown once in a non-cacheable response and is not retained. Revocation uses the token UUID, never the secret. Creation, revocation, and service-account deletion require CSRF, Origin validation, recent reauthentication, and audit preflight.

## SSH public keys

People and service accounts accept Ed25519, RSA, and NIST P-256/P-384/P-521 ECDSA OpenSSH public keys. Validation rejects private-key headers, multi-line input, malformed base64, unsupported algorithms, algorithm/blob mismatches, and invalid tags. The panel calculates the OpenSSH-style SHA-256 fingerprint locally and audits only tag/fingerprint metadata.

## Unix extension

People and service accounts may be extended with an optional uint32 GID and absolute shell path; groups accept an optional uint32 GID. Zero, negative, overflow, control-character, relative, and traversal-like values are rejected locally. Kanidm remains authoritative for reserved-range policy.

Returned UID, GID, shell, and home-directory values are displayed without invented defaults. Unix passwords and extension removal are absent because the schema exposes no validated dedicated removal operation.
