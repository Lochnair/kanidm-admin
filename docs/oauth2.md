# OAuth2 and OIDC client administration

The panel supports Kanidm 1.12.4 public resource servers and confidential resource servers using HTTP Basic client authentication. Creation sends only the validated `name`, `displayname`, `oauth2_rs_origin_landing`, and default `oauth2_strict_redirect_uri=true` attributes used by the tagged Kanidm client.

## Redirects and settings

Landing and additional origin/redirect URLs must be absolute HTTPS URLs. HTTP is accepted only for `localhost`, `127.0.0.1`, or `::1` additional redirects. Credentials, fragments, malformed URLs, empty values, and exact duplicates are rejected. URLs are not silently canonicalized.

The detail page exposes settings whose PATCH/DELETE representations were confirmed against Kanidm 1.12.4: internal name (rename), display name, landing URL, strict redirect matching, localhost redirects, consent prompt (confidential clients only; enabled by default in Kanidm), preferred short username, and refresh-token expiry (including clearing custom expiry via `DELETE /v1/oauth2/{id}/_attr/oauth2_refresh_token_expiry`).

## PKCE, legacy crypto, cryptographic keys, and client images

- **PKCE toggle**: `PATCH /v1/oauth2/{id}` with `oauth2_allow_insecure_client_disable_pkce` (`true` to disable PKCE, `false` to enforce PKCE). Requires recent reauthentication and, when disabling PKCE, typed confirmation of the client name.
- **Legacy JWT crypto toggle**: `PATCH /v1/oauth2/{id}` with `oauth2_jwt_legacy_crypto_enable` (`true` for RS256, `false` for modern ES256). Requires recent reauthentication and, when enabling legacy crypto, typed confirmation of the client name.
- **Cryptographic key rotation & revocation**: displays keys parsed from `key_internal_data`, rotates via `PATCH /v1/oauth2/{id}` (`key_action_rotate` with an RFC3339 timestamp; `"now"` expands to current UTC RFC3339), and revokes via `PATCH /v1/oauth2/{id}` (`key_action_revoke` with the key ID and typed confirmation). Both require recent reauthentication.
- **Client images**: uploads via `POST /v1/oauth2/{id}/_image` (`multipart/form-data` field `image`) with server-side magic-byte/format validation (`image/png`, `image/jpeg`, `image/gif`, `image/svg+xml`, `image/webp`) and a 256 KB size cap matching Kanidm, and removes via `DELETE /v1/oauth2/{id}/_image`.

## Scopes and claims

Normal and supplemental scope maps use separate dedicated endpoints and forms. Each requires an existing group and unique, non-empty opaque scope strings. Supplemental scopes remain visually distinct because they are not normal requested-scope authorization.

Claim maps require a conservative claim name, source group, non-empty values, and `array`, `csv`, or `ssv`. Kanidm's generic Entry representation does not reliably round-trip the join enum separately, so existing mappings may display their join as server-defined while updates send the selected enum.

## Secrets and device flow

Confidential secrets are retrieved only by an authenticated CSRF-protected POST after per-session recent reauthentication. The response is non-cacheable and the value is never stored or audited. Confidential basic secrets can also be rotated via `PATCH /v1/oauth2/{id}` (`oauth2_rs_basic_secret: []`) with typed confirmation and recent reauthentication.

Kanidm 1.12.4 confirms the `oauth2deviceflowenable` PATCH format, but its CLI and server protocol remain behind `dev-oauth2-device-flow`. The panel displays returned state but omits the toggle rather than presenting a development-gated feature as reliably available.
