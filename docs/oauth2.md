# OAuth2 and OIDC client administration

The panel supports Kanidm 1.10.3 public resource servers and confidential resource servers using HTTP Basic client authentication. Creation sends only the validated `name`, `displayname`, `oauth2_rs_origin_landing`, and default `oauth2_strict_redirect_uri=true` attributes used by the tagged Kanidm client.

## Redirects and settings

Landing and additional origin/redirect URLs must be absolute HTTPS URLs. HTTP is accepted only for `localhost`, `127.0.0.1`, or `::1` additional redirects. Credentials, fragments, malformed URLs, empty values, and exact duplicates are rejected. URLs are not silently canonicalized.

The detail page exposes settings whose PATCH representation was confirmed in the 1.10.3 client: strict redirect matching, localhost redirects, consent prompt, preferred short username, and refresh-token expiry. Disabling PKCE and enabling legacy JWT crypto are absent.

## Scopes and claims

Normal and supplemental scope maps use separate dedicated endpoints and forms. Each requires an existing group and unique, non-empty opaque scope strings. Supplemental scopes remain visually distinct because they are not normal requested-scope authorization.

Claim maps require a conservative claim name, source group, non-empty values, and `array`, `csv`, or `ssv`. Kanidm's generic Entry representation does not reliably round-trip the join enum separately, so existing mappings may display their join as server-defined while updates send the selected enum.

## Secrets and device flow

Confidential secrets are retrieved only by an authenticated CSRF-protected POST after per-session recent reauthentication. The response is non-cacheable and the value is never stored or audited.

Tagged 1.10.3 source confirms the `oauth2deviceflowenable` PATCH format, but its CLI and server protocol remain behind `dev-oauth2-device-flow`. Phase 2 displays returned state but omits the toggle rather than presenting a development-gated feature as reliably available.
