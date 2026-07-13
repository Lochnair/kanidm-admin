# User-session administration

The person Sessions page lists only metadata from Kanidm's `UatStatus`: account UUID, session UUID, issued time, expiry/revocation state, and read-only/read-write/privilege-capable purpose. Bearer UAT contents are never rendered.

Revocation requires recent reauthentication, CSRF and Origin validation, audit preflight, and confirmation matching the exact session UUID. The client uses `DELETE /v1/account/{id}/_user_auth_token/{token_id}`, matching the tagged Kanidm 1.10.3 client despite misleading generated operation metadata.

The panel calls `/v1/self/_uat` to identify the UAT backing the current panel session. When the selected UUID is reliably current, the page displays a stronger warning and requires the operator principal as an additional typed confirmation. After successful revocation, the panel session and cookie are immediately deleted and the browser returns to login. If current-session identity cannot be determined, the panel does not guess and warns that any revocation may end the login.

Every request uses the current operator's own UAT. Kanidm ACLs decide whether another person's sessions may be listed or revoked.
