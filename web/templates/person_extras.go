package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

func RadiusCard(id, csrf string) templ.Component {
	data := struct {
		ID, CSRF string
	}{id, csrf}
	return htmlComponent("person-radius", `<div class="card h-100"><div class="card-header"><h2 class="card-title">RADIUS secret</h2></div><div class="card-body"><p class="text-secondary">RADIUS secrets are never loaded on this page. Revealing, generating, or deleting a secret requires recent reauthentication.</p><div class="d-flex flex-wrap gap-2"><form method="post" action="/people/{{path .ID}}/radius/reveal"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn btn-outline-primary">Show secret</button></form><form method="post" action="/people/{{path .ID}}/radius/generate"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn btn-warning">Generate new secret</button></form><form method="post" action="/people/{{path .ID}}/radius/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn btn-outline-danger">Delete secret</button></form></div></div></div>`, data)
}

func ClientCertificateCard(id string, certs []domain.ClientCertificateStatus, unavailable bool, csrf string) templ.Component {
	data := struct {
		ID          string
		Certs       []domain.ClientCertificateStatus
		Unavailable bool
		CSRF        string
	}{id, certs, unavailable, csrf}
	return htmlComponent("person-certificate", `<div class="card h-100"><div class="card-header"><h2 class="card-title">Client certificates</h2></div><div class="card-body">{{if .Unavailable}}<div class="alert alert-warning">Client certificate status is unavailable. Kanidm may have denied permission.</div>{{else if .Certs}}{{range $i, $c := .Certs}}{{if $i}}<hr>{{end}}<dl>{{if $c.UUID}}<dt>UUID</dt><dd><code>{{$c.UUID}}</code></dd>{{end}}{{if $c.Subject}}<dt>Subject</dt><dd>{{$c.Subject}}</dd>{{end}}{{if $c.Issuer}}<dt>Issuer</dt><dd>{{$c.Issuer}}</dd>{{end}}{{if $c.NotBefore}}<dt>Valid from</dt><dd>{{$c.NotBefore}}</dd>{{end}}{{if $c.NotAfter}}<dt>Valid until</dt><dd>{{$c.NotAfter}}</dd>{{end}}{{if $c.FingerprintSHA256}}<dt>SHA-256</dt><dd><code>{{$c.FingerprintSHA256}}</code></dd>{{end}}</dl>{{if $c.CertificatePEM}}<details class="mb-3"><summary>View PEM certificate</summary><pre class="mt-2"><code>{{$c.CertificatePEM}}</code></pre></details>{{end}}{{end}}{{else}}<p class="text-secondary">No client certificates configured.</p>{{end}}<hr><form method="post" action="/people/{{path .ID}}/certificate"><input type="hidden" name="csrf" value="{{.CSRF}}"><label class="form-label required">Upload client certificate (PEM)</label><textarea class="form-control font-monospace mb-2" name="certificate" rows="4" placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----" required></textarea><small class="form-hint mb-2">Public X.509 certificate only; private keys are rejected. Recent reauthentication is required.</small><button class="btn btn-primary mt-2">Register certificate</button></form></div></div>`, data)
}

func ApplicationPasswordsCard(id string, passwords []domain.ApplicationPassword, unavailable bool, apps []domain.ScimApplication, csrf string) templ.Component {
	data := struct {
		ID          string
		Passwords   []domain.ApplicationPassword
		Unavailable bool
		Apps        []domain.ScimApplication
		CSRF        string
	}{id, passwords, unavailable, apps, csrf}
	return htmlComponent("person-app-passwords", `<div class="card"><div class="card-header"><h2 class="card-title">Application passwords</h2></div><div class="card-body">{{if .Unavailable}}<div class="alert alert-warning">Application passwords are unavailable. Kanidm may have denied SCIM read permission.</div>{{else if not .Passwords}}<p class="text-secondary">No application passwords configured.</p>{{else}}<div class="table-responsive mb-3"><table class="table table-sm"><thead><tr><th>Label</th><th>Password UUID</th><th>Application UUID</th><th class="w-1"></th></tr></thead><tbody>{{range .Passwords}}<tr><td>{{.Label}}</td><td><code>{{.UUID}}</code></td><td>{{if .ApplicationUUID}}<code>{{.ApplicationUUID}}</code>{{else}}—{{end}}</td><td><form method="post" action="/people/{{path $.ID}}/applications/passwords/{{path .UUID}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><button class="btn btn-sm btn-outline-danger">Delete</button></form></td></tr>{{end}}</tbody></table></div>{{end}}<hr><form method="post" action="/people/{{path .ID}}/applications/passwords"><input type="hidden" name="csrf" value="{{.CSRF}}"><div class="row g-2"><div class="col-md-6"><label class="form-label required">Application UUID</label>{{if .Apps}}<select class="form-select mb-2" name="application_uuid" required><option value="">Choose an application…</option>{{range .Apps}}<option value="{{.ID}}">{{.DisplayName}} ({{.ID}})</option>{{end}}</select>{{else}}<input class="form-control font-monospace mb-2" name="application_uuid" placeholder="00000000-0000-0000-0000-000000000000" required>{{end}}</div><div class="col-md-6"><label class="form-label required">Label</label><input class="form-control mb-2" name="label" maxlength="128" placeholder="IMAP client on laptop" required></div></div><small class="form-hint mb-2">Generated application passwords are shown once. Recent reauthentication is required.</small><button class="btn btn-primary mt-2">Create application password</button></form></div></div>`, data)
}
