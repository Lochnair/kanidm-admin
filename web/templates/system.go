package templates

import (
	"encoding/json"
	"fmt"
	"html/template"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

var systemTemplateFuncs = template.FuncMap{
	"optUint32":   formatOptionalUint32,
	"optUint32In": formatOptionalUint32Input,
	"boolIsTrue":  boolIsTrue,
	"boolIsFalse": boolIsFalse,
}

type SystemTab struct {
	ID    string
	Label string
	Href  string
}

// SystemTabs defines the sub-navigation tabs under /system.
var SystemTabs = []SystemTab{
	{ID: "domain", Label: "Domain", Href: "/system/domain"},
	{ID: "security", Label: "Security & Lists", Href: "/system/security"},
	{ID: "features", Label: "Features", Href: "/system/features"},
	{ID: "messages", Label: "Message Queue", Href: "/system/messages"},
	{ID: "applications", Label: "Applications", Href: "/system/applications"},
	{ID: "sync", Label: "Sync Accounts", Href: "/system/sync"},
	{ID: "graph", Label: "Graph", Href: "/system/graph"},
	{ID: "identify-user", Label: "Identify User", Href: "/system/identify-user"},
}

type SystemDomainData struct {
	LayoutData
	Tabs      []SystemTab
	ActiveTab string
	Domain    domain.DomainInfo
	Raw       string
}

type SystemSecurityData struct {
	LayoutData
	Tabs               []SystemTab
	ActiveTab          string
	Badlist            []string
	BadlistUnavailable bool
	BadlistError       string
	DeniedNames        []string
	DeniedUnavailable  bool
	DeniedError        string
}

type SystemFeaturesData struct {
	LayoutData
	Tabs      []SystemTab
	ActiveTab string
	Features  []domain.ServerFeature
}

const systemHeaderHTML = `<div class="page-header mb-3">
	<h1 class="page-title">System Configuration</h1>
	<ul class="nav nav-tabs mt-2" aria-label="System sections">
		{{range .Tabs}}
		<li class="nav-item">
			<a class="nav-link{{if eq $.ActiveTab .ID}} active{{end}}" href="{{.Href}}">{{.Label}}</a>
		</li>
		{{end}}
	</ul>
</div>`

func formatOptionalUint32(v *uint32) string {
	if v == nil {
		return "—"
	}
	return fmt.Sprintf("%d", *v)
}

func formatOptionalUint32Input(v *uint32) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%d", *v)
}

func boolIsTrue(v *bool) bool {
	return v != nil && *v
}

func boolIsFalse(v *bool) bool {
	return v != nil && !*v
}

func SystemDomain(data SystemDomainData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "domain"
	raw, _ := json.MarshalIndent(data.Domain.Attrs, "", "  ")
	data.Raw = string(raw)
	return withLayout(data.LayoutData, "system-domain", systemHeaderHTML+`
<div class="row g-3">
	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">Domain Overview</h2></div>
			<div class="card-body">
				<dl class="row mb-0">
					<dt class="col-sm-5">Domain name</dt><dd class="col-sm-7"><code>{{if .Domain.Name}}{{.Domain.Name}}{{else}}—{{end}}</code></dd>
					<dt class="col-sm-5">Display name</dt><dd class="col-sm-7">{{if .Domain.DisplayName}}{{.Domain.DisplayName}}{{else}}—{{end}}</dd>
					<dt class="col-sm-5">Domain UUID</dt><dd class="col-sm-7"><code>{{if .Domain.DomainUUID}}{{.Domain.DomainUUID}}{{else}}—{{end}}</code></dd>
					<dt class="col-sm-5">Domain level</dt><dd class="col-sm-7">{{optUint32 .Domain.Level}}</dd>
					<dt class="col-sm-5">Development taint</dt><dd class="col-sm-7">{{if boolIsTrue .Domain.DevelopmentTaint}}Yes{{else if boolIsFalse .Domain.DevelopmentTaint}}No{{else}}—{{end}}</dd>
					<dt class="col-sm-5">Instance logo</dt><dd class="col-sm-7">{{if .Domain.HasImage}}<span class="badge bg-green-lt">Custom logo configured</span>{{else}}<span class="badge bg-secondary-lt">Default logo</span>{{end}}</dd>
				</dl>
			</div>
		</div>

		<div class="card mt-3">
			<div class="card-header"><h2 class="card-title">General Settings</h2></div>
			<div class="card-body">
				<form method="post" action="/system/domain/displayname" class="mb-4">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="domain-displayname">Domain display name</label>
					<div class="input-group">
						<input class="form-control" id="domain-displayname" name="display_name" value="{{.Domain.DisplayName}}" maxlength="256" required>
						<button class="btn btn-primary" type="submit">Update</button>
					</div>
				</form>

				<div class="d-flex justify-content-between align-items-center border-top pt-3 mb-3">
					<div>
						<div class="fw-semibold">Account recovery</div>
						<div class="text-secondary small">Allow users who forgot their credentials to request a reset link via email.</div>
						<div class="mt-1">Status: {{if boolIsTrue .Domain.AllowAccountRecovery}}<span class="badge bg-green-lt">Enabled</span>{{else if boolIsFalse .Domain.AllowAccountRecovery}}<span class="badge bg-secondary-lt">Disabled</span>{{else}}<span class="badge bg-secondary-lt">Default (Disabled)</span>{{end}}</div>
					</div>
					<form method="post" action="/system/domain/account-recovery" class="ms-3">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						{{if boolIsTrue .Domain.AllowAccountRecovery}}
						<input type="hidden" name="allow" value="false">
						<button class="btn btn-outline-secondary btn-sm" type="submit">Disable</button>
						{{else}}
						<input type="hidden" name="allow" value="true">
						<button class="btn btn-primary btn-sm" type="submit">Enable</button>
						{{end}}
					</form>
				</div>

				<div class="d-flex justify-content-between align-items-center border-top pt-3">
					<div>
						<div class="fw-semibold">Easter eggs</div>
						<div class="text-secondary small">Seasonal icons and birthday surprises in the Kanidm web UI.</div>
						<div class="mt-1">Status: {{if boolIsTrue .Domain.AllowEasterEggs}}<span class="badge bg-green-lt">Enabled</span>{{else if boolIsFalse .Domain.AllowEasterEggs}}<span class="badge bg-secondary-lt">Disabled</span>{{else}}<span class="badge bg-secondary-lt">Default</span>{{end}}</div>
					</div>
					<form method="post" action="/system/domain/easter-eggs" class="ms-3">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						{{if boolIsTrue .Domain.AllowEasterEggs}}
						<input type="hidden" name="allow" value="false">
						<button class="btn btn-outline-secondary btn-sm" type="submit">Disable</button>
						{{else}}
						<input type="hidden" name="allow" value="true">
						<button class="btn btn-primary btn-sm" type="submit">Enable</button>
						{{end}}
					</form>
				</div>
			</div>
		</div>

		<div class="card mt-3">
			<div class="card-header"><h2 class="card-title">Instance Logo</h2></div>
			<div class="card-body">
				<p class="text-secondary small">Upload a PNG, JPEG, GIF, WebP, or SVG image (maximum 256 KB) to display as the Kanidm instance logo.</p>
				<form method="post" action="/system/domain/image" enctype="multipart/form-data" class="mb-3">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<div class="input-group">
						<input class="form-control" type="file" name="image" accept=".png,.jpg,.jpeg,.gif,.webp,.svg,image/png,image/jpeg,image/gif,image/webp,image/svg+xml" required>
						<button class="btn btn-primary" type="submit">Upload logo</button>
					</div>
				</form>
				<form method="post" action="/system/domain/image/delete">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<button class="btn btn-outline-danger btn-sm" type="submit">Remove custom logo</button>
				</form>
			</div>
		</div>
	</div>

	<div class="col-lg-6">
		<div class="card">
			<div class="card-header"><h2 class="card-title">LDAP Configuration</h2></div>
			<div class="card-body">
				<form method="post" action="/system/domain/ldap-basedn" class="mb-4">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="ldap-basedn">LDAP Base DN</label>
					<div class="input-group">
						<input class="form-control" id="ldap-basedn" name="ldap_basedn" value="{{.Domain.LDAPBaseDN}}" placeholder="dc=example,dc=com" required>
						<button class="btn btn-primary" type="submit">Update</button>
					</div>
					<div class="form-hint">Must use <code>dc=</code>, <code>o=</code>, or <code>ou=</code> alphanumeric components. Takes effect after a server restart.</div>
				</form>

				<form method="post" action="/system/domain/ldap-queryable-attrs" class="mb-4 border-top pt-3">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="ldap-max-attrs">Max queryable LDAP attributes per operation</label>
					<div class="input-group">
						<input class="form-control" id="ldap-max-attrs" name="max_queryable_attrs" type="number" min="1" value="{{optUint32In .Domain.LDAPMaxQueryableAttrs}}" placeholder="16" required>
						<button class="btn btn-primary" type="submit">Update</button>
					</div>
				</form>

				<div class="d-flex justify-content-between align-items-center border-top pt-3">
					<div>
						<div class="fw-semibold">Allow UNIX password bind via LDAP</div>
						<div class="text-secondary small">Keep disabled unless legacy LDAP clients specifically require UNIX password binds.</div>
						<div class="mt-1">Status: {{if boolIsTrue .Domain.LDAPAllowUnixPWBind}}<span class="badge bg-yellow-lt">Enabled</span>{{else if boolIsFalse .Domain.LDAPAllowUnixPWBind}}<span class="badge bg-green-lt">Disabled</span>{{else}}<span class="badge bg-secondary-lt">Default (Disabled)</span>{{end}}</div>
					</div>
					<form method="post" action="/system/domain/ldap-unix-pw-bind" class="ms-3">
						<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
						{{if boolIsTrue .Domain.LDAPAllowUnixPWBind}}
						<input type="hidden" name="allow" value="false">
						<button class="btn btn-outline-secondary btn-sm" type="submit">Disable</button>
						{{else}}
						<input type="hidden" name="allow" value="true">
						<button class="btn btn-warning btn-sm" type="submit">Enable</button>
						{{end}}
					</form>
				</div>
			</div>
		</div>

		<div class="card border-danger mt-3">
			<div class="card-header"><h2 class="card-title text-danger">Emergency Domain Key Revocation</h2></div>
			<div class="card-body">
				<div class="alert alert-danger" role="alert">
					<strong>Danger:</strong> Revoking a domain signing key immediately invalidates <strong>all user sessions</strong> across this Kanidm instance and forces every user (including administrators) to sign in again.
				</div>
				{{if .Domain.SigningKeys}}
				<div class="table-responsive mb-3">
					<table class="table table-sm card-table">
						<thead><tr><th>Key ID</th><th>Status</th><th>Algorithm</th><th>Valid from</th></tr></thead>
						<tbody>
							{{range .Domain.SigningKeys}}
							<tr><td><code>{{.ID}}</code></td><td>{{.Status}}</td><td>{{.Algorithm}}</td><td>{{.ValidFrom}}</td></tr>
							{{end}}
						</tbody>
					</table>
				</div>
				{{else}}
				<p class="text-secondary small">No signing key metadata reported on the domain entry. You can still revoke a key by entering its exact key ID below.</p>
				{{end}}
				<form method="post" action="/system/domain/keys/revoke">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<div class="mb-2">
						<label class="form-label" for="revoke-key-id">Key ID</label>
						<input class="form-control" id="revoke-key-id" name="key_id" placeholder="Enter exact key ID" required>
					</div>
					<div class="mb-3">
						<label class="form-label" for="revoke-key-confirm">Confirm Key ID</label>
						<input class="form-control" id="revoke-key-confirm" name="confirmation" placeholder="Retype exact key ID to confirm" required>
					</div>
					<button class="btn btn-danger" type="submit">Revoke domain key</button>
				</form>
			</div>
		</div>

		<details class="mt-3">
			<summary class="text-secondary">Read-only domain attributes</summary>
			<pre class="mt-2"><code>{{.Raw}}</code></pre>
		</details>
	</div>
</div>`, data)
}

func SystemSecurity(data SystemSecurityData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "security"
	return withLayout(data.LayoutData, "system-security", systemHeaderHTML+`
<div class="row g-3">
	<div class="col-lg-6">
		<div class="card">
			<div class="card-header d-flex justify-content-between align-items-center">
				<h2 class="card-title mb-0">Password Badlist</h2>
				{{if not .BadlistUnavailable}}
				<span class="badge bg-blue-lt">{{len .Badlist}} entries</span>
				{{end}}
			</div>
			<div class="card-body">
				<p class="text-secondary small">Passwords in this list are rejected when users set or change credentials. Uploads append to the existing badlist.</p>
				{{if .BadlistUnavailable}}
				<div class="alert alert-warning">Could not load the password badlist{{if .BadlistError}}: {{.BadlistError}}{{end}}</div>
				{{else if .Badlist}}
				<details class="mb-3">
					<summary class="text-secondary">Show configured badlist entries ({{len .Badlist}})</summary>
					<div class="mt-2 border rounded p-2" style="max-height: 240px; overflow-y: auto;">
						<ul class="list-unstyled mb-0 small font-monospace">
							{{range .Badlist}}<li>{{.}}</li>{{end}}
						</ul>
					</div>
				</details>
				{{else}}
				<p class="text-secondary small">No custom password badlist entries configured.</p>
				{{end}}

				<form method="post" action="/system/security/badlist/upload" class="border-top pt-3">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="badlist-entries">Append passwords (one per line)</label>
					<textarea class="form-control font-monospace mb-2" id="badlist-entries" name="entries" rows="5" placeholder="Enter one password per line" required></textarea>
					<small class="form-hint mb-2">Up to 1,000 passwords per batch (maximum 1 MiB request size).</small>
					<button class="btn btn-primary mt-2" type="submit">Upload to badlist</button>
				</form>
			</div>
		</div>
	</div>

	<div class="col-lg-6">
		<div class="card">
			<div class="card-header d-flex justify-content-between align-items-center">
				<h2 class="card-title mb-0">Denied Names</h2>
				{{if not .DeniedUnavailable}}
				<span class="badge bg-blue-lt">{{len .DeniedNames}} names</span>
				{{end}}
			</div>
			<div class="card-body">
				<p class="text-secondary small">Account and group names on this list cannot be created or claimed.</p>
				{{if .DeniedUnavailable}}
				<div class="alert alert-warning">Could not load the denied names list{{if .DeniedError}}: {{.DeniedError}}{{end}}</div>
				{{else if .DeniedNames}}
				<div class="table-responsive mb-3" style="max-height: 280px; overflow-y: auto;">
					<table class="table table-sm card-table">
						<thead><tr><th>Name</th><th class="text-end">Action</th></tr></thead>
						<tbody>
							{{range .DeniedNames}}
							<tr>
								<td><code>{{.}}</code></td>
								<td class="text-end">
									<form method="post" action="/system/security/denied-names/remove" class="d-inline">
										<input type="hidden" name="csrf" value="{{$.Session.CSRF}}">
										<input type="hidden" name="names" value="{{.}}">
										<button class="btn btn-outline-danger btn-sm" type="submit">Remove</button>
									</form>
								</td>
							</tr>
							{{end}}
						</tbody>
					</table>
				</div>
				{{else}}
				<p class="text-secondary small">No denied names configured.</p>
				{{end}}

				<form method="post" action="/system/security/denied-names/append" class="border-top pt-3">
					<input type="hidden" name="csrf" value="{{.Session.CSRF}}">
					<label class="form-label" for="denied-names-append">Append denied names (one per line)</label>
					<textarea class="form-control font-monospace mb-2" id="denied-names-append" name="names" rows="4" placeholder="root&#10;administrator&#10;postmaster" required></textarea>
					<small class="form-hint mb-2">Up to 1,000 denied names per batch (maximum 1 MiB request size).</small>
					<button class="btn btn-primary mt-2" type="submit">Append denied names</button>
				</form>
			</div>
		</div>
	</div>
</div>`, data)
}

func SystemFeatures(data SystemFeaturesData) templ.Component {
	data.Tabs = SystemTabs
	data.ActiveTab = "features"
	return withLayout(data.LayoutData, "system-features", systemHeaderHTML+`
<div class="card">
	<div class="card-header"><h2 class="card-title">Server Feature Flags</h2></div>
	<div class="table-responsive">
		{{if not .Features}}
		<div class="empty py-5"><p class="empty-title">No server features reported</p></div>
		{{else}}
		<table class="table card-table">
			<thead><tr><th>Feature</th><th>Description</th><th>Status</th><th class="text-end">Action</th></tr></thead>
			<tbody>
				{{range .Features}}
				<tr>
					<td>
						<div class="fw-semibold">{{if .Name}}{{.Name}}{{else}}{{.ID}}{{end}}</div>
						{{if and .Name .ID}}<div class="text-secondary small"><code>{{.ID}}</code></div>{{end}}
					</td>
					<td class="text-secondary">{{if .Description}}{{.Description}}{{else}}—{{end}}</td>
					<td>
						{{if .Enabled}}
						<span class="badge bg-green-lt">Enabled</span>
						{{else}}
						<span class="badge bg-secondary-lt">Disabled</span>
						{{end}}
					</td>
					<td class="text-end">
						<form method="post" action="/system/features/{{path .TargetID}}/toggle" class="d-inline">
							<input type="hidden" name="csrf" value="{{$.Session.CSRF}}">
							{{if .Enabled}}
							<input type="hidden" name="enabled" value="false">
							<button class="btn btn-outline-secondary btn-sm" type="submit">Disable</button>
							{{else}}
							<input type="hidden" name="enabled" value="true">
							<button class="btn btn-primary btn-sm" type="submit">Enable</button>
							{{end}}
						</form>
					</td>
				</tr>
				{{end}}
			</tbody>
		</table>
		{{end}}
	</div>
</div>`, data)
}
