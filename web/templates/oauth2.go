package templates

import (
	"html/template"
	"net/url"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

var oauth2TemplateFuncs = template.FuncMap{
	"boolState": func(v *bool) string {
		if v == nil {
			return "Unknown"
		}
		if *v {
			return "Enabled"
		}
		return "Disabled"
	},
	"checked": func(v *bool, fallback bool) bool {
		if v == nil {
			return fallback
		}
		return *v
	},
	"scopeMaps": func(c domain.OAuth2Client, supplemental bool) []domain.OAuth2ScopeMap {
		if supplemental {
			return c.SupplementalScopeMaps
		}
		return c.ScopeMaps
	},
	"scopeSet": func(id string, supplemental bool) string {
		if supplemental {
			return "/oauth2/" + url.PathEscape(id) + "/supplemental-scope-maps/set"
		}
		return "/oauth2/" + url.PathEscape(id) + "/scope-maps/set"
	},
	"scopeDelete": func(id string, supplemental bool) string {
		if supplemental {
			return "/oauth2/" + url.PathEscape(id) + "/supplemental-scope-maps/delete"
		}
		return "/oauth2/" + url.PathEscape(id) + "/scope-maps/delete"
	},
}

func OAuth2Clients(data OAuth2ClientsData) templ.Component {
	return withLayout(data.LayoutData, "oauth2-list", `
<div class="page-header"><div class="row align-items-center"><div class="col"><h1 class="page-title">OAuth2 clients</h1></div><div class="col-auto"><a class="btn btn-primary" href="/oauth2/new">Create client</a></div></div></div><div class="card mt-3"><div class="card-body border-bottom"><form method="get" class="row g-2" hx-get="/oauth2" hx-target="#oauth2-table" hx-push-url="true" hx-trigger="input changed delay:300ms from:#q, change from:#sort"><div class="col"><input class="form-control" id="q" name="q" value="{{.Query}}" placeholder="Filter OAuth2 clients"></div><div class="col-auto"><select class="form-select" id="sort" name="sort"><option value="name">Name</option><option value="displayname" {{if eq .Sort "displayname"}}selected{{end}}>Display name</option></select></div></form></div>`+oauth2TableHTML+`</div>`, data)
}

const oauth2TableHTML = `<div id="oauth2-table" class="table-responsive">{{if not .Clients}}<div class="empty py-5"><p class="empty-title">No OAuth2 clients found</p></div>{{else}}<table class="table table-vcenter card-table"><thead><tr><th>Name</th><th>Display name</th><th>Type</th><th>Client ID</th><th>Landing URL</th><th>Device flow</th></tr></thead><tbody>{{range .Clients}}<tr><td><a href="/oauth2/{{path .Name}}">{{.Name}}</a></td><td>{{.DisplayName}}</td><td><span class="badge bg-blue-lt">{{.ClientType}}</span></td><td><code>{{.ClientID}}</code></td><td class="url-cell">{{.LandingURL}}</td><td><span class="badge bg-secondary-lt">{{boolState .DeviceFlow}}</span></td></tr>{{end}}</tbody></table>{{end}}</div>`

func OAuth2ClientsTable(clients []domain.OAuth2Client) templ.Component {
	return htmlComponent("oauth2-table", oauth2TableHTML, struct{ Clients []domain.OAuth2Client }{clients})
}

func OAuth2Form(data LayoutData) templ.Component {
	return withLayout(data, "oauth2-form", `
<div class="content-narrow"><div class="card"><div class="card-header"><h1 class="card-title">Create OAuth2 client</h1></div><div class="card-body"><form method="post" action="/oauth2"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><div class="mb-3"><label class="form-label required">Internal resource-server name</label><input class="form-control" name="name" required pattern="[a-z0-9_.-]+"></div><div class="mb-3"><label class="form-label required">Display name</label><input class="form-control" name="displayname" required></div><div class="mb-3"><label class="form-label required">Landing URL</label><input class="form-control" type="url" name="landing_url" required placeholder="https://app.example.test/"><small class="form-hint">Strict redirect matching is enabled on creation.</small></div><label class="form-check"><input class="form-check-input" type="radio" name="client_type" value="public" checked><span class="form-check-label">Public client</span></label><label class="form-check mb-3"><input class="form-check-input" type="radio" name="client_type" value="confidential"><span class="form-check-label">Confidential client using HTTP Basic authentication</span></label><button class="btn btn-primary">Create client</button> <a class="btn btn-link" href="/oauth2">Cancel</a></form></div></div></div>`, data)
}

func OAuth2ClientDetail(data OAuth2ClientData) templ.Component {
	return withLayout(data.LayoutData, "oauth2-detail", `
<div class="page-header"><div class="row align-items-center"><div class="col"><h1 class="page-title">{{.Client.DisplayName}}</h1><div class="text-secondary">{{.Client.Name}}</div></div><div class="col-auto"><a class="btn btn-outline-danger" href="/oauth2/{{path .Client.Name}}/delete">Delete</a></div></div></div>
<div class="row row-cards mt-1"><div class="col-lg-7"><div class="card"><div class="card-header"><h2 class="card-title">Details and validated settings</h2></div><div class="card-body"><form method="post" action="/oauth2/{{path .Client.Name}}/edit"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Internal resource-server name</label><input class="form-control mb-2" name="name" value="{{.Client.Name}}" required pattern="[a-z0-9_.-]+"><label class="form-label required">Display name</label><input class="form-control mb-2" name="displayname" value="{{.Client.DisplayName}}" required><label class="form-label required">Landing URL</label><input class="form-control mb-2" name="landing_url" value="{{.Client.LandingURL}}" required><div class="row"><div class="col"><label class="form-check"><input class="form-check-input" type="checkbox" name="strict_redirect" {{if checked .Client.StrictRedirect true}}checked{{end}}>Strict redirect matching</label><label class="form-check"><input class="form-check-input" type="checkbox" name="allow_localhost" {{if checked .Client.AllowLocalhost false}}checked{{end}}>Allow localhost redirects</label></div><div class="col">{{if eq .Client.ClientType "confidential"}}<label class="form-check"><input class="form-check-input" type="checkbox" name="consent_prompt" {{if checked .Client.ConsentPrompt true}}checked{{end}}>Consent prompt</label>{{end}}<label class="form-check"><input class="form-check-input" type="checkbox" name="prefer_short_username" {{if checked .Client.PreferShortUsername false}}checked{{end}}>Prefer short username</label></div></div><label class="form-label mt-2">Refresh-token expiry (seconds)</label><input class="form-control" name="refresh_token_expiry" value="{{with .Client.RefreshTokenExpiry}}{{.}}{{end}}"><small class="form-hint">Leave blank to clear custom expiry and use Kanidm's default.</small><button class="btn btn-primary mt-3">Save settings</button></form></div></div></div><div class="col-lg-5"><div class="card"><div class="card-header"><h2 class="card-title">Client identity</h2></div><div class="card-body"><dl><dt>Type</dt><dd>{{.Client.ClientType}}</dd><dt>Client ID</dt><dd><code>{{.Client.ClientID}}</code></dd><dt>Device flow</dt><dd>{{boolState .Client.DeviceFlow}}</dd></dl>{{if eq .Client.ClientType "confidential"}}<form method="post" action="/oauth2/{{path .Client.Name}}/secret"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><button class="btn btn-warning">Reveal confidential secret</button></form><hr><form method="post" action="/oauth2/{{path .Client.Name}}/secret/reset"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label">Rotate confidential secret</label><input class="form-control mb-2" name="confirmation" placeholder="Type {{.Client.Name}} to confirm" required autocomplete="off"><small class="form-hint mb-2">Generates a new basic secret immediately. Existing integrations using the old secret will fail until updated.</small><button class="btn btn-outline-danger mt-2">Reset confidential secret</button></form>{{end}}</div></div><div class="card mt-3"><div class="card-body"><details><summary>Show read-only raw attributes</summary><pre class="raw-attrs mt-2">{{range $k,$v:=.Client.Attrs}}{{$k}}: {{$v}}
{{end}}</pre></details></div></div></div></div>
<div class="row row-cards mt-1"><div class="col-lg-6">`+securityCryptoHTML+`</div><div class="col-lg-6">`+cryptoKeysHTML+`</div></div>
<div class="row row-cards mt-1"><div class="col-lg-6">`+clientImageHTML+`</div><div class="col-lg-6">`+originsHTML+`</div><div class="col-lg-6">`+scopeMapsHTML(false)+`</div><div class="col-lg-6">`+scopeMapsHTML(true)+`</div><div class="col-lg-12">`+claimsHTML+`</div></div>`, data)
}

const securityCryptoHTML = `<div class="card h-100"><div class="card-header"><h2 class="card-title">PKCE and legacy cryptography</h2></div><div class="card-body"><div class="mb-3"><div class="d-flex justify-content-between align-items-center mb-2"><strong>PKCE enforcement</strong>{{if eq .Client.ClientType "public"}}<span class="badge bg-green-lt">Required (public client)</span>{{else if .Client.PKCEEnabled}}<span class="badge bg-green-lt">Enabled (default)</span>{{else}}<span class="badge bg-danger-lt">Disabled (insecure)</span>{{end}}</div>{{if eq .Client.ClientType "public"}}<p class="text-secondary mb-0">Kanidm requires PKCE for public OAuth2 clients; disabling PKCE is unavailable.</p>{{else if .Client.PKCEEnabled}}<div class="alert alert-warning py-2 mb-2">Disabling PKCE weakens authorization-code interception protection. Only disable PKCE for legacy clients that cannot support it.</div><form method="post" action="/oauth2/{{path .Client.Name}}/pkce"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><input type="hidden" name="action" value="disable"><label class="form-label">Confirm disabling PKCE</label><input class="form-control mb-2" name="confirmation" placeholder="Type {{.Client.Name}} to confirm" required autocomplete="off"><button class="btn btn-outline-danger">Disable PKCE (insecure)</button></form>{{else}}<form method="post" action="/oauth2/{{path .Client.Name}}/pkce"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><input type="hidden" name="action" value="enable"><button class="btn btn-primary">Re-enable PKCE</button></form>{{end}}</div><hr><div><div class="d-flex justify-content-between align-items-center mb-2"><strong>Legacy JWT signing crypto (RS256)</strong>{{if .Client.LegacyCryptoEnabled}}<span class="badge bg-warning-lt">Enabled (legacy)</span>{{else}}<span class="badge bg-green-lt">Disabled (modern ES256)</span>{{end}}</div>{{if .Client.LegacyCryptoEnabled}}<form method="post" action="/oauth2/{{path .Client.Name}}/legacy-crypto"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><input type="hidden" name="action" value="disable"><button class="btn btn-primary">Disable legacy crypto</button></form>{{else}}<div class="alert alert-warning py-2 mb-2">Enable legacy RS256 signing only for OIDC clients that do not support modern ES256 cryptography.</div><form method="post" action="/oauth2/{{path .Client.Name}}/legacy-crypto"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><input type="hidden" name="action" value="enable"><label class="form-label">Confirm enabling legacy crypto</label><input class="form-control mb-2" name="confirmation" placeholder="Type {{.Client.Name}} to confirm" required autocomplete="off"><button class="btn btn-outline-warning">Enable legacy crypto</button></form>{{end}}</div></div></div>`

const cryptoKeysHTML = `<div class="card h-100"><div class="card-header"><h2 class="card-title">Cryptographic keys</h2></div><div class="card-body">{{if .Client.CryptoKeys}}<div class="table-responsive mb-3"><table class="table table-sm table-vcenter"><thead><tr><th>Key ID</th><th>Status</th><th>Algorithm</th></tr></thead><tbody>{{range .Client.CryptoKeys}}<tr><td><code>{{.ID}}</code></td><td><span class="badge {{if eq .Status "valid"}}bg-green-lt{{else if eq .Status "revoked"}}bg-danger-lt{{else}}bg-secondary-lt{{end}}">{{if .Status}}{{.Status}}{{else}}unknown{{end}}</span></td><td>{{if .Algorithm}}<code>{{.Algorithm}}</code>{{else}}-{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p class="text-secondary">No key metadata returned on this entry.</p>{{end}}<form method="post" action="/oauth2/{{path .Client.Name}}/crypto-keys/rotate" class="mb-3"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label">Rotate signing and encryption keys</label><input class="form-control mb-2" name="rotate_at" value="now" placeholder="now or 2026-06-05T11:22:02Z" required><small class="form-hint mb-2">Enter <code>now</code> to rotate immediately or an RFC3339 timestamp to schedule rotation. Past signatures remain valid after rotation.</small><button class="btn btn-primary mt-2">Rotate cryptographic keys</button></form><hr><form method="post" action="/oauth2/{{path .Client.Name}}/crypto-keys/revoke"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Revoke compromised key</label><input class="form-control mb-2" name="key_id" placeholder="Key ID (e.g. 56f8e5344e08)" required autocomplete="off"><input class="form-control mb-2" name="confirmation" placeholder="Type the key ID again to confirm" required autocomplete="off"><small class="form-hint mb-2">Immediately invalidates tokens and signatures issued by this key and triggers rotation.</small><button class="btn btn-outline-danger mt-2">Revoke cryptographic key</button></form></div></div>`

const clientImageHTML = `<div class="card h-100"><div class="card-header"><h2 class="card-title">Client image</h2></div><div class="card-body"><div class="mb-3"><strong>Status:</strong> {{if .Client.HasImage}}<span class="badge bg-green-lt">Custom image configured</span>{{else}}<span class="badge bg-secondary-lt">No custom image</span>{{end}}</div><form method="post" enctype="multipart/form-data" action="/oauth2/{{path .Client.Name}}/image" class="mb-3"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Upload custom icon</label><input class="form-control mb-2" type="file" name="image" accept="image/png,image/jpeg,image/gif,image/svg+xml,image/webp" required><small class="form-hint mb-2">Displayed on the Kanidm Apps Listing page. Accepted formats: PNG, JPEG, GIF, SVG, or WebP (max 256 KB, 1024x1024 px).</small><button class="btn btn-primary mt-2">Upload image</button></form><hr><form method="post" action="/oauth2/{{path .Client.Name}}/image/delete"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><button class="btn btn-outline-danger">Remove custom image</button></form></div></div>`

const originsHTML = `<div class="card h-100"><div class="card-header"><h2 class="card-title">Redirects and origins</h2></div><div class="card-body">{{range .Client.Origins}}<div class="border rounded p-2 mb-2"><code>{{.}}</code><form class="mt-2" method="post" action="/oauth2/{{path $.Client.Name}}/origins/remove"><input type="hidden" name="csrf" value="{{$.Session.CSRF}}"><input type="hidden" name="origin" value="{{.}}"><button class="btn btn-sm btn-outline-danger">Remove</button></form></div>{{else}}<p class="text-secondary">No additional origins returned.</p>{{end}}<form method="post" action="/oauth2/{{path .Client.Name}}/origins/add"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Add redirect/origin URL</label><input class="form-control mb-2" type="url" name="origin" required><button class="btn btn-primary">Add origin</button></form></div></div>`

func scopeMapsHTML(supplemental bool) string {
	label := "Scope maps"
	explanation := ""
	if supplemental {
		label = "Supplemental scope maps"
		explanation = `<p class="text-secondary">Supplemental scopes are distinct from normal requested-scope authorization.</p>`
	}
	flag := "false"
	if supplemental {
		flag = "true"
	}
	return `<div class="card h-100"><div class="card-header"><h2 class="card-title">` + label + `</h2></div><div class="card-body">` + explanation + `{{range scopeMaps .Client ` + flag + `}}<div class="border rounded p-2 mb-2"><strong>{{if .GroupName}}{{.GroupName}}{{else}}{{.GroupID}}{{end}}</strong><div>{{range .Scopes}}<span class="badge bg-blue-lt me-1">{{.}}</span>{{end}}</div><form class="mt-2" method="post" action="{{scopeDelete $.Client.Name ` + flag + `}}"><input type="hidden" name="csrf" value="{{$.Session.CSRF}}"><input type="hidden" name="group" value="{{.GroupID}}"><input type="hidden" name="confirmation" value="{{.GroupID}}"><button class="btn btn-sm btn-outline-danger">Remove mapping</button></form></div>{{end}}<form method="post" action="{{scopeSet .Client.Name ` + flag + `}}"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Group</label><select class="form-select mb-2" name="group" required><option value="">Select group</option>{{range .Groups}}<option value="{{.Name}}">{{.Name}}</option>{{end}}</select><label class="form-label required">Scopes</label><input class="form-control mb-2" name="scopes" placeholder="openid profile custom_scope" required><button class="btn btn-primary">Set mapping</button></form></div></div>`
}

const claimsHTML = `<div class="card h-100"><div class="card-header"><h2 class="card-title">Claim maps</h2></div><div class="card-body">{{range .Client.ClaimMaps}}<div class="border rounded p-2 mb-2"><strong>{{.Claim}}</strong><div>{{if .GroupName}}{{.GroupName}}{{else}}{{.GroupID}}{{end}} · {{.Join}}</div><div>{{join .Values ", "}}</div><form method="post" action="/oauth2/{{path $.Client.Name}}/claim-maps/delete"><input type="hidden" name="csrf" value="{{$.Session.CSRF}}"><input type="hidden" name="claim" value="{{.Claim}}"><input type="hidden" name="group" value="{{.GroupID}}"><input type="hidden" name="confirmation" value="{{.Claim}}"><button class="btn btn-sm btn-outline-danger">Remove</button></form></div>{{end}}<form method="post" action="/oauth2/{{path .Client.Name}}/claim-maps/set"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Claim name</label><input class="form-control mb-2" name="claim" pattern="[A-Za-z][A-Za-z0-9_.:-]{0,63}" required><label class="form-label required">Source group</label><select class="form-select mb-2" name="group" required>{{range .Groups}}<option value="{{.Name}}">{{.Name}}</option>{{end}}</select><label class="form-label required">Values</label><input class="form-control mb-2" name="values" required><label class="form-label">Join strategy</label><select class="form-select mb-2" name="join"><option>array</option><option>csv</option><option>ssv</option></select><button class="btn btn-primary">Set claim mapping</button></form></div></div>`

func DeleteOAuth2Client(data OAuth2ClientData) templ.Component {
	return withLayout(data.LayoutData, "oauth2-delete", deleteHTML("OAuth2 client", "/oauth2/", data.Client.Name, "Applications using this client will stop authenticating."), struct {
		LayoutData
		Name string
	}{data.LayoutData, data.Client.Name})
}
