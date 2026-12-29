package templates

import (
	"context"
	"html/template"
	"io"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

var serviceAccountTemplateFuncs = template.FuncMap{
	"expiry": func(v *time.Time) string {
		if v == nil {
			return "never"
		}
		return v.Format("2006-01-02 15:04 MST")
	},
	"groupSelected":    groupMatchesIdentifier,
	"hasSelectedGroup": hasMatchingGroup,
	"displayOrDash": func(v string) string {
		return display(v, "—")
	},
}

func ServiceAccounts(data ServiceAccountsData) templ.Component {
	return withLayout(data.LayoutData, "sa-list", `<div class="page-header"><div class="row"><div class="col"><h1 class="page-title">Service accounts</h1></div><div class="col-auto"><a class="btn btn-primary" href="/service-accounts/new">Create service account</a></div></div></div><div class="card mt-3"><div class="card-body border-bottom"><form method="get" class="row g-2" hx-get="/service-accounts" hx-target="#service-accounts-table" hx-push-url="true"><div class="col"><input class="form-control" id="q" name="q" value="{{.Query}}" placeholder="Filter service accounts"></div><div class="col-auto"><select class="form-select" name="sort"><option value="name">Name</option><option value="displayname">Display name</option></select></div></form></div>`+serviceAccountsTableHTML+`</div>`, data)
}

const serviceAccountsTableHTML = `<div id="service-accounts-table" class="table-responsive">{{if not .Accounts}}<div class="empty py-5"><p class="empty-title">No service accounts found</p></div>{{else}}<table class="table card-table"><thead><tr><th>Name</th><th>Display name</th><th>UUID</th><th>Description</th><th>Unix</th></tr></thead><tbody>{{range .Accounts}}<tr><td><a href="/service-accounts/{{path .Name}}">{{.Name}}</a></td><td>{{.DisplayName}}</td><td><code>{{.ID}}</code></td><td>{{.Description}}</td><td>{{if .Unix.Enabled}}Enabled{{else}}Disabled{{end}}</td></tr>{{end}}</tbody></table>{{end}}</div>`

func ServiceAccountsTable(accounts []domain.ServiceAccount) templ.Component {
	return htmlComponent("sa-table", serviceAccountsTableHTML, struct{ Accounts []domain.ServiceAccount }{accounts})
}
func ServiceAccountForm(data LayoutData, _ *domain.ServiceAccount, groups []domain.Group) templ.Component {
	return withLayout(data, "sa-form", `<div class="content-narrow"><div class="card"><div class="card-header"><h1 class="card-title">Create service account</h1></div><div class="card-body"><form method="post" action="/service-accounts"><input type="hidden" name="csrf" value="{{.Layout.Session.CSRF}}"><label class="form-label required">Name</label><input class="form-control mb-2" name="name" required pattern="[a-z0-9_.-]+"><label class="form-label required">Display name</label><input class="form-control mb-2" name="displayname" required><label class="form-label required">Managing group</label><select class="form-select mb-3" name="managed_by" required>{{range .Groups}}<option value="{{.Name}}">{{.Name}}</option>{{end}}</select><button class="btn btn-primary">Create service account</button></form></div></div></div>`, struct {
		Layout LayoutData
		Groups []domain.Group
	}{data, groups})
}
func ServiceAccountDetail(data ServiceAccountData) templ.Component {
	base := htmlComponent("sa-detail", `
<div class="page-header"><div class="row"><div class="col"><h1 class="page-title">{{.Account.DisplayName}}</h1><div class="text-secondary">{{.Account.Name}}</div></div><div class="col-auto"><a class="btn btn-outline-secondary" href="/service-accounts/{{path .Account.Name}}/sessions">Sessions</a> <a class="btn btn-outline-danger" href="/service-accounts/{{path .Account.Name}}/delete">Delete</a></div></div></div>
<div class="row row-cards mt-1"><div class="col-lg-6"><div class="card"><div class="card-header"><h2 class="card-title">Details</h2></div><div class="card-body"><dl><dt>UUID</dt><dd><code>{{.Account.ID}}</code></dd><dt>SPN</dt><dd>{{displayOrDash .Account.SPN}}</dd><dt>Description</dt><dd>{{displayOrDash .Account.Description}}</dd><dt>Managed by</dt><dd>{{displayOrDash .Account.ManagedBy}}</dd><dt>Email</dt><dd>{{if .Account.Emails}}{{join .Account.Emails ", "}}{{else}}—{{end}}</dd><dt>Valid from</dt><dd>{{displayOrDash .Account.ValidFrom}}</dd><dt>Expires at</dt><dd>{{displayOrDash .Account.ExpireAt}}</dd><dt>Groups</dt><dd>{{if .Account.Groups}}{{join .Account.Groups ", "}}{{else}}—{{end}}</dd></dl><form method="post" action="/service-accounts/{{path .Account.Name}}/edit"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Name</label><input class="form-control mb-2" name="name" value="{{.Account.Name}}" required pattern="[a-z0-9_.-]+"><label class="form-label required">Display name</label><input class="form-control mb-2" name="displayname" value="{{.Account.DisplayName}}" required><label class="form-label required">Managing group</label><select class="form-select mb-2" name="managed_by" required>{{if and .Account.ManagedBy (not (hasSelectedGroup .Groups .Account.ManagedBy))}}<option value="{{.Account.ManagedBy}}" selected>{{.Account.ManagedBy}}</option>{{end}}{{range .Groups}}<option value="{{.Name}}" {{if groupSelected . $.Account.ManagedBy}}selected{{end}}>{{.Name}}</option>{{end}}</select><label class="form-label">Email addresses</label><textarea class="form-control mb-1" name="emails" rows="2" placeholder="svc@example.test">{{join .Account.Emails "\n"}}</textarea><small class="form-hint mb-2">One email address per line; the first is primary. Leave blank to clear.</small><button class="btn btn-primary mt-2">Save details</button></form></div></div><div class="card mt-3"><div class="card-header"><h2 class="card-title">Account validity</h2></div><div class="card-body"><form method="post" action="/service-accounts/{{path .Account.Name}}/validity"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label">Valid from (RFC3339)</label><input class="form-control mb-2" name="valid_from" value="{{.Account.ValidFrom}}" placeholder="2026-01-01T00:00:00Z"><label class="form-label">Expires at (RFC3339)</label><input class="form-control mb-2" name="expire_at" value="{{.Account.ExpireAt}}" placeholder="2027-01-01T00:00:00Z"><small class="form-hint mb-2">Leave a field blank to clear it. Recent reauthentication is required.</small><div class="d-flex flex-wrap gap-2 mt-2"><button class="btn btn-primary" name="action" value="save">Save validity</button><button class="btn btn-outline-danger" name="action" value="lock">Lock immediately (epoch)</button>{{if .Account.ExpireAt}}<button class="btn btn-outline-secondary" name="action" value="clear_expire">Clear expiry</button>{{end}}{{if .Account.ValidFrom}}<button class="btn btn-outline-secondary" name="action" value="clear_valid_from">Clear valid-from</button>{{end}}</div></form></div></div></div><div class="col-lg-6">`+apiTokensHTML+serviceAccountCredentialHTML+`</div></div>`, data)
	extraRow := templ.Join(
		htmlComponent("extras-open", `<div class="row row-cards mt-1">`, nil),
		SSHKeysCard("service_account", data.Account.Name, data.Account.SSHKeys, data.Session.CSRF),
		htmlComponent("unix-column-open", `<div class="col-lg-6">`, nil),
		UnixAccountCard("service_account", data.Account.Name, data.Account.Unix, data.Session.CSRF),
		htmlComponent("extras-close", `</div></div>`, nil),
	)
	child := templ.Join(base, extraRow)
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		return Layout(data.LayoutData).Render(templ.WithChildren(ctx, child), w)
	})
}

const apiTokensHTML = `<div class="card"><div class="card-header"><h2 class="card-title">API tokens</h2></div><div class="card-body">{{range .Tokens}}<div class="border rounded p-2 mb-2"><strong>{{.Label}}</strong> <span class="badge bg-blue-lt">{{.Purpose}}</span><div><code>{{.ID}}</code></div><small>Issued {{.IssuedAt.Format "2006-01-02 15:04 MST"}} · expires {{expiry .Expiry}}</small><form method="post" action="/service-accounts/{{path $.Account.Name}}/api-tokens/{{path .ID}}/revoke"><input type="hidden" name="csrf" value="{{$.Session.CSRF}}"><input type="hidden" name="label" value="{{.Label}}"><input type="hidden" name="confirmation" value="{{.ID}}"><button class="btn btn-sm btn-outline-danger mt-2">Revoke</button></form></div>{{else}}<p class="text-secondary">No API tokens.</p>{{end}}<hr><form method="post" action="/service-accounts/{{path .Account.Name}}/api-tokens"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label class="form-label required">Label</label><input class="form-control mb-2" name="label" required><label class="form-label">Expiry (RFC3339)</label><input class="form-control mb-2" name="expiry" placeholder="2030-01-01T00:00:00Z"><label class="form-check"><input class="form-check-input" type="checkbox" name="no_expiry">I explicitly choose no expiry</label><label class="form-check"><input class="form-check-input" type="checkbox" name="read_write">Read-write token (read-only is default)</label><button class="btn btn-warning mt-2">Generate one-time token</button></form></div></div>`

const serviceAccountCredentialHTML = `<div class="card mt-3"><div class="card-header"><h2 class="card-title">Generated password</h2></div><div class="card-body">{{if .CredentialStatusUnavailable}}<div class="alert alert-warning">Credential status is unavailable. Kanidm may have denied permission; this does not mean the service account has no credentials.</div>{{else if not .CredentialStatus.Credentials}}<p class="text-secondary">Kanidm reports no configured credentials.</p>{{else}}{{range .CredentialStatus.Credentials}}<div class="border rounded p-2 mb-2"><strong>{{.Type.Kind}}</strong> <code>{{.UUID}}</code></div>{{end}}{{end}}<p class="text-secondary">Resets and generates a new service account password. This password cannot be used with the LDAP interface. Recent reauthentication is required.</p><form method="post" action="/service-accounts/{{path .Account.Name}}/credential/generate"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><button class="btn btn-warning">Generate new password</button></form></div></div>`

func DeleteServiceAccount(data ServiceAccountData) templ.Component {
	return withLayout(data.LayoutData, "sa-delete", deleteHTML("service account", "/service-accounts/", data.Account.Name, "Dependent integrations may stop working."), struct {
		LayoutData
		Name string
	}{data.LayoutData, data.Account.Name})
}
