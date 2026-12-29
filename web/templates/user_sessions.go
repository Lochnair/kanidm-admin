package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
)

type UserSessionsData struct {
	LayoutData
	Person           domain.Person
	Sessions         []domain.UatStatus
	CurrentSessionID string
	CurrentKnown     bool
}

type ServiceAccountSessionsData struct {
	LayoutData
	Account          domain.ServiceAccount
	Sessions         []domain.UatStatus
	CurrentSessionID string
	CurrentKnown     bool
}

func UserSessions(data UserSessionsData) templ.Component {
	return withLayout(data.LayoutData, "user-sessions", `<div class="page-header"><div class="row"><div class="col"><h1 class="page-title">User sessions</h1><div class="text-secondary">{{.Person.DisplayName}} · {{.Person.SPN}}</div></div><div class="col-auto"><a class="btn btn-outline-secondary" href="/people/{{path .Person.Name}}/credentials">Credentials</a></div></div></div>{{if not .CurrentKnown}}<div class="alert alert-warning mt-3">The panel could not reliably identify its current Kanidm session. Revoking sessions may terminate this panel login.</div>{{end}}<div class="card mt-3"><div class="table-responsive">{{if not .Sessions}}<div class="empty py-5"><p class="empty-title">No user sessions returned by Kanidm</p></div>{{else}}<table class="table card-table"><thead><tr><th>Session UUID</th><th>Issued</th><th>State</th><th>Purpose</th><th></th></tr></thead><tbody>{{range .Sessions}}<tr><td><code>{{.SessionID}}</code>{{if and $.CurrentKnown (eq .SessionID $.CurrentSessionID)}} <span class="badge bg-warning-lt">current panel UAT</span>{{end}}</td><td>{{.IssuedAt.Format "2006-01-02 15:04 MST"}}</td><td>{{.State.Kind}}{{if .State.ExpiresAt}} · {{.State.ExpiresAt.Format "2006-01-02 15:04 MST"}}{{end}}</td><td>{{.Purpose}}</td><td><form method="post" action="/people/{{path $.Person.Name}}/sessions/{{path .SessionID}}/revoke"><input type="hidden" name="csrf" value="{{$.Session.CSRF}}"><input class="form-control form-control-sm mb-1" name="confirmation" placeholder="Repeat session UUID" required>{{if and $.CurrentKnown (eq .SessionID $.CurrentSessionID)}}<input class="form-control form-control-sm mb-1" name="current_confirmation" placeholder="Type {{$.Session.Principal}}" required>{{end}}<button class="btn btn-sm btn-danger">Revoke</button></form></td></tr>{{end}}</tbody></table>{{end}}</div></div>`, data)
}

func ServiceAccountSessions(data ServiceAccountSessionsData) templ.Component {
	return withLayout(data.LayoutData, "sa-sessions", `<div class="page-header"><div class="row"><div class="col"><h1 class="page-title">Service account sessions</h1><div class="text-secondary">{{.Account.DisplayName}} · {{.Account.SPN}}</div></div><div class="col-auto"><a class="btn btn-outline-secondary" href="/service-accounts/{{path .Account.Name}}">Service account</a></div></div></div>{{if not .CurrentKnown}}<div class="alert alert-warning mt-3">The panel could not reliably identify its current Kanidm session. Revoking sessions may terminate this panel login.</div>{{end}}<div class="card mt-3"><div class="table-responsive">{{if not .Sessions}}<div class="empty py-5"><p class="empty-title">No user sessions returned by Kanidm</p></div>{{else}}<table class="table card-table"><thead><tr><th>Session UUID</th><th>Issued</th><th>State</th><th>Purpose</th><th></th></tr></thead><tbody>{{range .Sessions}}<tr><td><code>{{.SessionID}}</code>{{if and $.CurrentKnown (eq .SessionID $.CurrentSessionID)}} <span class="badge bg-warning-lt">current panel UAT</span>{{end}}</td><td>{{.IssuedAt.Format "2006-01-02 15:04 MST"}}</td><td>{{.State.Kind}}{{if .State.ExpiresAt}} · {{.State.ExpiresAt.Format "2006-01-02 15:04 MST"}}{{end}}</td><td>{{.Purpose}}</td><td><form method="post" action="/service-accounts/{{path $.Account.Name}}/sessions/{{path .SessionID}}/revoke"><input type="hidden" name="csrf" value="{{$.Session.CSRF}}"><input class="form-control form-control-sm mb-1" name="confirmation" placeholder="Repeat session UUID" required>{{if and $.CurrentKnown (eq .SessionID $.CurrentSessionID)}}<input class="form-control form-control-sm mb-1" name="current_confirmation" placeholder="Type {{$.Session.Principal}}" required>{{end}}<button class="btn btn-sm btn-danger">Revoke</button></form></td></tr>{{end}}</tbody></table>{{end}}</div></div>`, data)
}
