package templates

import (
	"html/template"
	"net/url"
)

func deleteHTML(kind, prefix, name, warning string) string {
	return `<div class="content-narrow"><div class="card border-danger"><div class="card-header"><h1 class="card-title text-danger">Delete {{.Name}}</h1></div><div class="card-body"><div class="alert alert-warning">` + template.HTMLEscapeString(warning) + ` Recent reauthentication is required.</div><p>Type <strong>{{.Name}}</strong> to confirm.</p><form method="post" action="` + prefix + url.PathEscape(name) + `/delete"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><input class="form-control mb-3" name="confirmation" required><button class="btn btn-danger">Delete ` + template.HTMLEscapeString(kind) + `</button></form></div></div></div>`
}
