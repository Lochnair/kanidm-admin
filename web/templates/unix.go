package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
	"html/template"
	"net/url"
)

var unixTemplateFuncs = template.FuncMap{
	"u32": func(v *uint32) any {
		if v == nil {
			return "—"
		}
		return *v
	},
	"unixPath": func(kind, id string) string {
		if kind == "service_account" {
			return "/service-accounts/" + url.PathEscape(id) + "/unix"
		}
		return "/people/" + url.PathEscape(id) + "/unix"
	},
}

func UnixAccountCard(kind, id string, unix domain.UnixAccountAttributes, csrf string) templ.Component {
	data := struct {
		Kind, ID, CSRF string
		Unix           domain.UnixAccountAttributes
	}{kind, id, csrf, unix}
	return htmlComponent("unix-account", `<div class="card h-100"><div class="card-header"><h2 class="card-title">Unix attributes</h2></div><div class="card-body">{{if .Unix.Enabled}}<dl><dt>UID</dt><dd>{{u32 .Unix.UIDNumber}}</dd><dt>GID</dt><dd>{{u32 .Unix.GIDNumber}}</dd><dt>Shell</dt><dd>{{.Unix.Shell}}</dd><dt>Home</dt><dd>{{.Unix.HomeDirectory}}</dd></dl>{{if eq .Kind "person"}}<form class="mb-3" method="post" action="/people/{{path .ID}}/unix/reset-gid"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn btn-outline-warning btn-sm">Reset GID to default</button></form><hr><h3 class="h4">POSIX password</h3><p class="text-secondary">Sets or removes the Unix/POSIX credential. Recent reauthentication is required.</p><form class="mb-3" method="post" action="/people/{{path .ID}}/unix/password"><input type="hidden" name="csrf" value="{{.CSRF}}"><label class="form-label required">New POSIX password</label><input class="form-control mb-2" type="password" name="password" required autocomplete="new-password"><label class="form-label required">Confirm POSIX password</label><input class="form-control mb-2" type="password" name="confirmation" required autocomplete="new-password"><button class="btn btn-warning btn-sm">Set POSIX password</button></form><form method="post" action="/people/{{path .ID}}/unix/password/delete"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn btn-outline-danger btn-sm">Remove POSIX password</button></form><div class="alert alert-info mt-3 mb-0">Unix extension removal is unavailable in Kanidm.</div>{{else}}<div class="alert alert-info mb-0">Removal and Unix-password management are unavailable.</div>{{end}}{{else}}<form method="post" action="{{unixPath .Kind .ID}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><label class="form-label">GID number</label><input class="form-control mb-2" name="gidnumber" inputmode="numeric"><label class="form-label">Login shell</label><input class="form-control mb-2" name="shell" list="shell-suggestions"><datalist id="shell-suggestions"><option>/bin/sh</option><option>/bin/bash</option><option>/bin/zsh</option><option>/usr/bin/fish</option></datalist><button class="btn btn-primary">Enable Unix attributes</button></form>{{end}}</div></div>`, data)
}
func UnixGroupCard(id string, unix domain.UnixGroupAttributes, csrf string) templ.Component {
	data := struct {
		ID, CSRF string
		Unix     domain.UnixGroupAttributes
	}{id, csrf, unix}
	return htmlComponent("unix-group", `<div class="card"><div class="card-header"><h2 class="card-title">Unix attributes</h2></div><div class="card-body">{{if .Unix.Enabled}}<p>GID: {{u32 .Unix.GIDNumber}}</p><form class="mb-3" method="post" action="/groups/{{path .ID}}/unix/reset-gid"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn btn-outline-warning btn-sm">Reset GID to default</button></form><div class="alert alert-info mb-0">Unix extension removal is unavailable; GID can be reset to Kanidm's generated default.</div>{{else}}<form method="post" action="/groups/{{path .ID}}/unix"><input type="hidden" name="csrf" value="{{.CSRF}}"><label class="form-label">GID number</label><input class="form-control mb-2" name="gidnumber"><button class="btn btn-primary">Enable Unix attributes</button></form>{{end}}</div></div>`, data)
}
