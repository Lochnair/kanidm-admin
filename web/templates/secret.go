package templates

import "github.com/a-h/templ"

func Secret(data SecretData) templ.Component {
	return withLayout(data.LayoutData, "secret", `
<div class="container-tight py-5"><div class="card border-warning"><div class="card-header"><h1 class="card-title">{{.Kind}}</h1></div><div class="card-body">{{if .Warning}}<div class="alert alert-danger">{{.Warning}}</div>{{end}}{{if .OneTime}}<div class="alert alert-warning"><strong>Copy this token now.</strong> Kanidm will not return it again.</div>{{else}}<div class="alert alert-info">This secret was deliberately retrieved and is not stored by the panel.</div>{{end}}<label class="form-label">Secret</label><div class="input-group"><input class="form-control font-monospace" id="one-time-secret" value="{{.Secret}}" readonly autocomplete="off"><button class="btn btn-outline-primary" type="button" data-copy-target="#one-time-secret">Copy</button></div><div class="mt-3"><a class="btn btn-primary" href="{{.BackURL}}" data-clear-target="#one-time-secret">Clear and close</a></div></div></div></div>`, data)
}
