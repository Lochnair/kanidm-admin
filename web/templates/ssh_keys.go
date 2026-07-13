package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/a-h/templ"
	"html/template"
	"net/url"
)

var sshKeyTemplateFuncs = template.FuncMap{"sshBase": func(kind, id string) string {
	if kind == "service_account" {
		return "/service-accounts/" + url.PathEscape(id) + "/ssh-keys"
	}
	return "/people/" + url.PathEscape(id) + "/ssh-keys"
}}

func SSHKeysCard(kind, id string, keys []domain.SSHKey, csrf string) templ.Component {
	data := struct {
		Kind, ID, CSRF string
		Keys           []domain.SSHKey
	}{kind, id, csrf, keys}
	return htmlComponent("ssh-keys", `<div class="col-lg-6"><div class="card h-100"><div class="card-header"><h2 class="card-title">SSH keys</h2></div><div class="card-body">{{range .Keys}}<div class="border rounded p-2 mb-2"><strong>{{.Tag}}</strong> <span class="badge bg-blue-lt">{{.Algorithm}}</span><div><code>{{.Fingerprint}}</code></div><div>{{.Abbreviated}} {{.Comment}}</div><details><summary>Expand public key</summary><input class="form-control mt-2" value="{{.PublicKey}}" readonly></details>{{if .Removable}}<form method="post" action="{{sshBase $.Kind $.ID}}/{{path .Tag}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="confirmation" value="{{.Tag}}"><input type="hidden" name="fingerprint" value="{{.Fingerprint}}"><button class="btn btn-sm btn-outline-danger mt-2">Remove</button></form>{{else}}<div class="text-secondary mt-2">The key tag was not visible under this operator's ACL, so removal is disabled.</div>{{end}}</div>{{else}}<p class="text-secondary">No SSH public keys.</p>{{end}}<form method="post" action="{{sshBase .Kind .ID}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><label class="form-label required">Tag</label><input class="form-control mb-2" name="tag" required><label class="form-label required">OpenSSH public key</label><textarea class="form-control mb-2" name="public_key" required></textarea><button class="btn btn-primary">Add SSH key</button></form></div></div></div>`, data)
}
