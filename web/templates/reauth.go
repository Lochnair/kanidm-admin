package templates

import "github.com/a-h/templ"

func Reauth(data ReauthData) templ.Component {
	return withLayout(data.LayoutData, "reauth", `
<div class="container-tight py-5"><div class="card"><div class="card-body"><h1 class="h2">Confirm your identity</h1><p class="text-secondary">This sensitive action requires authentication within the last five minutes. Kanidm may require both TOTP and password.</p><form method="post" action="/reauth"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><input type="hidden" name="return" value="{{.ReturnTo}}"><div class="mb-3"><label class="form-label required">Password</label><input class="form-control" type="password" name="password" required autocomplete="current-password"></div><div class="mb-3"><label class="form-label">TOTP code</label><input class="form-control" name="totp" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code"><small class="form-hint">Leave blank when your account does not offer TOTP.</small></div><button class="btn btn-primary">Confirm identity</button> <a class="btn btn-link" href="{{.ReturnTo}}">Cancel</a></form></div></div></div>`, data)
}
