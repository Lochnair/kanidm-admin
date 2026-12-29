package httpapp

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

func (a *App) personSoftlockReset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id) + "/credentials"
	if !a.requireRecent(w, r, backURL) {
		return
	}
	raw := strings.TrimSpace(r.FormValue("datetime"))
	var targetTime time.Time
	if raw == "" || strings.EqualFold(raw, "now") {
		targetTime = time.Now().UTC().Truncate(time.Second)
	} else {
		parsed, err := domain.ParseRFC3339Timestamp(raw)
		if err != nil {
			a.mutationError(w, r, "Softlock reset", "people", validationError(), "Reset timestamp: "+err.Error())
			return
		}
		targetTime = parsed.UTC()
	}
	formatted := targetTime.Format(time.RFC3339)
	item := current(r)
	if err := a.mutate(r, item, "person.credential.softlock_reset", "person", id, map[string]string{
		"account_softlock_expire": formatted,
	}, func() error {
		return a.client.ResetPersonSoftlock(r.Context(), item.Token, id, formatted)
	}); err != nil {
		a.mutationError(w, r, "Softlock reset", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=Credential+softlocks+reset", http.StatusSeeOther)
}

func (a *App) personRadiusReveal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	var secret string
	err := a.mutate(r, item, "person.radius.reveal", "person", id, nil, func() error {
		var e error
		secret, e = a.client.GetPersonRadiusSecret(r.Context(), item.Token, id)
		return e
	})
	if err != nil {
		a.mutationError(w, r, "Show RADIUS secret", "people", err, safeError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	data := templates.SecretData{
		LayoutData: a.layout(r, "RADIUS secret", "people"),
		Kind:       "RADIUS secret",
		Secret:     secret,
		BackURL:    backURL,
	}
	a.render(w, r, http.StatusOK, templates.Secret(data))
}

func (a *App) personRadiusGenerate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	var secret string
	err := a.mutate(r, item, "person.radius.generate", "person", id, nil, func() error {
		var e error
		secret, e = a.client.GeneratePersonRadiusSecret(r.Context(), item.Token, id)
		return e
	})
	if err != nil {
		a.mutationError(w, r, "Generate RADIUS secret", "people", err, safeError(err))
		return
	}
	if secret == "" {
		http.Redirect(w, r, backURL+"?flash=RADIUS+secret+generated", http.StatusSeeOther)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	data := templates.SecretData{
		LayoutData: a.layout(r, "Generated RADIUS secret", "people"),
		Kind:       "Generated RADIUS secret",
		Secret:     secret,
		BackURL:    backURL,
	}
	a.render(w, r, http.StatusOK, templates.Secret(data))
}

func (a *App) personRadiusDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "person.radius.delete", "person", id, nil, func() error {
		return a.client.DeletePersonRadiusSecret(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Delete RADIUS secret", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=RADIUS+secret+deleted", http.StatusSeeOther)
}

func (a *App) personCertificateCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	normalizedPEM, fingerprint, err := domain.ParseClientCertificatePEM(r.FormValue("certificate"))
	if err != nil {
		a.mutationError(w, r, "Register client certificate", "people", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "person.certificate.create", "person", id, map[string]string{
		"fingerprint_sha256": fingerprint,
	}, func() error {
		return a.client.CreatePersonCertificate(r.Context(), item.Token, id, normalizedPEM)
	}); err != nil {
		a.mutationError(w, r, "Register client certificate", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=Client+certificate+registered", http.StatusSeeOther)
}

func (a *App) personApplicationPasswordCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	appUUID := strings.TrimSpace(r.FormValue("application_uuid"))
	if !uuidPattern.MatchString(appUUID) {
		a.mutationError(w, r, "Create application password", "people", validationError(), "Application UUID must be a valid UUID.")
		return
	}
	label, err := domain.ValidateApplicationPasswordLabel(r.FormValue("label"))
	if err != nil {
		a.mutationError(w, r, "Create application password", "people", validationError(), err.Error())
		return
	}
	item := current(r)
	var created domain.ApplicationPassword
	err = a.mutate(r, item, "person.application_password.create", "person", id, map[string]string{
		"application_uuid": appUUID,
		"label":            label,
	}, func() error {
		var e error
		created, e = a.client.CreatePersonApplicationPassword(r.Context(), item.Token, id, domain.ApplicationPasswordCreateInput{
			ApplicationUUID: appUUID,
			Label:           label,
		})
		return e
	})
	if err != nil {
		a.mutationError(w, r, "Create application password", "people", err, safeError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	kind := "Application password"
	if created.Label != "" {
		kind += " (" + created.Label + ")"
	}
	data := templates.SecretData{
		LayoutData: a.layout(r, "Application password", "people"),
		Kind:       kind,
		Secret:     created.Secret,
		OneTime:    true,
		BackURL:    backURL,
	}
	a.render(w, r, http.StatusOK, templates.Secret(data))
}

func (a *App) personApplicationPasswordDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	pwdUUID := strings.TrimSpace(r.PathValue("apppwd_uuid"))
	if !uuidPattern.MatchString(pwdUUID) {
		a.mutationError(w, r, "Delete application password", "people", validationError(), "Password UUID must be a valid UUID.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "person.application_password.delete", "person", id, map[string]string{
		"password_uuid": pwdUUID,
	}, func() error {
		return a.client.DeletePersonApplicationPassword(r.Context(), item.Token, id, pwdUUID)
	}); err != nil {
		a.mutationError(w, r, "Delete application password", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=Application+password+deleted", http.StatusSeeOther)
}
