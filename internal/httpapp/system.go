package httpapp

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

func (a *App) systemIndex(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/system/domain", http.StatusSeeOther)
}

func (a *App) systemDomain(w http.ResponseWriter, r *http.Request) {
	info, err := a.client.GetDomain(r.Context(), current(r).Token)
	if err != nil || info == nil {
		a.renderError(w, r, "System Domain", "system", notFound(err))
		return
	}
	data := templates.SystemDomainData{
		LayoutData: a.layout(r, "Domain Settings", "system"),
		Domain:     *info,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemDomain(data))
}

func (a *App) systemDomainDisplayName(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	value, err := domain.ValidateDomainDisplayName(r.FormValue("display_name"))
	if err != nil {
		a.mutationError(w, r, "Domain Settings", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.displayname.set", "domain", "domain", map[string]string{"display_name": value}, func() error {
		return a.client.SetDomainDisplayName(r.Context(), item.Token, value)
	}); err != nil {
		a.mutationError(w, r, "Domain Settings", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=Domain+display+name+updated", http.StatusSeeOther)
}

func (a *App) systemDomainLDAPBaseDN(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	value, err := domain.ValidateLDAPBaseDN(r.FormValue("ldap_basedn"))
	if err != nil {
		a.mutationError(w, r, "Domain Settings", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.ldap_basedn.set", "domain", "domain", map[string]string{"ldap_basedn": value}, func() error {
		return a.client.SetDomainLDAPBaseDN(r.Context(), item.Token, value)
	}); err != nil {
		a.mutationError(w, r, "Domain Settings", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=LDAP+base+DN+updated+(restart+required)", http.StatusSeeOther)
}

func (a *App) systemDomainLDAPQueryableAttrs(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	maxAttrs, err := domain.ValidateLDAPMaxQueryableAttrs(r.FormValue("max_queryable_attrs"))
	if err != nil {
		a.mutationError(w, r, "Domain Settings", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.ldap_queryable_attrs.set", "domain", "domain", map[string]string{"max_queryable_attrs": strconv.FormatUint(uint64(maxAttrs), 10)}, func() error {
		return a.client.SetDomainLDAPMaxQueryableAttrs(r.Context(), item.Token, maxAttrs)
	}); err != nil {
		a.mutationError(w, r, "Domain Settings", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=LDAP+max+queryable+attributes+updated", http.StatusSeeOther)
}

func (a *App) systemDomainLDAPAllowUnixPWBind(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	allow, err := domain.ParseBoolSetting(r.FormValue("allow"))
	if err != nil {
		a.mutationError(w, r, "Domain Settings", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.ldap_unix_pw_bind.set", "domain", "domain", map[string]string{"allow": strconv.FormatBool(allow)}, func() error {
		return a.client.SetDomainLDAPAllowUnixPWBind(r.Context(), item.Token, allow)
	}); err != nil {
		a.mutationError(w, r, "Domain Settings", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=LDAP+UNIX+password+bind+setting+updated", http.StatusSeeOther)
}

func (a *App) systemDomainAllowAccountRecovery(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	allow, err := domain.ParseBoolSetting(r.FormValue("allow"))
	if err != nil {
		a.mutationError(w, r, "Domain Settings", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.account_recovery.set", "domain", "domain", map[string]string{"allow": strconv.FormatBool(allow)}, func() error {
		return a.client.SetDomainAllowAccountRecovery(r.Context(), item.Token, allow)
	}); err != nil {
		a.mutationError(w, r, "Domain Settings", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=Account+recovery+setting+updated", http.StatusSeeOther)
}

func (a *App) systemDomainAllowEasterEggs(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	allow, err := domain.ParseBoolSetting(r.FormValue("allow"))
	if err != nil {
		a.mutationError(w, r, "Domain Settings", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.easter_eggs.set", "domain", "domain", map[string]string{"allow": strconv.FormatBool(allow)}, func() error {
		return a.client.SetDomainAllowEasterEggs(r.Context(), item.Token, allow)
	}); err != nil {
		a.mutationError(w, r, "Domain Settings", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=Easter+eggs+setting+updated", http.StatusSeeOther)
}

func (a *App) systemDomainImageUpload(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	file, header, err := r.FormFile("image")
	if err != nil {
		a.mutationError(w, r, "Upload domain logo", "system", validationError(), "Select an image file to upload.")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, domain.MaxOAuth2ImageBytes+1))
	if err != nil {
		a.mutationError(w, r, "Upload domain logo", "system", validationError(), "Unable to read the uploaded image.")
		return
	}
	filename, contentType, err := domain.ValidateOAuth2Image(header.Filename, data)
	if err != nil {
		a.mutationError(w, r, "Upload domain logo", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.image.set", "domain", "domain", map[string]string{"content_type": contentType, "bytes": strconv.Itoa(len(data))}, func() error {
		return a.client.SetDomainImage(r.Context(), item.Token, filename, contentType, data)
	}); err != nil {
		a.mutationError(w, r, "Upload domain logo", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=Domain+logo+updated", http.StatusSeeOther)
}

func (a *App) systemDomainImageDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.image.delete", "domain", "domain", nil, func() error {
		return a.client.DeleteDomainImage(r.Context(), item.Token)
	}); err != nil {
		a.mutationError(w, r, "Remove domain logo", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/domain?flash=Domain+logo+removed", http.StatusSeeOther)
}

func (a *App) systemDomainKeyRevoke(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/domain") {
		return
	}
	keyID := strings.TrimSpace(r.FormValue("key_id"))
	if !domain.ValidCryptoKeyID(keyID) {
		a.mutationError(w, r, "Revoke domain key", "system", validationError(), "Enter a valid cryptographic key ID.")
		return
	}
	if strings.TrimSpace(r.FormValue("confirmation")) != keyID {
		a.mutationError(w, r, "Revoke domain key", "system", validationError(), "Confirmation did not match the cryptographic key ID.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.domain.key.revoke", "domain", "domain", map[string]string{"key_id": keyID}, func() error {
		return a.client.RevokeDomainKey(r.Context(), item.Token, keyID)
	}); err != nil {
		a.mutationError(w, r, "Revoke domain key", "system", err, safeError(err))
		return
	}
	a.sessions.Delete(item.ID)
	a.clearCookie(w, session.CookieName)
	http.Redirect(w, r, "/login?error=Domain+key+revoked.+Sign+in+again.", http.StatusSeeOther)
}

func (a *App) systemSecurity(w http.ResponseWriter, r *http.Request) {
	token := current(r).Token
	badlist, badErr := a.client.GetPasswordBadlist(r.Context(), token)
	denied, deniedErr := a.client.GetDeniedNames(r.Context(), token)
	if badErr != nil && deniedErr != nil {
		a.renderError(w, r, "Security & Lists", "system", badErr)
		return
	}
	data := templates.SystemSecurityData{
		LayoutData:         a.layout(r, "Security & Lists", "system"),
		Badlist:            badlist,
		BadlistUnavailable: badErr != nil,
		DeniedNames:        denied,
		DeniedUnavailable:  deniedErr != nil,
	}
	if badErr != nil {
		data.BadlistError = safeError(badErr)
	}
	if deniedErr != nil {
		data.DeniedError = safeError(deniedErr)
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemSecurity(data))
}

func (a *App) parseFormChecked(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			a.errorText(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return false
		}
		a.errorText(w, http.StatusBadRequest, "Invalid form submission")
		return false
	}
	return true
}

func (a *App) systemBadlistUpload(w http.ResponseWriter, r *http.Request) {
	if !a.parseFormChecked(w, r) {
		return
	}
	if !a.requireRecent(w, r, "/system/security") {
		return
	}
	entries, err := domain.ParsePasswordBadlist(r.FormValue("entries"))
	if err != nil {
		a.mutationError(w, r, "Password Badlist", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	// Audit only the entry count, never the badlist password values themselves.
	if err := a.mutate(r, item, "system.pw_badlist.append", "system", "badlist_password", map[string]string{"count": strconv.Itoa(len(entries))}, func() error {
		return a.client.AppendPasswordBadlist(r.Context(), item.Token, entries)
	}); err != nil {
		a.mutationError(w, r, "Password Badlist", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/security?flash=Password+badlist+updated", http.StatusSeeOther)
}

func (a *App) systemDeniedNamesAppend(w http.ResponseWriter, r *http.Request) {
	if !a.parseFormChecked(w, r) {
		return
	}
	if !a.requireRecent(w, r, "/system/security") {
		return
	}
	names, err := domain.ParseDeniedNames(r.FormValue("names"))
	if err != nil {
		a.mutationError(w, r, "Denied Names", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.denied_names.append", "system", "denied_name", map[string]string{"count": strconv.Itoa(len(names))}, func() error {
		return a.client.AppendDeniedNames(r.Context(), item.Token, names)
	}); err != nil {
		a.mutationError(w, r, "Denied Names", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/security?flash=Denied+names+appended", http.StatusSeeOther)
}

func (a *App) systemDeniedNamesRemove(w http.ResponseWriter, r *http.Request) {
	if !a.parseFormChecked(w, r) {
		return
	}
	if !a.requireRecent(w, r, "/system/security") {
		return
	}
	names, err := domain.ParseDeniedNames(r.FormValue("names"))
	if err != nil {
		a.mutationError(w, r, "Denied Names", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.denied_names.remove", "system", "denied_name", map[string]string{"count": strconv.Itoa(len(names))}, func() error {
		return a.client.RemoveDeniedNames(r.Context(), item.Token, names)
	}); err != nil {
		a.mutationError(w, r, "Denied Names", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/security?flash=Denied+names+removed", http.StatusSeeOther)
}

func (a *App) systemFeatures(w http.ResponseWriter, r *http.Request) {
	features, err := a.client.ListFeatures(r.Context(), current(r).Token)
	if err != nil {
		a.renderError(w, r, "Server Features", "system", err)
		return
	}
	data := templates.SystemFeaturesData{
		LayoutData: a.layout(r, "Server Features", "system"),
		Features:   features,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemFeatures(data))
}

func (a *App) systemFeatureToggle(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/features") {
		return
	}
	featureID, err := domain.ValidateFeatureID(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Server Features", "system", validationError(), err.Error())
		return
	}
	enabled, err := domain.ParseBoolSetting(r.FormValue("enabled"))
	if err != nil {
		a.mutationError(w, r, "Server Features", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	action := "system.feature.disable"
	flash := "Feature+disabled"
	if enabled {
		action = "system.feature.enable"
		flash = "Feature+enabled"
	}
	if err := a.mutate(r, item, action, "feature", featureID, map[string]string{"enabled": strconv.FormatBool(enabled)}, func() error {
		return a.client.SetFeatureEnabled(r.Context(), item.Token, featureID, enabled)
	}); err != nil {
		a.mutationError(w, r, "Server Features", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/features?flash="+flash, http.StatusSeeOther)
}
