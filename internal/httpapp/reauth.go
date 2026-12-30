package httpapp

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

const recentAuthWindow = 5 * time.Minute

func safeReturn(value string) string {
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\r\n") {
		return "/"
	}
	for _, prefix := range []string{"/oauth2", "/service-accounts", "/people", "/groups", "/credential-updates", "/recycle-bin", "/system"} {
		if value == prefix || strings.HasPrefix(value, prefix+"/") {
			return value
		}
	}
	return "/"
}

func (a *App) requireRecent(w http.ResponseWriter, r *http.Request, returnTo string) bool {
	item := current(r)
	if a.sessions.IsRecentAuth(item.ID, recentAuthWindow) {
		return true
	}
	http.Redirect(w, r, "/reauth?return="+url.QueryEscape(safeReturn(returnTo)), http.StatusSeeOther)
	return false
}

func (a *App) reauthPage(w http.ResponseWriter, r *http.Request) {
	data := templates.ReauthData{LayoutData: a.layout(r, "Confirm your identity", ""), ReturnTo: safeReturn(r.URL.Query().Get("return"))}
	a.render(w, r, http.StatusOK, templates.Reauth(data))
}

func (a *App) reauthenticate(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	returnTo := safeReturn(r.FormValue("return"))
	password, totp := r.FormValue("password"), strings.TrimSpace(r.FormValue("totp"))
	r.Form.Set("password", "")
	r.Form.Set("totp", "")
	ip := a.clientIP(r)
	if !a.ipLimiter.Allow(ip) || !a.limiter.Allow(ip+"|reauth|"+strings.ToLower(item.Principal)) {
		password, totp = "", ""
		a.logger.Warn("reauthentication rate limited", "request_id", rid(r), "remote_ip", ip, "operator_uuid", item.UserUUID, "operator_spn", item.Principal)
		data := templates.ReauthData{LayoutData: a.layout(r, "Confirm your identity", ""), ReturnTo: returnTo}
		data.Error = "Too many reauthentication attempts. Try again later."
		a.render(w, r, http.StatusTooManyRequests, templates.Reauth(data))
		return
	}
	if password == "" {
		data := templates.ReauthData{LayoutData: a.layout(r, "Confirm your identity", ""), ReturnTo: returnTo}
		data.Error = "Password is required."
		a.render(w, r, http.StatusBadRequest, templates.Reauth(data))
		return
	}
	elevatedToken, err := a.client.Reauthenticate(r.Context(), item.Token, item.Principal, password, totp)
	password, totp = "", ""
	if err != nil {
		attrs := []any{"request_id", rid(r), "operator_uuid", item.UserUUID, "operator_spn", item.Principal, "category", categoryOf(err)}
		var apiErr *kanidm.APIError
		if errors.As(err, &apiErr) {
			attrs = append(attrs, "operation", apiErr.Operation, "status", apiErr.Status)
			if apiErr.Code != "" {
				attrs = append(attrs, "kanidm_error", apiErr.Code)
			}
		}
		a.logger.Warn("reauthentication failed", attrs...)
		data := templates.ReauthData{LayoutData: a.layout(r, "Confirm your identity", ""), ReturnTo: returnTo}
		data.Error = safeError(err)
		a.render(w, r, statusFor(err), templates.Reauth(data))
		return
	}
	if !a.sessions.MarkRecentAuthWithToken(item.ID, elevatedToken) {
		elevatedToken = ""
		a.errorText(w, http.StatusUnauthorized, "Session expired")
		return
	}
	elevatedToken = ""
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}
