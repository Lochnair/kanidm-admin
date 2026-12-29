package httpapp

import (
	"net/http"
	"net/url"

	"github.com/Lochnair/kanidm-admin/v2/internal/session"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

func (a *App) personSessions(w http.ResponseWriter, r *http.Request) {
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "User sessions", "people", notFound(err))
		return
	}
	item := current(r)
	sessions, err := a.client.ListUserSessions(r.Context(), item.Token, person.Name)
	if err != nil {
		a.renderError(w, r, "User sessions", "people", err)
		return
	}
	currentUAT, currentErr := a.client.CurrentUAT(r.Context(), item.Token)
	data := templates.UserSessionsData{LayoutData: a.layout(r, "User sessions for "+person.Name, "people"), Person: *person, Sessions: sessions, CurrentKnown: currentErr == nil && currentUAT.SessionID != "", CurrentSessionID: currentUAT.SessionID}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.UserSessions(data))
}
func (a *App) personSessionRevoke(w http.ResponseWriter, r *http.Request) {
	id, tokenID := r.PathValue("id"), r.PathValue("token")
	if !a.requireRecent(w, r, "/people/"+url.PathEscape(id)+"/sessions") {
		return
	}
	if !uuidPattern.MatchString(tokenID) || r.FormValue("confirmation") != tokenID {
		a.errorText(w, http.StatusBadRequest, "Confirmation must match the exact session UUID.")
		return
	}
	item := current(r)
	currentUAT, currentErr := a.client.CurrentUAT(r.Context(), item.Token)
	isCurrent := currentErr == nil && currentUAT.SessionID == tokenID
	if isCurrent && r.FormValue("current_confirmation") != item.Principal {
		a.errorText(w, http.StatusBadRequest, "Current-session revocation requires typed operator confirmation.")
		return
	}
	err := a.mutate(r, item, "user_session.revoke", "person", id, map[string]string{"session_id": tokenID}, func() error { return a.client.RevokeUserSession(r.Context(), item.Token, id, tokenID) })
	if err != nil {
		a.mutationError(w, r, "Revoke user session", "people", err, "Session revocation failed: "+safeError(err))
		return
	}
	if isCurrent {
		a.sessions.Delete(item.ID)
		a.clearCookie(w, session.CookieName)
		http.Redirect(w, r, "/login?error=Current+Kanidm+session+revoked", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/people/"+url.PathEscape(id)+"/sessions?flash=User+session+revoked", http.StatusSeeOther)
}
func (a *App) serviceAccountSessions(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	account, err := a.client.GetServiceAccount(r.Context(), item.Token, r.PathValue("id"))
	if err != nil || account == nil {
		a.renderError(w, r, "Service account sessions", "service_accounts", notFound(err))
		return
	}
	sessions, err := a.client.ListUserSessions(r.Context(), item.Token, account.Name)
	if err != nil {
		a.renderError(w, r, "Service account sessions", "service_accounts", err)
		return
	}
	currentUAT, currentErr := a.client.CurrentUAT(r.Context(), item.Token)
	data := templates.ServiceAccountSessionsData{
		LayoutData:       a.layout(r, "Sessions for "+account.Name, "service_accounts"),
		Account:          *account,
		Sessions:         sessions,
		CurrentKnown:     currentErr == nil && currentUAT.SessionID != "",
		CurrentSessionID: currentUAT.SessionID,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.ServiceAccountSessions(data))
}
func (a *App) serviceAccountSessionRevoke(w http.ResponseWriter, r *http.Request) {
	id, tokenID := r.PathValue("id"), r.PathValue("token")
	backURL := "/service-accounts/" + url.PathEscape(id) + "/sessions"
	if !a.requireRecent(w, r, backURL) {
		return
	}
	if !uuidPattern.MatchString(tokenID) || r.FormValue("confirmation") != tokenID {
		a.errorText(w, http.StatusBadRequest, "Confirmation must match the exact session UUID.")
		return
	}
	item := current(r)
	currentUAT, currentErr := a.client.CurrentUAT(r.Context(), item.Token)
	isCurrent := currentErr == nil && currentUAT.SessionID == tokenID
	if isCurrent && r.FormValue("current_confirmation") != item.Principal {
		a.errorText(w, http.StatusBadRequest, "Current-session revocation requires typed operator confirmation.")
		return
	}
	err := a.mutate(r, item, "service_account.session.revoke", "service_account", id, map[string]string{"session_id": tokenID}, func() error {
		return a.client.RevokeUserSession(r.Context(), item.Token, id, tokenID)
	})
	if err != nil {
		a.mutationError(w, r, "Revoke service account session", "service_accounts", err, "Session revocation failed: "+safeError(err))
		return
	}
	if isCurrent {
		a.sessions.Delete(item.ID)
		a.clearCookie(w, session.CookieName)
		http.Redirect(w, r, "/login?error=Current+Kanidm+session+revoked", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, backURL+"?flash=Service+account+session+revoked", http.StatusSeeOther)
}
