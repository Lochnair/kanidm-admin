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
