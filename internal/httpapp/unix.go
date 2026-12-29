package httpapp

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func unixInput(r *http.Request) (domain.AccountUnixExtend, error) {
	gid, err := domain.ParseGID(strings.TrimSpace(r.FormValue("gidnumber")))
	if err != nil {
		return domain.AccountUnixExtend{}, err
	}
	shell := strings.TrimSpace(r.FormValue("shell"))
	if err := domain.ValidateShell(shell); err != nil {
		return domain.AccountUnixExtend{}, err
	}
	var shellPtr *string
	if shell != "" {
		shellPtr = &shell
	}
	return domain.AccountUnixExtend{GIDNumber: gid, Shell: shellPtr}, nil
}
func unixMetadata(gid *uint32, shell *string) map[string]string {
	m := map[string]string{}
	if gid != nil {
		m["gidnumber"] = strconv.FormatUint(uint64(*gid), 10)
	}
	if shell != nil {
		m["shell"] = *shell
	}
	return m
}
func (a *App) personUnixExtend(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	input, err := unixInput(r)
	if err != nil {
		a.mutationError(w, r, "Enable Unix attributes", "people", validationError(), err.Error())
		return
	}
	if err := a.mutate(r, item, "person.unix.extend", "person", id, unixMetadata(input.GIDNumber, input.Shell), func() error { return a.client.ExtendPersonUnix(r.Context(), item.Token, id, input) }); err != nil {
		a.mutationError(w, r, "Enable Unix attributes", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/people/"+url.PathEscape(id)+"?flash=Unix+attributes+enabled", http.StatusSeeOther)
}

func (a *App) personUnixPasswordSet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	password := r.FormValue("password")
	confirmation := r.FormValue("confirmation")
	if password == "" {
		a.mutationError(w, r, "Set POSIX password", "people", validationError(), "Password is required.")
		return
	}
	if password != confirmation {
		a.mutationError(w, r, "Set POSIX password", "people", validationError(), "Password confirmation did not match.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "person.unix.password.set", "person", id, nil, func() error {
		return a.client.SetPersonUnixPassword(r.Context(), item.Token, id, password)
	}); err != nil {
		a.mutationError(w, r, "Set POSIX password", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=POSIX+password+updated", http.StatusSeeOther)
}

func (a *App) personUnixPasswordDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "person.unix.password.delete", "person", id, nil, func() error {
		return a.client.DeletePersonUnixPassword(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Remove POSIX password", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=POSIX+password+removed", http.StatusSeeOther)
}

func (a *App) personUnixResetGID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/people/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "person.unix.reset_gid", "person", id, nil, func() error {
		return a.client.ResetPersonUnixGID(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Reset person GID", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=Person+GID+reset+to+default", http.StatusSeeOther)
}
func (a *App) serviceAccountUnixExtend(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	input, err := unixInput(r)
	if err != nil {
		a.mutationError(w, r, "Enable Unix attributes", "service_accounts", validationError(), err.Error())
		return
	}
	if err := a.mutate(r, item, "service_account.unix.extend", "service_account", id, unixMetadata(input.GIDNumber, input.Shell), func() error { return a.client.ExtendServiceAccountUnix(r.Context(), item.Token, id, input) }); err != nil {
		a.mutationError(w, r, "Enable Unix attributes", "service_accounts", err, safeError(err))
		return
	}
	serviceFlash(w, r, id, "Unix+attributes+enabled")
}
func (a *App) serviceAccountUnixResetGID(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/service-accounts/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "service_account.unix.reset_gid", "service_account", id, nil, func() error {
		return a.client.ResetServiceAccountUnixGID(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Reset service account GID", "service_accounts", err, safeError(err))
		return
	}
	serviceFlash(w, r, id, "Service+account+GID+reset+to+default")
}
func (a *App) groupUnixExtend(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	gid, err := domain.ParseGID(strings.TrimSpace(r.FormValue("gidnumber")))
	if err != nil {
		a.mutationError(w, r, "Enable Unix attributes", "groups", validationError(), err.Error())
		return
	}
	input := domain.GroupUnixExtend{GIDNumber: gid}
	if err := a.mutate(r, item, "group.unix.extend", "group", id, unixMetadata(gid, nil), func() error { return a.client.ExtendGroupUnix(r.Context(), item.Token, id, input) }); err != nil {
		a.mutationError(w, r, "Enable Unix attributes", "groups", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/groups/"+url.PathEscape(id)+"?flash=Unix+attributes+enabled", http.StatusSeeOther)
}

func (a *App) groupUnixResetGID(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	if err := a.mutate(r, item, "group.unix.reset_gid", "group", id, nil, func() error {
		return a.client.ResetGroupUnixGID(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Reset group GID", "groups", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/groups/"+url.PathEscape(id)+"?flash=Group+GID+reset+to+default", http.StatusSeeOther)
}
