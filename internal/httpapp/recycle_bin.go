package httpapp

import (
	"net/http"
	"net/url"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

func (a *App) recycleBinList(w http.ResponseWriter, r *http.Request) {
	entries, err := a.client.ListRecycleBin(r.Context(), current(r).Token)
	if err != nil {
		a.renderError(w, r, "Recycle Bin", "recycle_bin", err)
		return
	}
	q, sortBy := r.URL.Query().Get("q"), r.URL.Query().Get("sort")
	entries = domain.FilterRecycled(entries, q, sortBy)
	if r.Header.Get("HX-Request") == "true" {
		a.render(w, r, http.StatusOK, templates.RecycleBinTable(entries))
		return
	}
	data := templates.RecycleBinData{LayoutData: a.layout(r, "Recycle Bin", "recycle_bin"), Entries: entries, Query: q, Sort: sortBy}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.RecycleBin(data))
}
func (a *App) recycleBinDetail(w http.ResponseWriter, r *http.Request) {
	entry, err := a.client.GetRecycleBinEntry(r.Context(), current(r).Token, r.PathValue("id"))
	if err != nil || entry == nil {
		a.renderError(w, r, "Recycle Bin", "recycle_bin", notFound(err))
		return
	}
	data := templates.RecycleBinEntryData{LayoutData: a.layout(r, "Restore "+entry.Name, "recycle_bin"), Entry: *entry}
	a.render(w, r, http.StatusOK, templates.RecycleBinEntry(data))
}
func restoredPath(entry domain.RecycledEntry) string {
	if entry.Name == "" {
		return "/recycle-bin"
	}
	switch entry.Category {
	case "person":
		return "/people/" + url.PathEscape(entry.Name)
	case "group":
		return "/groups/" + url.PathEscape(entry.Name)
	case "service account":
		return "/service-accounts/" + url.PathEscape(entry.Name)
	case "OAuth2 client":
		return "/oauth2/" + url.PathEscape(entry.Name)
	default:
		return "/recycle-bin"
	}
}
func (a *App) recycleBinRevive(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/recycle-bin/"+url.PathEscape(id)) {
		return
	}
	item := current(r)
	entry, err := a.client.GetRecycleBinEntry(r.Context(), item.Token, id)
	if err != nil || entry == nil {
		a.renderError(w, r, "Recycle Bin", "recycle_bin", notFound(err))
		return
	}
	expected := entry.Name
	if expected == "" {
		expected = entry.ID
	}
	if r.FormValue("confirmation") != expected {
		a.mutationError(w, r, "Restore recycled entry", "recycle_bin", validationError(), "Confirmation did not match the recycled object's name or UUID.")
		return
	}
	err = a.mutate(r, item, "recycle_bin.revive", "recycled_entry", entry.ID, map[string]string{"category": entry.Category}, func() error { return a.client.ReviveRecycleBinEntry(r.Context(), item.Token, id) })
	if err != nil {
		a.mutationError(w, r, "Restore recycled entry", "recycle_bin", err, "Recycle revive denied or failed: "+safeError(err))
		return
	}
	destination := restoredPath(*entry)
	http.Redirect(w, r, destination+"?flash=Entry+restored", http.StatusSeeOther)
}
