package httpapp

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func sshInput(r *http.Request) (domain.SSHKey, error) {
	return domain.ParseSSHKey(strings.TrimSpace(r.FormValue("tag")), strings.TrimSpace(r.FormValue("public_key")))
}
func (a *App) personSSHKeyAdd(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	key, err := sshInput(r)
	if err != nil {
		a.mutationError(w, r, "Add SSH key", "people", validationError(), err.Error())
		return
	}
	if err := a.mutate(r, item, "person.ssh_key.add", "person", id, map[string]string{"tag": key.Tag, "fingerprint": key.Fingerprint}, func() error { return a.client.AddPersonSSHKey(r.Context(), item.Token, id, key.Tag, key.PublicKey) }); err != nil {
		a.mutationError(w, r, "Add SSH key", "people", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/people/"+url.PathEscape(id)+"?flash=SSH+key+added", http.StatusSeeOther)
}
func (a *App) personSSHKeyDelete(w http.ResponseWriter, r *http.Request) { a.sshKeyDelete(w, r, false) }
func (a *App) serviceAccountSSHKeyAdd(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	key, err := sshInput(r)
	if err != nil {
		a.mutationError(w, r, "Add SSH key", "service_accounts", validationError(), err.Error())
		return
	}
	if err := a.mutate(r, item, "service_account.ssh_key.add", "service_account", id, map[string]string{"tag": key.Tag, "fingerprint": key.Fingerprint}, func() error {
		return a.client.AddServiceAccountSSHKey(r.Context(), item.Token, id, key.Tag, key.PublicKey)
	}); err != nil {
		a.mutationError(w, r, "Add SSH key", "service_accounts", err, safeError(err))
		return
	}
	serviceFlash(w, r, id, "SSH+key+added")
}
func (a *App) serviceAccountSSHKeyDelete(w http.ResponseWriter, r *http.Request) {
	a.sshKeyDelete(w, r, true)
}
func (a *App) sshKeyDelete(w http.ResponseWriter, r *http.Request, service bool) {
	item := current(r)
	id, tag := r.PathValue("id"), r.PathValue("tag")
	if r.FormValue("confirmation") != tag {
		a.mutationError(w, r, "Remove SSH key", map[bool]string{true: "service_accounts", false: "people"}[service], validationError(), "Confirmation must match the SSH key tag.")
		return
	}
	action, target := "person.ssh_key.remove", "person"
	op := func() error { return a.client.DeletePersonSSHKey(r.Context(), item.Token, id, tag) }
	if service {
		action, target = "service_account.ssh_key.remove", "service_account"
		op = func() error { return a.client.DeleteServiceAccountSSHKey(r.Context(), item.Token, id, tag) }
	}
	metadata := map[string]string{"tag": tag, "fingerprint": r.FormValue("fingerprint")}
	if err := a.mutate(r, item, action, target, id, metadata, op); err != nil {
		a.mutationError(w, r, "Remove SSH key", map[bool]string{true: "service_accounts", false: "people"}[service], err, safeError(err))
		return
	}
	if service {
		serviceFlash(w, r, id, "SSH+key+removed")
	} else {
		http.Redirect(w, r, "/people/"+url.PathEscape(id)+"?flash=SSH+key+removed", http.StatusSeeOther)
	}
}
