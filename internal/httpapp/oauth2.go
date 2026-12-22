package httpapp

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

func (a *App) oauth2List(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	clients, err := a.client.ListOAuth2Clients(r.Context(), item.Token)
	if err != nil {
		a.renderError(w, r, "OAuth2 clients", "oauth2", err)
		return
	}
	q, sortBy := r.URL.Query().Get("q"), r.URL.Query().Get("sort")
	clients = domain.FilterOAuth2Clients(clients, q, sortBy)
	if r.Header.Get("HX-Request") == "true" {
		a.render(w, r, http.StatusOK, templates.OAuth2ClientsTable(clients))
		return
	}
	data := templates.OAuth2ClientsData{LayoutData: a.layout(r, "OAuth2 clients", "oauth2"), Clients: clients, Query: q, Sort: sortBy}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.OAuth2Clients(data))
}
func (a *App) oauth2New(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, templates.OAuth2Form(a.layout(r, "Create OAuth2 client", "oauth2")))
}
func (a *App) oauth2Create(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	input := domain.CreateOAuth2ClientInput{Name: strings.TrimSpace(r.FormValue("name")), DisplayName: strings.TrimSpace(r.FormValue("displayname")), LandingURL: strings.TrimSpace(r.FormValue("landing_url")), Public: r.FormValue("client_type") == "public"}
	if !safeName.MatchString(input.Name) || input.DisplayName == "" {
		a.mutationError(w, r, "Create OAuth2 client", "oauth2", validationError(), "A valid internal name and display name are required.")
		return
	}
	if err := domain.ValidateHTTPURL(input.LandingURL, false); err != nil {
		a.mutationError(w, r, "Create OAuth2 client", "oauth2", validationError(), err.Error())
		return
	}
	action := "oauth2.create.confidential"
	op := func() error { return a.client.CreateConfidentialOAuth2Client(r.Context(), item.Token, input) }
	if input.Public {
		action = "oauth2.create.public"
		op = func() error { return a.client.CreatePublicOAuth2Client(r.Context(), item.Token, input) }
	}
	if err := a.mutate(r, item, action, "oauth2_client", input.Name, map[string]string{"client_type": r.FormValue("client_type")}, op); err != nil {
		a.mutationError(w, r, "Create OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/oauth2/"+url.PathEscape(input.Name)+"?flash=OAuth2+client+created", http.StatusSeeOther)
}
func (a *App) loadOAuth2(r *http.Request) (*domain.OAuth2Client, []domain.Group, error) {
	item := current(r)
	client, err := a.client.GetOAuth2Client(r.Context(), item.Token, r.PathValue("id"))
	if err != nil || client == nil {
		return client, nil, err
	}
	groups, _ := a.client.ListGroups(r.Context(), item.Token)
	domain.ResolveOAuth2Groups(client, groups)
	return client, groups, nil
}
func (a *App) oauth2Detail(w http.ResponseWriter, r *http.Request) {
	client, groups, err := a.loadOAuth2(r)
	if err != nil || client == nil {
		a.renderError(w, r, "OAuth2 client", "oauth2", notFound(err))
		return
	}
	data := templates.OAuth2ClientData{LayoutData: a.layout(r, client.DisplayName, "oauth2"), Client: *client, Groups: groups}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.OAuth2ClientDetail(data))
}
func (a *App) oauth2Edit(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	client, err := a.client.GetOAuth2Client(r.Context(), item.Token, id)
	if err != nil || client == nil {
		a.renderError(w, r, "OAuth2 client", "oauth2", notFound(err))
		return
	}
	display := strings.TrimSpace(r.FormValue("displayname"))
	landing := strings.TrimSpace(r.FormValue("landing_url"))
	if display == "" {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "Display name is required.")
		return
	}
	if err := domain.ValidateHTTPURL(landing, false); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), err.Error())
		return
	}
	name := client.Name
	if r.Form.Has("name") {
		name = strings.TrimSpace(r.FormValue("name"))
		if !safeName.MatchString(name) {
			a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "Internal resource-server name must use lowercase letters, numbers, dot, underscore or hyphen.")
			return
		}
	}
	strict, localhost, consent, short := r.FormValue("strict_redirect") == "on", r.FormValue("allow_localhost") == "on", r.FormValue("consent_prompt") == "on", r.FormValue("prefer_short_username") == "on"
	desired := domain.OAuth2ClientUpdateValues{Name: name, DisplayName: display, LandingURL: landing, StrictRedirect: strict, AllowLocalhost: localhost, ConsentPrompt: consent, PreferShortUsername: short}
	if raw := strings.TrimSpace(r.FormValue("refresh_token_expiry")); raw != "" {
		value, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || value == 0 {
			a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "Refresh-token expiry must be a positive number of seconds.")
			return
		}
		v := uint32(value)
		desired.RefreshTokenExpiry = &v
	} else if r.Form.Has("refresh_token_expiry") {
		desired.ClearRefreshTokenExpiry = true
	}
	input, err := domain.DiffOAuth2ClientUpdate(*client, desired)
	if err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "The OAuth2 client type returned by Kanidm is unsupported.")
		return
	}
	attributes := input.AttributeNames()
	if len(attributes) == 0 {
		oauthFlash(w, r, id, "No+changes+to+save")
		return
	}
	nextID := id
	if input.Name != "" {
		nextID = input.Name
	}
	op := func() error {
		if input.HasPatchAttrs() {
			if err := a.client.UpdateOAuth2Client(r.Context(), item.Token, id, input); err != nil {
				return err
			}
		}
		if input.ClearRefreshTokenExpiry {
			return a.client.ClearOAuth2RefreshTokenExpiry(r.Context(), item.Token, nextID)
		}
		return nil
	}
	if err := a.mutate(r, item, "oauth2.update", "oauth2_client", id, map[string]string{"attributes": strings.Join(attributes, ",")}, op); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, nextID, "OAuth2+client+updated")
}
func oauthFlash(w http.ResponseWriter, r *http.Request, id, flash string) {
	http.Redirect(w, r, "/oauth2/"+url.PathEscape(id)+"?flash="+flash, http.StatusSeeOther)
}
func (a *App) oauth2OriginAdd(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	origin := strings.TrimSpace(r.FormValue("origin"))
	if err := domain.ValidateHTTPURL(origin, true); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), err.Error())
		return
	}
	client, _, _ := a.loadOAuth2(r)
	if client != nil {
		for _, existing := range client.Origins {
			if existing == origin {
				a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "That redirect/origin already exists.")
				return
			}
		}
	}
	if err := a.mutate(r, item, "oauth2.update", "oauth2_client", id, map[string]string{"attribute": "origin"}, func() error { return a.client.AddOAuth2Origin(r.Context(), item.Token, id, origin) }); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, id, "Origin+added")
}
func (a *App) oauth2OriginRemove(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	origin := r.FormValue("origin")
	if origin == "" {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "Origin is required.")
		return
	}
	if err := a.mutate(r, item, "oauth2.update", "oauth2_client", id, map[string]string{"attribute": "origin"}, func() error { return a.client.DeleteOAuth2Origin(r.Context(), item.Token, id, origin) }); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, id, "Origin+removed")
}
func (a *App) oauth2ScopeMapSet(w http.ResponseWriter, r *http.Request) { a.scopeMapSet(w, r, false) }
func (a *App) oauth2SupplementalScopeMapSet(w http.ResponseWriter, r *http.Request) {
	a.scopeMapSet(w, r, true)
}
func (a *App) scopeMapSet(w http.ResponseWriter, r *http.Request, supplemental bool) {
	item := current(r)
	id, group := r.PathValue("id"), strings.TrimSpace(r.FormValue("group"))
	scopes, err := domain.ParseUniqueWords(r.FormValue("scopes"))
	if err != nil || group == "" {
		message := "Group and at least one unique scope are required."
		if err != nil {
			message = err.Error()
		}
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), message)
		return
	}
	action := "oauth2.scope_map.set"
	op := func() error { return a.client.SetOAuth2ScopeMap(r.Context(), item.Token, id, group, scopes) }
	if supplemental {
		action = "oauth2.supplemental_scope_map.set"
		op = func() error {
			return a.client.SetOAuth2SupplementalScopeMap(r.Context(), item.Token, id, group, scopes)
		}
	}
	if err := a.mutate(r, item, action, "oauth2_client", id, map[string]string{"group": group, "scopes": strings.Join(scopes, " ")}, op); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, id, "Scope+mapping+saved")
}
func (a *App) oauth2ScopeMapDelete(w http.ResponseWriter, r *http.Request) {
	a.scopeMapDelete(w, r, false)
}
func (a *App) oauth2SupplementalScopeMapDelete(w http.ResponseWriter, r *http.Request) {
	a.scopeMapDelete(w, r, true)
}
func (a *App) scopeMapDelete(w http.ResponseWriter, r *http.Request, supplemental bool) {
	item := current(r)
	id, group := r.PathValue("id"), r.FormValue("group")
	if group == "" || r.FormValue("confirmation") != group {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "Confirmation must match the group identifier.")
		return
	}
	action := "oauth2.scope_map.delete"
	op := func() error { return a.client.DeleteOAuth2ScopeMap(r.Context(), item.Token, id, group) }
	if supplemental {
		action = "oauth2.supplemental_scope_map.delete"
		op = func() error { return a.client.DeleteOAuth2SupplementalScopeMap(r.Context(), item.Token, id, group) }
	}
	if err := a.mutate(r, item, action, "oauth2_client", id, map[string]string{"group": group}, op); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, id, "Scope+mapping+removed")
}
func (a *App) oauth2ClaimMapSet(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id, claim, group := r.PathValue("id"), strings.TrimSpace(r.FormValue("claim")), strings.TrimSpace(r.FormValue("group"))
	join := r.FormValue("join")
	values, err := domain.ParseUniqueWords(r.FormValue("values"))
	if !domain.ValidClaimName(claim) || group == "" || (join != "csv" && join != "ssv" && join != "array") || err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "Enter a valid claim name, group, join strategy, and at least one unique value.")
		return
	}
	op := func() error {
		if err := a.client.SetOAuth2ClaimJoin(r.Context(), item.Token, id, claim, join); err != nil {
			return err
		}
		return a.client.SetOAuth2ClaimMap(r.Context(), item.Token, id, claim, group, values)
	}
	if err := a.mutate(r, item, "oauth2.claim_map.set", "oauth2_client", id, map[string]string{"claim": claim, "group": group, "join": join}, op); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, id, "Claim+mapping+saved")
}
func (a *App) oauth2ClaimMapDelete(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id, claim, group := r.PathValue("id"), r.FormValue("claim"), r.FormValue("group")
	if !domain.ValidClaimName(claim) || group == "" || r.FormValue("confirmation") != claim {
		a.mutationError(w, r, "OAuth2 client", "oauth2", validationError(), "Confirmation must match the claim name.")
		return
	}
	if err := a.mutate(r, item, "oauth2.claim_map.delete", "oauth2_client", id, map[string]string{"claim": claim, "group": group}, func() error { return a.client.DeleteOAuth2ClaimMap(r.Context(), item.Token, id, claim, group) }); err != nil {
		a.mutationError(w, r, "OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, id, "Claim+mapping+removed")
}
func (a *App) oauth2SecretReveal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/oauth2/"+url.PathEscape(id)) {
		return
	}
	item := current(r)
	var secret string
	err := a.mutate(r, item, "oauth2.secret.reveal", "oauth2_client", id, nil, func() error {
		var e error
		secret, e = a.client.GetOAuth2BasicSecret(r.Context(), item.Token, id)
		return e
	})
	if err != nil {
		a.mutationError(w, r, "Reveal secret", "oauth2", err, safeError(err))
		return
	}
	w.Header().Set("Pragma", "no-cache")
	data := templates.SecretData{LayoutData: a.layout(r, "Confidential client secret", "oauth2"), Kind: "OAuth2 client secret", Secret: secret, BackURL: "/oauth2/" + url.PathEscape(id)}
	a.render(w, r, http.StatusOK, templates.Secret(data))
}
func (a *App) oauth2SecretReset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/oauth2/"+url.PathEscape(id)) {
		return
	}
	if r.FormValue("confirmation") != id {
		a.mutationError(w, r, "Reset confidential secret", "oauth2", validationError(), "Confirmation did not match the client name.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "oauth2.secret.reset", "oauth2_client", id, nil, func() error { return a.client.ResetOAuth2BasicSecret(r.Context(), item.Token, id) }); err != nil {
		a.mutationError(w, r, "Reset confidential secret", "oauth2", err, safeError(err))
		return
	}
	oauthFlash(w, r, id, "Confidential+client+secret+reset")
}
func (a *App) oauth2DeletePage(w http.ResponseWriter, r *http.Request) {
	client, groups, err := a.loadOAuth2(r)
	if err != nil || client == nil {
		a.renderError(w, r, "Delete OAuth2 client", "oauth2", notFound(err))
		return
	}
	a.render(w, r, http.StatusOK, templates.DeleteOAuth2Client(templates.OAuth2ClientData{LayoutData: a.layout(r, "Delete "+client.Name, "oauth2"), Client: *client, Groups: groups}))
}
func (a *App) oauth2Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/oauth2/"+url.PathEscape(id)+"/delete") {
		return
	}
	if r.FormValue("confirmation") != id {
		a.mutationError(w, r, "Delete OAuth2 client", "oauth2", validationError(), "Confirmation did not match the client name.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "oauth2.delete", "oauth2_client", id, nil, func() error { return a.client.DeleteOAuth2Client(r.Context(), item.Token, id) }); err != nil {
		a.mutationError(w, r, "Delete OAuth2 client", "oauth2", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/oauth2?flash=OAuth2+client+deleted", http.StatusSeeOther)
}
