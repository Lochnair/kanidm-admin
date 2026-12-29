package httpapp

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

func (a *App) serviceAccountList(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	accounts, err := a.client.ListServiceAccounts(r.Context(), item.Token)
	if err != nil {
		a.renderError(w, r, "Service accounts", "service_accounts", err)
		return
	}
	q, sortBy := r.URL.Query().Get("q"), r.URL.Query().Get("sort")
	accounts = domain.FilterServiceAccounts(accounts, q, sortBy)
	if r.Header.Get("HX-Request") == "true" {
		a.render(w, r, http.StatusOK, templates.ServiceAccountsTable(accounts))
		return
	}
	data := templates.ServiceAccountsData{LayoutData: a.layout(r, "Service accounts", "service_accounts"), Accounts: accounts, Query: q, Sort: sortBy}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.ServiceAccounts(data))
}
func (a *App) serviceAccountNew(w http.ResponseWriter, r *http.Request) {
	groups, _ := a.client.ListGroups(r.Context(), current(r).Token)
	a.render(w, r, http.StatusOK, templates.ServiceAccountForm(a.layout(r, "Create service account", "service_accounts"), nil, groups))
}
func (a *App) serviceAccountCreate(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	input := domain.CreateServiceAccountInput{Name: strings.TrimSpace(r.FormValue("name")), DisplayName: strings.TrimSpace(r.FormValue("displayname")), ManagedBy: strings.TrimSpace(r.FormValue("managed_by"))}
	if !safeName.MatchString(input.Name) || input.DisplayName == "" || input.ManagedBy == "" {
		a.mutationError(w, r, "Create service account", "service_accounts", validationError(), "Name, display name, and managing group are required.")
		return
	}
	if err := a.mutate(r, item, "service_account.create", "service_account", input.Name, map[string]string{"managed_by": input.ManagedBy}, func() error { return a.client.CreateServiceAccount(r.Context(), item.Token, input) }); err != nil {
		a.mutationError(w, r, "Create service account", "service_accounts", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/service-accounts/"+url.PathEscape(input.Name)+"?flash=Service+account+created", http.StatusSeeOther)
}
func (a *App) loadServiceAccount(r *http.Request) (*domain.ServiceAccount, []domain.ServiceAccountToken, []domain.Group, error) {
	item := current(r)
	account, err := a.client.GetServiceAccount(r.Context(), item.Token, r.PathValue("id"))
	if err != nil || account == nil {
		return account, nil, nil, err
	}
	tokens, _ := a.client.ListServiceAccountTokens(r.Context(), item.Token, account.Name)
	groups, _ := a.client.ListGroups(r.Context(), item.Token)
	keys, _ := a.client.ListServiceAccountSSHKeys(r.Context(), item.Token, account.Name)
	account.SSHKeys = keys
	return account, tokens, groups, nil
}
func (a *App) serviceAccountDetail(w http.ResponseWriter, r *http.Request) {
	account, tokens, groups, err := a.loadServiceAccount(r)
	if err != nil || account == nil {
		a.renderError(w, r, "Service account", "service_accounts", notFound(err))
		return
	}
	item := current(r)
	credStatus, credErr := a.client.GetServiceAccountCredentialStatus(r.Context(), item.Token, account.Name)
	data := templates.ServiceAccountData{
		LayoutData:                  a.layout(r, account.DisplayName, "service_accounts"),
		Account:                     *account,
		Tokens:                      tokens,
		Groups:                      groups,
		CredentialStatus:            credStatus,
		CredentialStatusUnavailable: credErr != nil,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.ServiceAccountDetail(data))
}
func (a *App) serviceAccountEdit(w http.ResponseWriter, r *http.Request) {
	item := current(r)
	id := r.PathValue("id")
	input := domain.UpdateServiceAccountInput{DisplayName: strings.TrimSpace(r.FormValue("displayname")), ManagedBy: strings.TrimSpace(r.FormValue("managed_by"))}
	if input.DisplayName == "" || input.ManagedBy == "" {
		a.mutationError(w, r, "Service account", "service_accounts", validationError(), "Display name and managing group are required.")
		return
	}
	attrs := []string{"displayname", "entry_managed_by"}
	nextID := id
	if r.Form.Has("name") {
		name := strings.TrimSpace(r.FormValue("name"))
		if !safeName.MatchString(name) {
			a.mutationError(w, r, "Service account", "service_accounts", validationError(), "Name must use lowercase letters, numbers, dot, underscore or hyphen.")
			return
		}
		if name != id {
			input.Name = name
			nextID = name
			attrs = append([]string{"name"}, attrs...)
		}
	}
	if r.Form.Has("emails") {
		emails, err := domain.ParseEmails(r.FormValue("emails"))
		if err != nil {
			a.mutationError(w, r, "Service account", "service_accounts", validationError(), err.Error())
			return
		}
		input.Emails = &emails
		attrs = append(attrs, "mail")
	}
	if err := a.mutate(r, item, "service_account.update", "service_account", id, map[string]string{"attributes": strings.Join(attrs, ",")}, func() error { return a.client.UpdateServiceAccount(r.Context(), item.Token, id, input) }); err != nil {
		a.mutationError(w, r, "Service account", "service_accounts", err, safeError(err))
		return
	}
	serviceFlash(w, r, nextID, "Service+account+updated")
}
func (a *App) serviceAccountValidity(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/service-accounts/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	account, err := a.client.GetServiceAccount(r.Context(), item.Token, id)
	if err != nil || account == nil {
		a.renderError(w, r, "Service account", "service_accounts", notFound(err))
		return
	}
	a.updateAccountValidity(w, r, id, accountValidityOps{
		title:            "Account validity",
		active:           "service_accounts",
		targetType:       "service_account",
		actionName:       "service_account.validity.update",
		backURL:          backURL,
		currentValidFrom: account.ValidFrom,
		currentExpireAt:  account.ExpireAt,
		setValidFrom:     func(v string) error { return a.client.SetServiceAccountValidFrom(r.Context(), item.Token, id, v) },
		clearValidFrom:   func() error { return a.client.ClearServiceAccountValidFrom(r.Context(), item.Token, id) },
		setExpireAt:      func(v string) error { return a.client.SetServiceAccountExpireAt(r.Context(), item.Token, id, v) },
		clearExpireAt:    func() error { return a.client.ClearServiceAccountExpireAt(r.Context(), item.Token, id) },
	})
}
func serviceFlash(w http.ResponseWriter, r *http.Request, id, flash string) {
	http.Redirect(w, r, "/service-accounts/"+url.PathEscape(id)+"?flash="+flash, http.StatusSeeOther)
}
func (a *App) serviceAccountDeletePage(w http.ResponseWriter, r *http.Request) {
	account, tokens, groups, err := a.loadServiceAccount(r)
	if err != nil || account == nil {
		a.renderError(w, r, "Delete service account", "service_accounts", notFound(err))
		return
	}
	a.render(w, r, http.StatusOK, templates.DeleteServiceAccount(templates.ServiceAccountData{LayoutData: a.layout(r, "Delete "+account.Name, "service_accounts"), Account: *account, Tokens: tokens, Groups: groups}))
}
func (a *App) serviceAccountDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/service-accounts/"+url.PathEscape(id)+"/delete") {
		return
	}
	if r.FormValue("confirmation") != id {
		a.mutationError(w, r, "Delete service account", "service_accounts", validationError(), "Confirmation did not match the service-account name.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "service_account.delete", "service_account", id, nil, func() error { return a.client.DeleteServiceAccount(r.Context(), item.Token, id) }); err != nil {
		a.mutationError(w, r, "Delete service account", "service_accounts", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/service-accounts?flash=Service+account+deleted", http.StatusSeeOther)
}
func (a *App) serviceAccountTokenCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/service-accounts/"+url.PathEscape(id)) {
		return
	}
	item := current(r)
	label := strings.TrimSpace(r.FormValue("label"))
	if label == "" || len(label) > 128 {
		a.mutationError(w, r, "Create API token", "service_accounts", validationError(), "A token label of at most 128 characters is required.")
		return
	}
	var expiry *time.Time
	raw := strings.TrimSpace(r.FormValue("expiry"))
	if raw == "" && r.FormValue("no_expiry") != "on" {
		a.mutationError(w, r, "Create API token", "service_accounts", validationError(), "Choose a future expiry or explicitly confirm no expiry.")
		return
	}
	if raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil || !parsed.After(time.Now()) {
			a.mutationError(w, r, "Create API token", "service_accounts", validationError(), "Expiry must be a future RFC3339 timestamp.")
			return
		}
		expiry = &parsed
	}
	input := domain.CreateServiceAccountTokenInput{Label: label, Expiry: expiry, ReadWrite: r.FormValue("read_write") == "on", Compact: false}
	var secret string
	metadata := map[string]string{"label": label, "access": "read-only"}
	if input.ReadWrite {
		metadata["access"] = "read-write"
	}
	if expiry != nil {
		metadata["expiry"] = expiry.Format(time.RFC3339)
	} else {
		metadata["expiry"] = "none"
	}
	err := a.mutate(r, item, "service_account.api_token.create", "service_account", id, metadata, func() error {
		var e error
		secret, e = a.client.CreateServiceAccountToken(r.Context(), item.Token, id, input)
		return e
	})
	if err != nil {
		a.mutationError(w, r, "Create API token", "service_accounts", err, safeError(err))
		return
	}
	w.Header().Set("Pragma", "no-cache")
	data := templates.SecretData{LayoutData: a.layout(r, "API token created", "service_accounts"), Kind: "Service-account API token", Secret: secret, BackURL: "/service-accounts/" + url.PathEscape(id), OneTime: true}
	a.render(w, r, http.StatusOK, templates.Secret(data))
}
func (a *App) serviceAccountTokenRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/service-accounts/"+url.PathEscape(id)) {
		return
	}
	tokenID := r.PathValue("token")
	label := r.FormValue("label")
	if tokenID == "" || r.FormValue("confirmation") != tokenID {
		a.mutationError(w, r, "Revoke API token", "service_accounts", validationError(), "Confirmation must match the token UUID.")
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "service_account.api_token.revoke", "service_account", id, map[string]string{"token_id": tokenID, "label": label}, func() error { return a.client.DeleteServiceAccountToken(r.Context(), item.Token, id, tokenID) }); err != nil {
		a.mutationError(w, r, "Revoke API token", "service_accounts", err, safeError(err))
		return
	}
	serviceFlash(w, r, id, "API+token+revoked")
}
func (a *App) serviceAccountCredentialGenerate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	backURL := "/service-accounts/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	if err := a.audit.Check(); err != nil {
		a.mutationError(w, r, "Generate service account password", "service_accounts", err, safeError(err))
		return
	}
	item := current(r)
	const action = "service_account.credential.generate"
	secret, err := a.client.GenerateServiceAccountPassword(r.Context(), item.Token, id)
	result, category := "success", "ok"
	if err != nil {
		result, category = "failure", categoryOf(err)
	}
	auditErr := a.audit.Record(a.event(r, item, action, "service_account", id, result, category, nil))
	logArgs := []any{"request_id", rid(r), "operator_uuid", item.UserUUID, "operator_spn", item.Principal, "action", action, "target_type", "service_account", "target_id", id, "result", result, "api_category", category}
	var apiErr *kanidm.APIError
	if errors.As(err, &apiErr) {
		logArgs = append(logArgs, "status", apiErr.Status, "operation", apiErr.Operation)
		if apiErr.Code != "" {
			logArgs = append(logArgs, "kanidm_error", apiErr.Code)
		}
	}
	a.logger.Info("administrative mutation", logArgs...)
	if err != nil {
		if auditErr != nil {
			a.logger.Error("post-mutation audit write failed", "request_id", rid(r), "action", action, "target_id", id, "error", auditErr)
		}
		a.mutationError(w, r, "Generate service account password", "service_accounts", err, safeError(err))
		return
	}
	var warning string
	if auditErr != nil {
		a.logger.Error("post-mutation audit write failed after password generation", "request_id", rid(r), "action", action, "target_id", id, "error", auditErr)
		warning = "The service-account password was generated in Kanidm, but recording the audit log entry failed. Copy this password now and check the audit log sink."
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	data := templates.SecretData{
		LayoutData: a.layout(r, "Generated service account password", "service_accounts"),
		Kind:       "Service-account generated password",
		Secret:     secret,
		BackURL:    backURL,
		Warning:    warning,
		OneTime:    true,
	}
	a.render(w, r, http.StatusOK, templates.Secret(data))
}
