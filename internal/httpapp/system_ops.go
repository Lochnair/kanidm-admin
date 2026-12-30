package httpapp

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
)

// --- Outbound Message Queue ---

func (a *App) systemMessages(w http.ResponseWriter, r *http.Request) {
	messages, err := a.client.ListMessages(r.Context(), current(r).Token)
	if err != nil {
		a.renderError(w, r, "Message queue", "system", err)
		return
	}
	data := templates.SystemMessagesData{
		LayoutData: a.layout(r, "Message queue", "system"),
		Messages:   messages,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemMessages(data))
}

func (a *App) systemMessageDetail(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateMessageID(r.PathValue("id"))
	if err != nil {
		a.renderError(w, r, "Message details", "system", validationError())
		return
	}
	msg, err := a.client.GetMessage(r.Context(), current(r).Token, id)
	if err != nil || msg == nil {
		a.renderError(w, r, "Message details", "system", notFound(err))
		return
	}
	data := templates.SystemMessageDetailData{
		LayoutData: a.layout(r, "Message "+msg.ID, "system"),
		Message:    *msg,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemMessageDetail(data))
}

func (a *App) systemMessageMarkSent(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateMessageID(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Mark message as sent", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/messages/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.message.mark_sent", "message", id, nil, func() error {
		return a.client.MarkMessageSent(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Mark message as sent", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/messages?flash=Message+marked+as+sent", http.StatusSeeOther)
}

func (a *App) systemMessageResend(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateMessageID(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Resend message", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/messages/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.message.resend", "message", id, nil, func() error {
		return a.client.ResendMessage(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Resend message", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/messages?flash=Message+queued+for+resend", http.StatusSeeOther)
}

func (a *App) systemMessageSendTest(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/messages") {
		return
	}
	person, err := domain.ValidatePersonTarget(r.FormValue("person"))
	if err != nil {
		a.mutationError(w, r, "Send test message", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.message.send_test", "person", person, nil, func() error {
		return a.client.SendTestMessage(r.Context(), item.Token, person)
	}); err != nil {
		a.mutationError(w, r, "Send test message", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/messages?flash=Test+message+queued", http.StatusSeeOther)
}

// --- Client Applications ---

func (a *App) systemApplications(w http.ResponseWriter, r *http.Request) {
	apps, err := a.client.ListScimApplications(r.Context(), current(r).Token)
	if err != nil {
		a.renderError(w, r, "Client applications", "system", err)
		return
	}
	data := templates.SystemApplicationsData{
		LayoutData:   a.layout(r, "Client applications", "system"),
		Applications: apps,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemApplications(data))
}

func (a *App) systemApplicationDetail(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateApplicationID(r.PathValue("id"))
	if err != nil {
		a.renderError(w, r, "Application details", "system", validationError())
		return
	}
	app, err := a.client.GetScimApplication(r.Context(), current(r).Token, id)
	if err != nil || app == nil {
		a.renderError(w, r, "Application details", "system", notFound(err))
		return
	}
	data := templates.SystemApplicationDetailData{
		LayoutData:  a.layout(r, "Application "+app.TargetID(), "system"),
		Application: *app,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemApplicationDetail(data))
}

func (a *App) systemApplicationCreate(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/applications") {
		return
	}
	input, err := domain.ValidateCreateApplicationInput(
		r.FormValue("name"),
		r.FormValue("display_name"),
		r.FormValue("linked_group"),
	)
	if err != nil {
		a.mutationError(w, r, "Create application", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.application.create", "application", input.Name, map[string]string{
		"display_name": input.DisplayName,
		"linked_group": input.LinkedGroup,
	}, func() error {
		_, e := a.client.CreateScimApplication(r.Context(), item.Token, input)
		return e
	}); err != nil {
		a.mutationError(w, r, "Create application", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/applications?flash=Application+created", http.StatusSeeOther)
}

func (a *App) systemApplicationDelete(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateApplicationID(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Delete application", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/applications/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	appUUID := strings.TrimSpace(r.FormValue("uuid"))
	if !uuidPattern.MatchString(appUUID) {
		a.mutationError(w, r, "Delete application", "system", validationError(), "A valid application UUID is required.")
		return
	}
	item := current(r)
	appObj, err := a.client.GetScimApplication(r.Context(), item.Token, appUUID)
	if err != nil || appObj == nil {
		resolved := notFound(err)
		a.mutationError(w, r, "Delete application", "system", resolved, safeError(resolved))
		return
	}
	expectedName := appObj.Name
	if expectedName == "" {
		expectedName = appObj.TargetID()
	}
	if strings.TrimSpace(r.FormValue("confirmation")) != expectedName {
		a.mutationError(w, r, "Delete application", "system", validationError(), "Confirmation must match the current application name.")
		return
	}
	if err := a.mutate(r, item, "system.application.delete", "application", appUUID, map[string]string{
		"name": expectedName,
	}, func() error {
		return a.client.DeleteScimApplication(r.Context(), item.Token, appUUID)
	}); err != nil {
		a.mutationError(w, r, "Delete application", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/applications?flash=Application+deleted", http.StatusSeeOther)
}

// --- External IDM Sync Accounts ---

func (a *App) systemSyncAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := a.client.ListSyncAccounts(r.Context(), current(r).Token)
	if err != nil {
		a.renderError(w, r, "Sync accounts", "system", err)
		return
	}
	data := templates.SystemSyncAccountsData{
		LayoutData: a.layout(r, "Sync accounts", "system"),
		Accounts:   accounts,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemSyncAccounts(data))
}

func (a *App) systemSyncAccountCreate(w http.ResponseWriter, r *http.Request) {
	if !a.requireRecent(w, r, "/system/sync") {
		return
	}
	name, err := domain.ValidateSyncAccountName(r.FormValue("name"))
	if err != nil {
		a.mutationError(w, r, "Create sync account", "system", validationError(), err.Error())
		return
	}
	description, err := domain.ValidateSyncAccountDescription(r.FormValue("description"))
	if err != nil {
		a.mutationError(w, r, "Create sync account", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.sync_account.create", "sync_account", name, nil, func() error {
		return a.client.CreateSyncAccount(r.Context(), item.Token, name, description)
	}); err != nil {
		a.mutationError(w, r, "Create sync account", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/sync/"+url.PathEscape(name)+"?flash=Sync+account+created", http.StatusSeeOther)
}

func (a *App) systemSyncAccountDetail(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.renderError(w, r, "Sync account", "system", validationError())
		return
	}
	token := current(r).Token
	acct, err := a.client.GetSyncAccount(r.Context(), token, id)
	if err != nil || acct == nil {
		a.renderError(w, r, "Sync account", "system", notFound(err))
		return
	}
	if portal, portalErr := a.client.GetSyncAccountCredentialPortal(r.Context(), token, id); portalErr == nil {
		acct.CredentialPortal = portal
	}
	if attrs, attrsErr := a.client.GetSyncAccountYieldAttributes(r.Context(), token, id); attrsErr == nil {
		acct.YieldAttributes = attrs
	}
	data := templates.SystemSyncAccountDetailData{
		LayoutData: a.layout(r, "Sync account "+acct.TargetID(), "system"),
		Account:    *acct,
	}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.SystemSyncAccountDetail(data))
}

func (a *App) systemSyncAccountTokenGenerate(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Generate sync token", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/sync/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	label, err := domain.ValidateSyncTokenLabel(r.FormValue("label"))
	if err != nil {
		a.mutationError(w, r, "Generate sync token", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	var secret string
	err = a.mutate(r, item, "system.sync_account.token.generate", "sync_account", id, map[string]string{
		"label": label,
	}, func() error {
		var e error
		secret, e = a.client.GenerateSyncAccountToken(r.Context(), item.Token, id, label)
		return e
	})
	if err != nil {
		a.mutationError(w, r, "Generate sync token", "system", err, safeError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	data := templates.SecretData{
		LayoutData: a.layout(r, "Sync account bearer token", "system"),
		Kind:       "External IDM sync account bearer token",
		Secret:     secret,
		BackURL:    backURL,
		OneTime:    true,
	}
	a.render(w, r, http.StatusOK, templates.Secret(data))
}

func (a *App) systemSyncAccountTokenDestroy(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Destroy sync token", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/sync/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.sync_account.token.destroy", "sync_account", id, nil, func() error {
		return a.client.DestroySyncAccountToken(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Destroy sync token", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=Sync+bearer+token+revoked", http.StatusSeeOther)
}

func (a *App) systemSyncAccountCredentialPortal(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Update credential portal", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/sync/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	portalURL, err := domain.ValidateCredentialPortalURL(r.FormValue("url"))
	if err != nil {
		a.mutationError(w, r, "Update credential portal", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.sync_account.credential_portal.set", "sync_account", id, map[string]string{
		"configured": fmt.Sprintf("%t", portalURL != ""),
	}, func() error {
		return a.client.SetSyncAccountCredentialPortal(r.Context(), item.Token, id, portalURL)
	}); err != nil {
		a.mutationError(w, r, "Update credential portal", "system", err, safeError(err))
		return
	}
	flash := "Credential+portal+cleared"
	if portalURL != "" {
		flash = "Credential+portal+updated"
	}
	http.Redirect(w, r, backURL+"?flash="+flash, http.StatusSeeOther)
}

func (a *App) systemSyncAccountYieldAttributes(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Update yielded attributes", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/sync/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	attrs, err := domain.ParseYieldAttributes(r.FormValue("attributes"))
	if err != nil {
		a.mutationError(w, r, "Update yielded attributes", "system", validationError(), err.Error())
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.sync_account.yield_attributes.set", "sync_account", id, map[string]string{
		"count": fmt.Sprintf("%d", len(attrs)),
	}, func() error {
		return a.client.SetSyncAccountYieldAttributes(r.Context(), item.Token, id, attrs)
	}); err != nil {
		a.mutationError(w, r, "Update yielded attributes", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=Yielded+attributes+updated", http.StatusSeeOther)
}

func (a *App) systemSyncAccountForceRefresh(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Force refresh sync account", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/sync/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	item := current(r)
	if err := a.mutate(r, item, "system.sync_account.force_refresh", "sync_account", id, nil, func() error {
		return a.client.ForceRefreshSyncAccount(r.Context(), item.Token, id)
	}); err != nil {
		a.mutationError(w, r, "Force refresh sync account", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, backURL+"?flash=Sync+cookie+reset+for+full+refresh", http.StatusSeeOther)
}

func (a *App) systemSyncAccountFinalise(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Finalise sync account", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/sync/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	acctUUID := strings.TrimSpace(r.FormValue("uuid"))
	if !uuidPattern.MatchString(acctUUID) {
		a.mutationError(w, r, "Finalise sync account", "system", validationError(), "A valid sync account UUID is required.")
		return
	}
	item := current(r)
	acct, err := a.client.GetSyncAccount(r.Context(), item.Token, acctUUID)
	if err != nil || acct == nil {
		resolved := notFound(err)
		a.mutationError(w, r, "Finalise sync account", "system", resolved, safeError(resolved))
		return
	}
	expectedName := acct.Name
	if expectedName == "" {
		expectedName = acct.TargetID()
	}
	if strings.TrimSpace(r.FormValue("confirmation")) != expectedName {
		a.mutationError(w, r, "Finalise sync account", "system", validationError(), "Confirmation must match the current sync account name.")
		return
	}
	if err := a.mutate(r, item, "system.sync_account.finalise", "sync_account", acctUUID, map[string]string{
		"name": expectedName,
	}, func() error {
		return a.client.FinaliseSyncAccount(r.Context(), item.Token, acctUUID)
	}); err != nil {
		a.mutationError(w, r, "Finalise sync account", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/sync?flash=Sync+account+finalised", http.StatusSeeOther)
}

func (a *App) systemSyncAccountTerminate(w http.ResponseWriter, r *http.Request) {
	id, err := domain.ValidateSyncAccountName(r.PathValue("id"))
	if err != nil {
		a.mutationError(w, r, "Terminate sync account", "system", validationError(), err.Error())
		return
	}
	backURL := "/system/sync/" + url.PathEscape(id)
	if !a.requireRecent(w, r, backURL) {
		return
	}
	acctUUID := strings.TrimSpace(r.FormValue("uuid"))
	if !uuidPattern.MatchString(acctUUID) {
		a.mutationError(w, r, "Terminate sync account", "system", validationError(), "A valid sync account UUID is required.")
		return
	}
	item := current(r)
	acct, err := a.client.GetSyncAccount(r.Context(), item.Token, acctUUID)
	if err != nil || acct == nil {
		resolved := notFound(err)
		a.mutationError(w, r, "Terminate sync account", "system", resolved, safeError(resolved))
		return
	}
	expectedName := acct.Name
	if expectedName == "" {
		expectedName = acct.TargetID()
	}
	if strings.TrimSpace(r.FormValue("confirmation")) != expectedName {
		a.mutationError(w, r, "Terminate sync account", "system", validationError(), "Confirmation must match the current sync account name.")
		return
	}
	if err := a.mutate(r, item, "system.sync_account.terminate", "sync_account", acctUUID, map[string]string{
		"name": expectedName,
	}, func() error {
		return a.client.TerminateSyncAccount(r.Context(), item.Token, acctUUID)
	}); err != nil {
		a.mutationError(w, r, "Terminate sync account", "system", err, safeError(err))
		return
	}
	http.Redirect(w, r, "/system/sync?flash=Sync+account+terminated", http.StatusSeeOther)
}
