package httpapp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/credentialupdate"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
	"github.com/Lochnair/kanidm-admin/v2/web/templates"
	qrcode "github.com/skip2/go-qrcode"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

func (a *App) personCredentials(w http.ResponseWriter, r *http.Request) {
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Credentials", "people", notFound(err))
		return
	}
	item := current(r)
	status, statusErr := a.client.GetCredentialStatus(r.Context(), item.Token, person.Name)
	result, category := "success", "ok"
	if statusErr != nil {
		result, category = "failure", categoryOf(statusErr)
	}
	if err := a.audit.Record(a.event(r, item, "credential.status.view", "person", person.Name, result, category, nil)); err != nil {
		a.logger.Warn("credential status audit unavailable", "request_id", rid(r))
	}
	sessions, sessionsErr := a.client.ListUserSessions(r.Context(), item.Token, person.Name)
	data := templates.CredentialsData{LayoutData: a.layout(r, "Credentials for "+person.Name, "people"), Person: *person, Status: status, StatusUnavailable: statusErr != nil, ActiveSessions: len(sessions), SessionsUnavailable: sessionsErr != nil, AssistedEnabled: a.cfg.EnableAssistedCredentialUpdates}
	data.Flash = r.URL.Query().Get("flash")
	a.render(w, r, http.StatusOK, templates.Credentials(data))
}

func parseTTL(preset, custom string, optional bool) (uint64, bool, error) {
	raw := strings.TrimSpace(preset)
	if raw == "custom" {
		raw = strings.TrimSpace(custom)
	}
	if raw == "" && optional {
		return 0, false, nil
	}
	if raw == "" {
		return 0, false, errors.New("choose a positive lifetime")
	}
	if seconds, err := strconv.ParseUint(raw, 10, 64); err == nil {
		if seconds == 0 {
			return 0, false, errors.New("lifetime must be positive")
		}
		return seconds, true, nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration <= 0 {
		return 0, false, errors.New("lifetime must be a positive duration")
	}
	seconds := duration / time.Second
	if seconds <= 0 {
		return 0, false, errors.New("lifetime must be at least one second")
	}
	return uint64(seconds), true, nil
}
func recoveryURL(base, token string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/ui/reset"
	u.RawQuery = ""
	u.Fragment = ""
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (a *App) credentialRecoveryLink(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/people/"+url.PathEscape(id)+"/credentials") {
		return
	}
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Recovery link", "people", notFound(err))
		return
	}
	ttl, _, err := parseTTL(r.FormValue("ttl"), r.FormValue("custom_ttl"), false)
	if err != nil {
		a.mutationError(w, r, "Recovery link", "people", validationError(), err.Error())
		return
	}
	item := current(r)
	metadata := map[string]string{"ttl_seconds": strconv.FormatUint(ttl, 10)}
	var intent domain.CUIntentToken
	err = a.mutate(r, item, "credential.intent.create", "person", person.Name, metadata, func() error {
		var e error
		intent, e = a.client.CreateCredentialUpdateIntent(r.Context(), item.Token, person.Name, ttl)
		if e == nil {
			metadata["expiry_time"] = time.Unix(intent.ExpiryTime, 0).UTC().Format(time.RFC3339)
		}
		return e
	})
	if err != nil {
		a.mutationError(w, r, "Recovery link", "people", err, "Recovery token creation failed: "+safeError(err))
		return
	}
	link, err := recoveryURL(a.cfg.KanidmURL, intent.Token)
	if err != nil {
		a.errorText(w, http.StatusInternalServerError, "Recovery link could not be constructed.")
		return
	}
	w.Header().Set("Pragma", "no-cache")
	data := templates.RecoveryLinkData{LayoutData: a.layout(r, "One-time recovery link", "people"), Person: *person, Link: link, Expiry: time.Unix(intent.ExpiryTime, 0).UTC()}
	a.render(w, r, http.StatusOK, templates.RecoveryLink(data))
	intent.Token = ""
	link = ""
}

func redactEmail(value string) string {
	parts := strings.Split(value, "@")
	if len(parts) != 2 {
		return "alternate"
	}
	return "***@" + parts[1]
}
func (a *App) credentialRecoveryEmail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/people/"+url.PathEscape(id)+"/credentials") {
		return
	}
	if r.FormValue("confirm") != "on" {
		a.mutationError(w, r, "Recovery email", "people", validationError(), "Confirm the recovery-email destination.")
		return
	}
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Recovery email", "people", notFound(err))
		return
	}
	ttl, present, err := parseTTL(r.FormValue("ttl"), "", true)
	if err != nil {
		a.mutationError(w, r, "Recovery email", "people", validationError(), err.Error())
		return
	}
	var ttlPtr *uint64
	if present {
		ttlPtr = &ttl
	}
	email := strings.TrimSpace(r.FormValue("email"))
	var emailPtr *string
	destination := "account-default"
	if email != "" {
		parsed, e := mail.ParseAddress(email)
		if e != nil || parsed.Address != email {
			a.mutationError(w, r, "Recovery email", "people", validationError(), "Enter a valid alternate email address.")
			return
		}
		emailPtr = &email
		destination = redactEmail(email)
	}
	item := current(r)
	metadata := map[string]string{"destination": destination}
	if present {
		metadata["ttl_seconds"] = strconv.FormatUint(ttl, 10)
	}
	err = a.mutate(r, item, "credential.intent.send", "person", person.Name, metadata, func() error {
		return a.client.SendCredentialUpdateIntent(r.Context(), item.Token, person.Name, domain.CUIntentSend{TTL: ttlPtr, Email: emailPtr})
	})
	email = ""
	if err != nil {
		a.mutationError(w, r, "Recovery email", "people", err, "Recovery email failed: "+safeError(err))
		return
	}
	http.Redirect(w, r, "/people/"+url.PathEscape(person.Name)+"/credentials?flash=Kanidm+accepted+the+recovery+email+request", http.StatusSeeOther)
}

func (a *App) assistedAllowed(w http.ResponseWriter) bool {
	if a.cfg.EnableAssistedCredentialUpdates {
		return true
	}
	a.errorText(w, http.StatusForbidden, "Administrator-assisted credential updates are disabled.")
	return false
}
func (a *App) credentialUpdateStart(w http.ResponseWriter, r *http.Request) {
	if !a.assistedAllowed(w) {
		return
	}
	id := r.PathValue("id")
	if !a.requireRecent(w, r, "/people/"+url.PathEscape(id)+"/credentials") {
		return
	}
	person, err := a.loadPerson(r)
	if err != nil || person == nil {
		a.renderError(w, r, "Assisted credential update", "people", notFound(err))
		return
	}
	if r.FormValue("confirmation") != person.Name {
		a.mutationError(w, r, "Assisted credential update", "people", validationError(), "Confirmation did not match the target person's name.")
		return
	}
	item := current(r)
	var token domain.CUSessionToken
	var status domain.CUStatus
	err = a.mutate(r, item, "credential.update.start", "person", person.Name, nil, func() error {
		var e error
		token, status, e = a.client.BeginCredentialUpdate(r.Context(), item.Token, person.Name)
		return e
	})
	if err != nil {
		if token.Token != "" {
			_ = a.client.CancelCredentialUpdate(r.Context(), token)
			token.Token = ""
		}
		a.mutationError(w, r, "Assisted credential update", "people", err, safeError(err))
		return
	}
	flow, err := a.flows.Create(credentialupdate.CreateInput{OwnerSessionID: item.ID, OperatorUUID: item.UserUUID, OperatorPrincipal: item.Principal, TargetID: person.Name, SessionToken: token, Status: status})
	if err != nil {
		_ = a.client.CancelCredentialUpdate(r.Context(), token)
		a.mutationError(w, r, "Assisted credential update", "people", validationError(), err.Error())
		return
	}
	token.Token = ""
	http.Redirect(w, r, "/credential-updates/"+url.PathEscape(flow.ID), http.StatusSeeOther)
}

func (a *App) loadFlow(w http.ResponseWriter, r *http.Request) (credentialupdate.Flow, bool) {
	if !a.assistedAllowed(w) {
		return credentialupdate.Flow{}, false
	}
	flow, err := a.flows.Get(current(r).ID, r.PathValue("flow"))
	if err == nil {
		return flow, true
	}
	switch {
	case errors.Is(err, credentialupdate.ErrWrongOwner):
		a.errorText(w, http.StatusForbidden, "Credential flow belongs to another panel session.")
	case errors.Is(err, credentialupdate.ErrExpired):
		if expired, takeErr := a.flows.TakeExpired(current(r).ID, r.PathValue("flow")); takeErr == nil {
			a.cancelFlow(expired)
		}
		a.errorText(w, http.StatusGone, "Credential flow expired.")
	default:
		a.errorText(w, http.StatusNotFound, "Credential flow not found.")
	}
	return credentialupdate.Flow{}, false
}
func stateAllowsModify(state domain.CUCredState) bool { return state == domain.CUCredModifiable }
func stateAllowsRemove(state domain.CUCredState) bool {
	return state == domain.CUCredModifiable || state == domain.CUCredDeleteOnly
}

func (a *App) flowData(r *http.Request, flow credentialupdate.Flow) templates.CredentialFlowData {
	data := templates.CredentialFlowData{LayoutData: a.layout(r, "Assisted credential update", "people"), FlowID: flow.ID, TargetID: flow.TargetID, TargetDisplay: flow.Status.DisplayName, Status: flow.Status, Staged: flow.StagedCategories, Dirty: flow.Dirty}
	if flow.Status.MFARegState.Kind == "Passkey" && len(flow.Status.MFARegState.Challenge) > 0 {
		data.PasskeyChallenge = string(flow.Status.MFARegState.Challenge)
		rp, err := domain.ChallengeRPID(flow.Status.MFARegState.Challenge)
		if err == nil {
			data.PasskeyRPID = rp
			origin, _ := url.Parse(a.cfg.Origin())
			data.PasskeyCompatible = domain.WebAuthnOriginCompatible(origin.Scheme, origin.Hostname(), rp)
		}
	}
	return data
}
func (a *App) renderFlow(w http.ResponseWriter, r *http.Request, flow credentialupdate.Flow, status int, decorate func(*templates.CredentialFlowData)) {
	data := a.flowData(r, flow)
	if decorate != nil {
		decorate(&data)
	}
	a.render(w, r, status, templates.CredentialFlow(data))
}

func (a *App) credentialUpdatePage(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if flow.PendingOneTimeSecret {
		_ = a.flows.ClearOneTimeSecret(current(r).ID, flow.ID)
	}
	status, err := a.client.GetCredentialUpdateStatus(r.Context(), flow.SessionToken)
	if err != nil {
		if kanidm.IsCategory(err, kanidm.Unauthorized) {
			_, _ = a.flows.Delete(current(r).ID, flow.ID)
		}
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	status.ClearOneTimeSecrets()
	flow, err = a.flows.ReplaceStatus(current(r).ID, flow.ID, status)
	if err != nil {
		a.errorText(w, http.StatusGone, "Credential flow expired.")
		return
	}
	a.renderFlow(w, r, flow, http.StatusOK, nil)
}

func (a *App) credentialPasswordCheck(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsModify(flow.Status.PrimaryState) {
		a.errorText(w, http.StatusForbidden, "Primary credential is not modifiable.")
		return
	}
	password, confirmation := r.FormValue("password"), r.FormValue("confirmation")
	r.Form.Set("password", "")
	r.Form.Set("confirmation", "")
	if password == "" || password != confirmation {
		password = ""
		confirmation = ""
		a.renderFlow(w, r, flow, http.StatusBadRequest, func(d *templates.CredentialFlowData) { d.Message = "Password and confirmation must match." })
		return
	}
	status, err := a.client.CheckCredentialPassword(r.Context(), flow.SessionToken, password)
	password = ""
	confirmation = ""
	if err != nil {
		if kanidm.IsCategory(err, kanidm.Unauthorized) {
			_, _ = a.flows.Delete(current(r).ID, flow.ID)
		}
		var quality *kanidm.PasswordQualityError
		if errors.As(err, &quality) {
			feedback := make([]string, len(quality.Feedback))
			for i, v := range quality.Feedback {
				feedback[i] = v.Friendly()
			}
			a.renderFlow(w, r, flow, http.StatusBadRequest, func(d *templates.CredentialFlowData) { d.PasswordFeedback = feedback })
			return
		}
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	flow, _ = a.flows.ReplaceStatus(current(r).ID, flow.ID, status)
	a.renderFlow(w, r, flow, http.StatusOK, func(d *templates.CredentialFlowData) {
		d.Message = "Kanidm accepted the candidate quality. Re-enter it below to stage the password; the panel retained no password material."
	})
}

func (a *App) stageFlow(r *http.Request, flow credentialupdate.Flow, action, category string, metadata map[string]string, op func() (domain.CUStatus, error)) (credentialupdate.Flow, error) {
	item := current(r)
	var status domain.CUStatus
	var operationErr error
	err := a.mutate(r, item, action, "person", flow.TargetID, metadata, func() error { status, operationErr = op(); return operationErr })
	if err != nil {
		if errors.Is(err, audit.ErrUnavailable) && operationErr == nil {
			_ = a.client.CancelCredentialUpdate(r.Context(), flow.SessionToken)
			_, _ = a.flows.Delete(item.ID, flow.ID)
		}
		if kanidm.IsCategory(err, kanidm.Unauthorized) {
			_, _ = a.flows.Delete(item.ID, flow.ID)
		}
		return flow, err
	}
	updated, setErr := a.flows.SetStatus(item.ID, flow.ID, status, category, status.MFARegState.Kind == "TotpCheck" || status.MFARegState.Kind == "BackupCodes")
	if errors.Is(setErr, credentialupdate.ErrExpired) {
		if expired, takeErr := a.flows.TakeExpired(item.ID, flow.ID); takeErr == nil {
			a.cancelFlow(expired)
		}
	}
	return updated, setErr
}
func (a *App) credentialPasswordSet(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsModify(flow.Status.PrimaryState) {
		a.errorText(w, http.StatusForbidden, "Primary credential is not modifiable.")
		return
	}
	password, confirmation := r.FormValue("password"), r.FormValue("confirmation")
	r.Form.Set("password", "")
	r.Form.Set("confirmation", "")
	if password == "" || password != confirmation {
		password = ""
		confirmation = ""
		a.renderFlow(w, r, flow, http.StatusBadRequest, func(d *templates.CredentialFlowData) { d.Message = "Password and confirmation must match." })
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.password.stage", "password", nil, func() (domain.CUStatus, error) {
		return a.client.SetCredentialPassword(r.Context(), flow.SessionToken, password)
	})
	password = ""
	confirmation = ""
	if err != nil {
		a.renderFlow(w, r, flow, statusFor(err), func(d *templates.CredentialFlowData) { d.Message = safeError(err) })
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) {
		d.Message = "Password staged. It is not active until commit succeeds."
	})
}
func (a *App) credentialPrimaryRemove(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsRemove(flow.Status.PrimaryState) {
		a.errorText(w, http.StatusForbidden, "Primary credential removal is not permitted.")
		return
	}
	if r.FormValue("confirmation") != flow.TargetID {
		a.renderFlow(w, r, flow, http.StatusBadRequest, func(d *templates.CredentialFlowData) { d.Message = "Confirmation did not match the target." })
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.primary.remove.stage", "primary removal", nil, func() (domain.CUStatus, error) {
		return a.client.RemovePrimaryCredential(r.Context(), flow.SessionToken)
	})
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) {
		d.Message = "Primary credential removal staged. Review warnings before commit."
	})
}

func (a *App) credentialTOTPStart(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsModify(flow.Status.PrimaryState) {
		a.errorText(w, http.StatusForbidden, "TOTP enrollment is not permitted.")
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.totp.stage", "TOTP", nil, func() (domain.CUStatus, error) { return a.client.StartTOTPRegistration(r.Context(), flow.SessionToken) })
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	if updated.Status.MFARegState.Kind != "TotpCheck" || updated.Status.MFARegState.TOTP == nil {
		a.discardFlow(r.Context(), current(r).ID, updated)
		a.errorText(w, http.StatusConflict, "Kanidm returned an unexpected TOTP registration state.")
		return
	}
	uri, err := updated.Status.MFARegState.TOTP.URI()
	if err != nil {
		a.discardFlow(r.Context(), current(r).ID, updated)
		a.errorText(w, http.StatusConflict, "Kanidm returned an unusable TOTP secret.")
		return
	}
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		a.discardFlow(r.Context(), current(r).ID, updated)
		a.errorText(w, http.StatusInternalServerError, "TOTP QR generation failed.")
		return
	}
	qr := template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
	w.Header().Set("Pragma", "no-cache")
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) {
		d.TOTPURI = uri
		d.TOTPQR = qr
		d.Message = "Scan or copy the enrollment material, then verify a code and label."
	})
	if updated.Status.MFARegState.TOTP != nil {
		for i := range updated.Status.MFARegState.TOTP.Secret {
			updated.Status.MFARegState.TOTP.Secret[i] = 0
		}
	}
	updated.Status.ClearOneTimeSecrets()
	_ = a.flows.ClearOneTimeSecret(current(r).ID, flow.ID)
	uri = ""
	for i := range png {
		png[i] = 0
	}
}

func parseTOTPCode(value string) (uint32, error) {
	if value == "" || len(value) > 10 {
		return 0, errors.New("invalid TOTP code")
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	return uint32(parsed), err
}
func (a *App) credentialTOTPVerify(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsModify(flow.Status.PrimaryState) {
		a.errorText(w, http.StatusForbidden, "TOTP enrollment is not permitted.")
		return
	}
	code, err := parseTOTPCode(strings.TrimSpace(r.FormValue("code")))
	r.Form.Set("code", "")
	label := strings.TrimSpace(r.FormValue("label"))
	if err != nil || domain.ValidateCredentialLabel(label) != nil {
		a.renderFlow(w, r, flow, http.StatusBadRequest, func(d *templates.CredentialFlowData) { d.Message = "Enter a valid numeric code and label." })
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.totp.stage", "TOTP", map[string]string{"label": label}, func() (domain.CUStatus, error) {
		return a.client.VerifyTOTPRegistration(r.Context(), flow.SessionToken, code, label)
	})
	code = 0
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	message := map[string]string{"None": "TOTP enrollment staged.", "TotpTryAgain": "The verification code was rejected. Try a new code.", "TotpNameTryAgain": "That TOTP label conflicts with an existing label. Choose another.", "TotpInvalidSha1": "The authenticator appears compatible only with SHA-1; explicit acceptance is required."}[updated.Status.MFARegState.Kind]
	if updated.Status.MFARegState.Kind == "TotpNameTryAgain" && updated.Status.MFARegState.Name != "" {
		message = "The TOTP label " + updated.Status.MFARegState.Name + " conflicts with an existing label. Choose another."
	}
	if message == "" {
		a.discardFlow(r.Context(), current(r).ID, updated)
		a.errorText(w, http.StatusConflict, "Kanidm returned an unsupported TOTP state; the credential flow was cancelled.")
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) { d.Message = message })
}
func (a *App) credentialTOTPSHA1(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if flow.Status.MFARegState.Kind != "TotpInvalidSha1" || r.FormValue("confirmation") != "accept-sha1" {
		a.errorText(w, http.StatusConflict, "Explicit SHA-1 acceptance is not currently expected.")
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.totp.sha1_accept.stage", "TOTP SHA-1 acceptance", nil, func() (domain.CUStatus, error) { return a.client.AcceptTOTPWithSHA1(r.Context(), flow.SessionToken) })
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) { d.Message = "SHA-1 compatibility acceptance staged." })
}
func (a *App) credentialTOTPCancel(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.totp.stage", "TOTP registration cancel", nil, func() (domain.CUStatus, error) { return a.client.CancelMFARegistration(r.Context(), flow.SessionToken) })
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) {
		d.Message = "MFA registration cancelled inside the transaction."
	})
}
func (a *App) credentialTOTPRemove(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsRemove(flow.Status.PrimaryState) {
		a.errorText(w, http.StatusForbidden, "TOTP removal is not permitted.")
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	if domain.ValidateCredentialLabel(label) != nil || r.FormValue("confirmation") != label {
		a.errorText(w, http.StatusBadRequest, "Confirmation must match the exact TOTP label.")
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.totp.remove.stage", "TOTP removal", map[string]string{"label": label}, func() (domain.CUStatus, error) { return a.client.RemoveTOTP(r.Context(), flow.SessionToken, label) })
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) { d.Message = "TOTP removal staged." })
}

func (a *App) credentialBackupCodesGenerate(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsModify(flow.Status.PrimaryState) || r.FormValue("confirm") != "on" {
		a.errorText(w, http.StatusBadRequest, "Backup-code generation requires explicit confirmation and modifiable credentials.")
		return
	}
	metadata := map[string]string{}
	updated, err := a.stageFlow(r, flow, "credential.backup_codes.generate.stage", "backup codes", metadata, func() (domain.CUStatus, error) {
		status, callErr := a.client.GenerateBackupCodes(r.Context(), flow.SessionToken)
		if callErr == nil {
			metadata["count"] = strconv.Itoa(len(status.MFARegState.BackupCodes))
		}
		return status, callErr
	})
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	codes := append([]string(nil), updated.Status.MFARegState.BackupCodes...)
	if updated.Status.MFARegState.Kind != "BackupCodes" || len(codes) == 0 {
		a.discardFlow(r.Context(), current(r).ID, updated)
		a.errorText(w, http.StatusConflict, "Kanidm returned an unexpected backup-code state.")
		return
	}
	w.Header().Set("Pragma", "no-cache")
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) {
		d.BackupCodes = codes
		d.Message = fmt.Sprintf("%d backup codes generated and staged.", len(codes))
	})
	for i := range updated.Status.MFARegState.BackupCodes {
		updated.Status.MFARegState.BackupCodes[i] = ""
	}
	updated.Status.ClearOneTimeSecrets()
	_ = a.flows.ClearOneTimeSecret(current(r).ID, flow.ID)
	for i := range codes {
		codes[i] = ""
	}
}
func (a *App) credentialBackupCodesRemove(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsRemove(flow.Status.PrimaryState) || r.FormValue("confirmation") != "remove-backup-codes" {
		a.errorText(w, http.StatusBadRequest, "Backup-code removal requires explicit confirmation.")
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.backup_codes.remove.stage", "backup-code removal", nil, func() (domain.CUStatus, error) { return a.client.RemoveBackupCodes(r.Context(), flow.SessionToken) })
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) { d.Message = "Backup-code removal staged." })
}

func (a *App) passkeyCompatible(challenge json.RawMessage) (string, bool) {
	rp, err := domain.ChallengeRPID(challenge)
	if err != nil {
		return "", false
	}
	origin, _ := url.Parse(a.cfg.Origin())
	return rp, domain.WebAuthnOriginCompatible(origin.Scheme, origin.Hostname(), rp)
}
func (a *App) credentialPasskeyStart(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsModify(flow.Status.PasskeysState) {
		a.errorText(w, http.StatusForbidden, "Passkey enrollment is not permitted.")
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.passkey.stage", "passkey", nil, func() (domain.CUStatus, error) {
		return a.client.StartPasskeyRegistration(r.Context(), flow.SessionToken)
	})
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	if updated.Status.MFARegState.Kind != "Passkey" {
		a.discardFlow(r.Context(), current(r).ID, updated)
		a.errorText(w, http.StatusConflict, "Kanidm returned an unexpected passkey state.")
		return
	}
	_, compatible := a.passkeyCompatible(updated.Status.MFARegState.Challenge)
	message := "Passkey challenge ready."
	if !compatible {
		message = "The panel origin is incompatible with the Kanidm RP ID. Use a native recovery link for enrollment."
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) { d.Message = message })
}
func (a *App) credentialPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsModify(flow.Status.PasskeysState) || flow.Status.MFARegState.Kind != "Passkey" {
		a.errorText(w, http.StatusConflict, "Passkey registration is not currently expected.")
		return
	}
	if _, compatible := a.passkeyCompatible(flow.Status.MFARegState.Challenge); !compatible {
		a.errorText(w, http.StatusBadRequest, "Passkey origin is incompatible with the Kanidm RP ID.")
		return
	}
	label := strings.TrimSpace(r.FormValue("label"))
	if err := domain.ValidateCredentialLabel(label); err != nil {
		a.errorText(w, http.StatusBadRequest, err.Error())
		return
	}
	raw := r.FormValue("credential")
	r.Form.Set("credential", "")
	if len(raw) == 0 || len(raw) > 512*1024 {
		a.errorText(w, http.StatusBadRequest, "Invalid WebAuthn credential payload.")
		return
	}
	var credential domain.RegisterPublicKeyCredential
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credential); err != nil || credential.Validate() != nil {
		raw = ""
		a.errorText(w, http.StatusBadRequest, "Invalid WebAuthn credential payload.")
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.passkey.stage", "passkey", map[string]string{"label": label}, func() (domain.CUStatus, error) {
		return a.client.FinishPasskeyRegistration(r.Context(), flow.SessionToken, label, credential)
	})
	raw = ""
	credential = domain.RegisterPublicKeyCredential{}
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	if updated.Status.MFARegState.Kind != "None" {
		a.discardFlow(r.Context(), current(r).ID, updated)
		a.errorText(w, http.StatusConflict, "Kanidm returned an unexpected passkey completion state; the credential flow was cancelled.")
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) { d.Message = "Passkey enrollment staged." })
}
func (a *App) credentialPasskeyRemove(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if !stateAllowsRemove(flow.Status.PasskeysState) {
		a.errorText(w, http.StatusForbidden, "Passkey removal is not permitted.")
		return
	}
	uuid := strings.TrimSpace(r.FormValue("uuid"))
	if r.FormValue("confirmation") != uuid || !uuidPattern.MatchString(uuid) {
		a.errorText(w, http.StatusBadRequest, "Confirmation must match a valid passkey UUID.")
		return
	}
	updated, err := a.stageFlow(r, flow, "credential.passkey.remove.stage", "passkey removal", map[string]string{"uuid": uuid}, func() (domain.CUStatus, error) { return a.client.RemovePasskey(r.Context(), flow.SessionToken, uuid) })
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	a.renderFlow(w, r, updated, http.StatusOK, func(d *templates.CredentialFlowData) { d.Message = "Passkey removal staged." })
}

func (a *App) credentialUpdateCommit(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	if !a.requireRecent(w, r, "/credential-updates/"+url.PathEscape(flow.ID)) {
		return
	}
	if r.FormValue("confirmation") != flow.TargetID {
		a.errorText(w, http.StatusBadRequest, "Confirmation did not match the target.")
		return
	}
	status, err := a.client.GetCredentialUpdateStatus(r.Context(), flow.SessionToken)
	if err != nil {
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	flow, err = a.flows.ReplaceStatus(current(r).ID, flow.ID, status)
	if err != nil {
		a.errorText(w, http.StatusGone, "Credential flow expired.")
		return
	}
	if !flow.Dirty || !status.CanCommit {
		a.renderFlow(w, r, flow, http.StatusConflict, func(d *templates.CredentialFlowData) {
			d.Message = "Kanidm prohibits commit in the current state. Review warnings or cancel."
		})
		return
	}
	metadata := map[string]string{"categories": strings.Join(flow.StagedCategories, ",")}
	item := current(r)
	committed := false
	err = a.mutate(r, item, "credential.update.commit", "person", flow.TargetID, metadata, func() error {
		if commitErr := a.client.CommitCredentialUpdate(r.Context(), flow.SessionToken); commitErr != nil {
			return commitErr
		}
		committed = true
		return nil
	})
	if err != nil {
		if committed {
			_, _ = a.flows.Delete(item.ID, flow.ID)
		}
		a.errorText(w, statusFor(err), safeError(err))
		return
	}
	_, _ = a.flows.Delete(item.ID, flow.ID)
	http.Redirect(w, r, "/people/"+url.PathEscape(flow.TargetID)+"/credentials?flash=Credential+update+committed", http.StatusSeeOther)
}
func (a *App) credentialUpdateCancel(w http.ResponseWriter, r *http.Request) {
	flow, ok := a.loadFlow(w, r)
	if !ok {
		return
	}
	item := current(r)
	err := a.mutate(r, item, "credential.update.cancel", "person", flow.TargetID, nil, func() error {
		remote := a.client.CancelCredentialUpdate(r.Context(), flow.SessionToken)
		_, _ = a.flows.Delete(item.ID, flow.ID)
		return remote
	})
	if err != nil {
		http.Redirect(w, r, "/people/"+url.PathEscape(flow.TargetID)+"/credentials?flash=Local+flow+discarded%3B+Kanidm+cancel+failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/people/"+url.PathEscape(flow.TargetID)+"/credentials?flash=Credential+update+discarded", http.StatusSeeOther)
}
