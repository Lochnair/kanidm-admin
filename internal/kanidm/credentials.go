package kanidm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/credentialupdate"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

type credentialBeginResponse struct {
	Token  domain.CUSessionToken
	Status domain.CUStatus
}

func (r *credentialBeginResponse) UnmarshalJSON(data []byte) error {
	var fields []json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if len(fields) != 2 {
		return errors.New("invalid credential update begin response")
	}
	if err := json.Unmarshal(fields[0], &r.Token); err != nil {
		return err
	}
	return json.Unmarshal(fields[1], &r.Status)
}

type PasswordQualityError struct{ Feedback []domain.PasswordFeedback }

func (e *PasswordQualityError) Error() string { return "Kanidm rejected the password quality" }

func (c *Client) GetCredentialStatus(ctx context.Context, uat, personID string) (domain.CredentialStatus, error) {
	var out domain.CredentialStatus
	_, err := c.do(ctx, http.MethodGet, "/v1/person/"+escape(personID)+"/_credential/_status", uat, nil, &out)
	return out, err
}
func (c *Client) CreateCredentialUpdateIntent(ctx context.Context, uat, personID string, ttl uint64) (domain.CUIntentToken, error) {
	var out domain.CUIntentToken
	_, err := c.do(ctx, http.MethodGet, "/v1/person/"+escape(personID)+"/_credential/_update_intent/"+formatUint(ttl), uat, nil, &out)
	return out, err
}
func (c *Client) SendCredentialUpdateIntent(ctx context.Context, uat, personID string, request domain.CUIntentSend) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/person/"+escape(personID)+"/_credential/_update_intent_send", uat, request, nil)
	return err
}
func (c *Client) BeginCredentialUpdate(ctx context.Context, uat, personID string) (domain.CUSessionToken, domain.CUStatus, error) {
	var out credentialBeginResponse
	_, err := c.do(ctx, http.MethodGet, "/v1/person/"+escape(personID)+"/_credential/_update", uat, nil, &out)
	return out.Token, out.Status, err
}
func (c *Client) GetCredentialUpdateStatus(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	var out domain.CUStatus
	_, err := c.do(ctx, http.MethodPost, "/v1/credential/_status", "", token, &out)
	return out, err
}
func (c *Client) CancelCredentialUpdate(ctx context.Context, token domain.CUSessionToken) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/credential/_cancel", "", token, nil)
	return err
}
func (c *Client) CommitCredentialUpdate(ctx context.Context, token domain.CUSessionToken) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/credential/_commit", "", token, nil)
	return err
}

func (c *Client) credentialUpdate(ctx context.Context, token domain.CUSessionToken, request credentialupdate.Request) (domain.CUStatus, error) {
	var out domain.CUStatus
	_, err := c.do(ctx, http.MethodPost, "/v1/credential/_update", "", credentialupdate.UpdateBody(request, token), &out)
	return out, err
}
func (c *Client) CheckCredentialPassword(ctx context.Context, token domain.CUSessionToken, password string) (domain.CUStatus, error) {
	body, err := json.Marshal(credentialupdate.UpdateBody(credentialupdate.PasswordQualityCheck(password), token))
	if err != nil {
		return domain.CUStatus{}, err
	}
	defer func() {
		for i := range body {
			body[i] = 0
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint("/v1/credential/_update"), bytes.NewReader(body))
	if err != nil {
		return domain.CUStatus{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return domain.CUStatus{}, &APIError{Category: Unavailable, Operation: "POST /v1/credential/_update", SafeMessage: "Kanidm is unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var quality map[string][]domain.PasswordFeedback
		if json.Unmarshal(raw, &quality) == nil && len(quality["passwordquality"]) > 0 {
			return domain.CUStatus{}, &PasswordQualityError{Feedback: quality["passwordquality"]}
		}
		return domain.CUStatus{}, classify("POST /v1/credential/_update", resp.StatusCode)
	}
	var out domain.CUStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&out); err != nil {
		return out, &APIError{Category: Unexpected, Status: resp.StatusCode, Operation: "POST /v1/credential/_update", SafeMessage: "Kanidm returned an unexpected response"}
	}
	return out, nil
}
func (c *Client) SetCredentialPassword(ctx context.Context, token domain.CUSessionToken, password string) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.Password(password))
}
func (c *Client) RemovePrimaryCredential(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.PrimaryRemove())
}
func (c *Client) StartTOTPRegistration(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.TotpGenerate())
}
func (c *Client) VerifyTOTPRegistration(ctx context.Context, token domain.CUSessionToken, code uint32, label string) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.TotpVerify(code, label))
}
func (c *Client) AcceptTOTPWithSHA1(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.TotpAcceptSHA1())
}
func (c *Client) CancelMFARegistration(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.CancelMFAReg())
}
func (c *Client) RemoveTOTP(ctx context.Context, token domain.CUSessionToken, label string) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.TotpRemove(label))
}
func (c *Client) GenerateBackupCodes(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.BackupCodeGenerate())
}
func (c *Client) RemoveBackupCodes(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.BackupCodeRemove())
}
func (c *Client) StartPasskeyRegistration(ctx context.Context, token domain.CUSessionToken) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.PasskeyInit())
}
func (c *Client) FinishPasskeyRegistration(ctx context.Context, token domain.CUSessionToken, label string, credential domain.RegisterPublicKeyCredential) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.PasskeyFinish(label, credential))
}
func (c *Client) RemovePasskey(ctx context.Context, token domain.CUSessionToken, uuid string) (domain.CUStatus, error) {
	return c.credentialUpdate(ctx, token, credentialupdate.PasskeyRemove(uuid))
}
