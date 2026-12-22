package kanidm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
)

const sessionMayNotReauthCode = "sessionmaynotreauth"

func (c *Client) authPost(ctx context.Context, path, token, flow string, body any) (AuthResponse, string, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return AuthResponse{}, "", err
	}
	defer func() {
		for i := range encoded {
			encoded[i] = 0
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(path), bytes.NewReader(encoded))
	if err != nil {
		return AuthResponse{}, "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if flow != "" {
		req.Header.Set(authSessionHeader, flow)
	}
	op := http.MethodPost + " " + path
	resp, err := c.http.Do(req)
	if err != nil {
		return AuthResponse{}, "", &APIError{Category: Unavailable, Operation: op, SafeMessage: "Kanidm is unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return AuthResponse{}, "", classifyWithCode(op, resp.StatusCode, parseErrorCode(raw))
	}
	var result AuthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return result, "", &APIError{Category: Unexpected, Status: resp.StatusCode, Operation: op, SafeMessage: "Kanidm returned an unexpected reauthentication response"}
	}
	return result, resp.Header.Get(authSessionHeader), nil
}

func offered(state AuthState, value string) bool {
	for _, raw := range state.Continue {
		var candidate string
		if json.Unmarshal(raw, &candidate) == nil && candidate == value {
			return true
		}
	}
	return false
}

func hasMechanism(mechs []string, value string) bool {
	for _, candidate := range mechs {
		if candidate == value {
			return true
		}
	}
	return false
}

func isSessionMayNotReauth(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Code == sessionMayNotReauthCode
}

// Reauthenticate confirms the operator's credentials with Kanidm.
// For PrivilegeCapable sessions it uses /v1/reauth and returns the elevated UAT.
// For static-privilege sessions (such as built-in idm_admin/admin) where Kanidm
// returns SessionMayNotReauth, it verifies credentials via /v1/auth, immediately
// logs out the temporary verification token, and returns an empty token so the
// caller retains the existing session UAT.
func (c *Client) Reauthenticate(ctx context.Context, token, principal, password, totp string) (string, error) {
	response, flow, err := c.authPost(ctx, "/v1/reauth", token, "", "token")
	if err != nil {
		if isSessionMayNotReauth(err) && principal != "" {
			return "", c.reauthenticateViaAuth(ctx, principal, password, totp)
		}
		return "", err
	}
	return c.completeReauthChallenges(ctx, token, flow, response.State, password, totp)
}

func (c *Client) reauthenticateViaAuth(ctx context.Context, principal, password, totp string) error {
	response, flow, err := c.authPost(ctx, "/v1/auth", "", "", AuthRequest{
		Step: map[string]any{"init2": map[string]any{"username": principal, "issue": "token", "privileged": true}},
	})
	if err != nil {
		return err
	}
	var mechanism string
	switch {
	case totp != "" && hasMechanism(response.State.Choose, "passwordmfa"):
		mechanism = "passwordmfa"
	case hasMechanism(response.State.Choose, "password"):
		mechanism = "password"
	case hasMechanism(response.State.Choose, "passwordmfa"):
		mechanism = "passwordmfa"
	default:
		return &APIError{Category: Validation, Status: 400, Operation: "POST /v1/auth", SafeMessage: "Kanidm offered an unsupported reauthentication factor"}
	}
	response, flow, err = c.authPost(ctx, "/v1/auth", "", flow, AuthRequest{Step: map[string]string{"begin": mechanism}})
	if err != nil {
		return err
	}
	freshToken, err := c.completeReauthChallenges(ctx, "", flow, response.State, password, totp)
	if err != nil {
		return err
	}
	if freshToken != "" {
		_ = c.Logout(ctx, freshToken)
		freshToken = ""
	}
	return nil
}

func (c *Client) completeReauthChallenges(ctx context.Context, token, flow string, state AuthState, password, totp string) (string, error) {
	sentTOTP, sentPassword := false, false
	for range 3 {
		if state.Success != nil {
			return *state.Success, nil
		}
		if state.Denied != nil {
			return "", &APIError{Category: Unauthorized, Status: 401, Operation: "POST /v1/auth", SafeMessage: "Reauthentication failed"}
		}
		switch {
		case offered(state, "totp") && !sentTOTP:
			if totp == "" {
				return "", &APIError{Category: Validation, Status: 400, Operation: "POST /v1/auth", SafeMessage: "This account requires a TOTP code"}
			}
			value, err := strconv.ParseUint(totp, 10, 32)
			if err != nil {
				return "", &APIError{Category: Validation, Status: 400, Operation: "POST /v1/auth", SafeMessage: "Enter a valid TOTP code"}
			}
			sentTOTP = true
			resp, nextFlow, err := c.authPost(ctx, "/v1/auth", token, flow, AuthRequest{Step: map[string]any{"cred": map[string]uint64{"totp": value}}})
			if err != nil {
				return "", err
			}
			flow, state = nextFlow, resp.State
		case offered(state, "password") && !sentPassword:
			sentPassword = true
			resp, nextFlow, err := c.authPost(ctx, "/v1/auth", token, flow, AuthRequest{Step: map[string]any{"cred": map[string]string{"password": password}}})
			if err != nil {
				return "", err
			}
			flow, state = nextFlow, resp.State
		default:
			if sentTOTP || sentPassword {
				return "", &APIError{Category: Unauthorized, Status: 401, Operation: "POST /v1/auth", SafeMessage: "Reauthentication failed"}
			}
			return "", &APIError{Category: Validation, Status: 400, Operation: "POST /v1/auth", SafeMessage: "Kanidm offered an unsupported reauthentication factor"}
		}
	}
	if state.Success != nil {
		return *state.Success, nil
	}
	return "", &APIError{Category: Unauthorized, Status: 401, Operation: "POST /v1/auth", SafeMessage: "Reauthentication failed"}
}
