package kanidm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
)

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
	req.Header.Set("Authorization", "Bearer "+token)
	if flow != "" {
		req.Header.Set(authSessionHeader, flow)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return AuthResponse{}, "", &APIError{Category: Unavailable, Operation: "reauthentication", SafeMessage: "Kanidm is unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return AuthResponse{}, "", classify("reauthentication", resp.StatusCode)
	}
	var result AuthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return result, "", &APIError{Category: Unexpected, Status: resp.StatusCode, Operation: "reauthentication", SafeMessage: "Kanidm returned an unexpected reauthentication response"}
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

func (c *Client) Reauthenticate(ctx context.Context, token, password, totp string) error {
	response, flow, err := c.authPost(ctx, "/v1/reauth", token, "", "token")
	if err != nil {
		return err
	}
	if offered(response.State, "totp") {
		if totp == "" {
			return &APIError{Category: Validation, Status: 400, Operation: "reauthentication", SafeMessage: "This account requires a TOTP code"}
		}
		value, err := strconv.ParseUint(totp, 10, 32)
		if err != nil {
			return &APIError{Category: Validation, Status: 400, Operation: "reauthentication", SafeMessage: "Enter a valid TOTP code"}
		}
		response, flow, err = c.authPost(ctx, "/v1/auth", token, flow, AuthRequest{Step: map[string]any{"cred": map[string]uint64{"totp": value}}})
		if err != nil {
			return err
		}
	}
	if !offered(response.State, "password") {
		return &APIError{Category: Validation, Status: 400, Operation: "reauthentication", SafeMessage: "Kanidm offered an unsupported reauthentication factor"}
	}
	response, _, err = c.authPost(ctx, "/v1/auth", token, flow, AuthRequest{Step: map[string]any{"cred": map[string]string{"password": password}}})
	if err != nil {
		return err
	}
	if response.State.Success == nil {
		return &APIError{Category: Unauthorized, Status: 401, Operation: "reauthentication", SafeMessage: "Reauthentication failed"}
	}
	return nil
}
