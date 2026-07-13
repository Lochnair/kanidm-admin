package kanidm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReauthenticatePasswordAndTOTP(t *testing.T) {
	var steps []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer operator-uat" {
			t.Errorf("missing operator UAT")
		}
		steps = append(steps, r.URL.Path+":"+string(body))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(authSessionHeader, "reauth-flow")
		state := map[string]any{"continue": []string{"password"}}
		if r.URL.Path == "/v1/reauth" {
			state = map[string]any{"continue": []string{"totp", "password"}}
		} else if strings.Contains(string(body), `"password"`) {
			state = map[string]any{"success": "elevated-token"}
		}
		json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": state})
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	if err := client.Reauthenticate(context.Background(), "operator-uat", "correct", "123456"); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(steps, "\n")
	for _, want := range []string{`/v1/reauth:"token"`, `/v1/auth:{"step":{"cred":{"totp":123456}}}`, `/v1/auth:{"step":{"cred":{"password":"correct"}}}`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s in %s", want, joined)
		}
	}
}
