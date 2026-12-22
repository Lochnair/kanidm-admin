package kanidm

import (
	"context"
	"encoding/json"
	"errors"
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
	elevated, err := client.Reauthenticate(context.Background(), "operator-uat", "alice@example.test", "correct", "123456")
	if err != nil {
		t.Fatal(err)
	}
	if elevated != "elevated-token" {
		t.Fatalf("expected elevated-token, got %q", elevated)
	}
	joined := strings.Join(steps, "\n")
	for _, want := range []string{`/v1/reauth:"token"`, `/v1/auth:{"step":{"cred":{"totp":123456}}}`, `/v1/auth:{"step":{"cred":{"password":"correct"}}}`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s in %s", want, joined)
		}
	}
}

func TestReauthenticateFallbackOnSessionMayNotReauth(t *testing.T) {
	var steps []string
	var loggedOut string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		steps = append(steps, r.Method+" "+r.URL.Path+":"+string(body))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/reauth":
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, `"sessionmaynotreauth"`)
		case "/v1/auth":
			w.Header().Set(authSessionHeader, "auth-flow")
			var state map[string]any
			switch {
			case strings.Contains(string(body), `"init2"`):
				state = map[string]any{"choose": []string{"password", "passwordmfa"}}
			case strings.Contains(string(body), `"begin":"passwordmfa"`):
				state = map[string]any{"continue": []string{"totp"}}
			case strings.Contains(string(body), `"totp":123456`):
				state = map[string]any{"continue": []string{"password"}}
			case strings.Contains(string(body), `"password":"correct"`):
				state = map[string]any{"success": "temp-token"}
			default:
				state = map[string]any{"denied": "bad"}
			}
			json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": state})
		case "/v1/logout":
			loggedOut = r.Header.Get("Authorization")
			io.WriteString(w, "null")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	elevated, err := client.Reauthenticate(context.Background(), "static-uat", "idm_admin@idm.example.test", "correct", "123456")
	if err != nil {
		t.Fatal(err)
	}
	if elevated != "" {
		t.Fatalf("expected empty elevated token on static-privilege fallback, got %q", elevated)
	}
	if loggedOut != "Bearer temp-token" {
		t.Fatalf("expected temporary token logout, got %q", loggedOut)
	}
	joined := strings.Join(steps, "\n")
	for _, want := range []string{
		`POST /v1/reauth:"token"`,
		`"username":"idm_admin@idm.example.test"`,
		`"begin":"passwordmfa"`,
		`"totp":123456`,
		`"password":"correct"`,
		`GET /v1/logout:`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s in:\n%s", want, joined)
		}
	}
}

func TestReauthenticateFallbackDeniesBadPassword(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/reauth":
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, `{"OperationError":"sessionmaynotreauth"}`)
		case "/v1/auth":
			w.Header().Set(authSessionHeader, "auth-flow")
			var state map[string]any
			switch {
			case strings.Contains(string(body), `"init2"`):
				state = map[string]any{"choose": []string{"password"}}
			case strings.Contains(string(body), `"begin"`):
				state = map[string]any{"continue": []string{"password"}}
			default:
				state = map[string]any{"denied": "invalid"}
			}
			json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": state})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	_, err := client.Reauthenticate(context.Background(), "static-uat", "idm_admin@idm.example.test", "wrong", "")
	if !IsCategory(err, Unauthorized) {
		t.Fatalf("expected Unauthorized, got %v", err)
	}
}

func TestReauthenticateDoesNotFallbackOnOther500(t *testing.T) {
	authCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth" {
			authCalled = true
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `"invalidsessionstate"`)
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	_, err := client.Reauthenticate(context.Background(), "uat", "idm_admin@idm.example.test", "pw", "")
	if authCalled {
		t.Fatal("should not fall back to /v1/auth on unrelated 500 error")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "invalidsessionstate" || apiErr.Operation != "POST /v1/reauth" {
		t.Fatalf("unexpected error: %#v", err)
	}
}
