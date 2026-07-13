package kanidm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestCredentialClientUsesValidatedMethodsAndBodies(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization")+" body="+string(body))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/person/alice/_credential/_status":
			io.WriteString(w, `{"creds":[]}`)
		case "/v1/person/alice/_credential/_update_intent/900":
			io.WriteString(w, `{"token":"intent-secret","expiry_time":1234}`)
		case "/v1/person/alice/_credential/_update":
			io.WriteString(w, `[{"token":"cu-secret"},{"spn":"alice@example.test","displayname":"Alice","ext_cred_portal":"None","mfaregstate":"None","can_commit":false,"warnings":[],"primary":null,"primary_state":"Modifiable","passkeys":[],"passkeys_state":"Modifiable","attested_passkeys":[],"attested_passkeys_state":"AccessDeny","attested_passkeys_allowed_devices":[],"unixcred":null,"unixcred_state":"AccessDeny","sshkeys":{},"sshkeys_state":"AccessDeny"}]`)
		case "/v1/credential/_status":
			io.WriteString(w, `{"spn":"alice@example.test","displayname":"Alice","mfaregstate":"None","can_commit":false,"warnings":[],"primary":null,"primary_state":"Modifiable","passkeys":[],"passkeys_state":"Modifiable","attested_passkeys":[],"attested_passkeys_state":"AccessDeny"}`)
		default:
			io.WriteString(w, "null")
		}
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	ctx := context.Background()
	if _, err := client.GetCredentialStatus(ctx, "operator-uat", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateCredentialUpdateIntent(ctx, "operator-uat", "alice", 900); err != nil {
		t.Fatal(err)
	}
	token, _, err := client.BeginCredentialUpdate(ctx, "operator-uat", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetCredentialUpdateStatus(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetCredentialPassword(ctx, token, "candidate"); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{"GET /v1/person/alice/_credential/_status auth=Bearer operator-uat", "GET /v1/person/alice/_credential/_update_intent/900 auth=Bearer operator-uat", "GET /v1/person/alice/_credential/_update auth=Bearer operator-uat", "POST /v1/credential/_status auth= body={\"token\":\"cu-secret\"}", `POST /v1/credential/_update auth= body=[{"password":"candidate"},{"token":"cu-secret"}]`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing call %q\n%s", want, joined)
		}
	}
}

func TestPasswordQualityFeedbackIsTyped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"passwordquality":[{"tooshort":12},"badlisted"]}`, http.StatusBadRequest)
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	_, err := client.CheckCredentialPassword(context.Background(), domain.CUSessionToken{Token: "secret"}, "weak")
	quality, ok := err.(*PasswordQualityError)
	if !ok || len(quality.Feedback) != 2 || quality.Feedback[0].Minimum != 12 {
		t.Fatalf("unexpected error %#v", err)
	}
}

func TestRecycleBinListUsesTaggedServerGET(t *testing.T) {
	var method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		if r.Method != http.MethodGet {
			http.Error(w, "wrong method", http.StatusMethodNotAllowed)
			return
		}
		json.NewEncoder(w).Encode([]domain.Entry{})
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	if _, err := client.ListRecycleBin(context.Background(), "uat"); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet {
		t.Fatalf("recycle list used %s", method)
	}
}

func TestUserSessionRevocationUsesDELETEAndExactUUID(t *testing.T) {
	var method, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		io.WriteString(w, "null")
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	id := "00000000-0000-4000-8000-000000000001"
	if err := client.RevokeUserSession(context.Background(), "uat", "alice", id); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodDelete || path != "/v1/account/alice/_user_auth_token/"+id {
		t.Fatalf("got %s %s", method, path)
	}
}
