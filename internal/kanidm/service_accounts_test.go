package kanidm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestServiceAccountPayloads(t *testing.T) {
	client, capture := newRequestCapture(t)
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := client.CreateServiceAccount(context.Background(), "bob-uat", domain.CreateServiceAccountInput{Name: "svc", DisplayName: "Service", ManagedBy: "admins"}); err != nil {
		t.Fatal(err)
	}
	secret, err := client.CreateServiceAccountToken(context.Background(), "bob-uat", "svc", domain.CreateServiceAccountTokenInput{Label: "backup", Expiry: &exp})
	if err != nil || secret != "one-time-token" {
		t.Fatalf("token: %q %v", secret, err)
	}
	emails := []string{"svc@example.test"}
	if err := client.UpdateServiceAccount(context.Background(), "bob-uat", "svc", domain.UpdateServiceAccountInput{Name: "svc-renamed", DisplayName: "Renamed", ManagedBy: "ops", Emails: &emails}); err != nil {
		t.Fatal(err)
	}
	if err := client.SetServiceAccountValidFrom(context.Background(), "bob-uat", "svc-renamed", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearServiceAccountExpireAt(context.Background(), "bob-uat", "svc-renamed"); err != nil {
		t.Fatal(err)
	}
	joined := capture.joined()
	requireCaptured(t, joined,
		"POST /v1/service_account Bearer bob-uat",
		fmt.Sprintf(`"expiry":%d`, exp.Unix()),
		`PATCH /v1/service_account/svc Bearer bob-uat {"attrs":{"displayname":["Renamed"],"entry_managed_by":["ops"],"mail":["svc@example.test"],"name":["svc-renamed"]}}`,
		`PUT /v1/service_account/svc-renamed/_attr/account_valid_from Bearer bob-uat ["2026-01-01T00:00:00Z"]`,
		`DELETE /v1/service_account/svc-renamed/_attr/account_expire Bearer bob-uat []`,
	)
	if !strings.Contains(joined, `"entry_managed_by":["admins"]`) || !strings.Contains(joined, `"read_write":false`) {
		t.Fatalf("payload mismatch:\n%s", joined)
	}
}

func TestServiceAccountCredentialEndpoints(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/service_account/svc/_credential/_status":
			json.NewEncoder(w).Encode(map[string]any{
				"creds": []any{
					map[string]any{"uuid": "00000000-0000-4000-8000-000000000099", "type_": "GeneratedPassword"},
				},
			})
		case "/v1/service_account/svc/_credential/_generate":
			json.NewEncoder(w).Encode("generated-sa-secret")
		case "/v1/service_account/empty/_credential/_generate":
			w.Write([]byte("null"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	status, err := client.GetServiceAccountCredentialStatus(context.Background(), "bob-uat", "svc")
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Credentials) != 1 || status.Credentials[0].Type.Kind != "GeneratedPassword" {
		t.Fatalf("unexpected credential status: %#v", status)
	}
	secret, err := client.GenerateServiceAccountPassword(context.Background(), "bob-uat", "svc")
	if err != nil || secret != "generated-sa-secret" {
		t.Fatalf("generated password: %q %v", secret, err)
	}
	if _, err := client.GenerateServiceAccountPassword(context.Background(), "bob-uat", "empty"); err == nil {
		t.Fatal("expected error for null generated password")
	}
	joined := strings.Join(calls, "\n")
	requireCaptured(t, joined,
		"GET /v1/service_account/svc/_credential/_status Bearer bob-uat",
		"GET /v1/service_account/svc/_credential/_generate Bearer bob-uat",
	)
}
