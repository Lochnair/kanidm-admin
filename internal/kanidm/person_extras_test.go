package kanidm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestPersonExtrasClientEndpoints(t *testing.T) {
	var mu sync.Mutex
	var calls []capturedRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, capturedRequest{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(body)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/alice/_radius":
			json.NewEncoder(w).Encode("radius-secret-123")
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/bob/_radius":
			io.WriteString(w, "null")
		case r.Method == http.MethodPost && r.URL.Path == "/v1/person/alice/_radius":
			json.NewEncoder(w).Encode("radius-generated-456")
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/alice/_certificate":
			json.NewEncoder(w).Encode([]domain.Entry{
				{Attrs: map[string][]string{"uuid": {"cert-1"}}},
				{Attrs: map[string][]string{"uuid": {"cert-2"}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/bob/_certificate":
			io.WriteString(w, "[]")
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Person/alice":
			json.NewEncoder(w).Encode(map[string]any{
				"id": "u-alice",
				"application_password": []any{
					map[string]any{"uuid": "11111111-1111-4111-8111-111111111111", "label": "IMAP", "applicationUuid": "22222222-2222-4222-8222-222222222222"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Application":
			json.NewEncoder(w).Encode(map[string]any{
				"resources": []any{
					map[string]any{"id": "22222222-2222-4222-8222-222222222222", "name": "imap", "displayname": "IMAP Mail"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/scim/v1/Person/alice/Application/_create_password":
			json.NewEncoder(w).Encode(domain.ApplicationPassword{
				UUID:   "33333333-3333-4333-8333-333333333333",
				Label:  "Laptop",
				Secret: "app-secret-once",
			})
		default:
			io.WriteString(w, "null")
		}
	}))
	defer srv.Close()

	client, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if err := client.ResetPersonSoftlock(ctx, "tok", "alice", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatalf("ResetPersonSoftlock: %v", err)
	}
	if err := client.SetPersonUnixPassword(ctx, "tok", "alice", "posix-pass"); err != nil {
		t.Fatalf("SetPersonUnixPassword: %v", err)
	}
	if err := client.DeletePersonUnixPassword(ctx, "tok", "alice"); err != nil {
		t.Fatalf("DeletePersonUnixPassword: %v", err)
	}
	if err := client.ResetPersonUnixGID(ctx, "tok", "alice"); err != nil {
		t.Fatalf("ResetPersonUnixGID: %v", err)
	}

	rad, err := client.GetPersonRadiusSecret(ctx, "tok", "alice")
	if err != nil || rad != "radius-secret-123" {
		t.Fatalf("GetPersonRadiusSecret: got %q, err %v", rad, err)
	}
	if _, err := client.GetPersonRadiusSecret(ctx, "tok", "bob"); err == nil {
		t.Fatal("expected NotFound when radius secret is null")
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Category != NotFound {
			t.Fatalf("expected NotFound APIError, got %v", err)
		}
	}
	gen, err := client.GeneratePersonRadiusSecret(ctx, "tok", "alice")
	if err != nil || gen != "radius-generated-456" {
		t.Fatalf("GeneratePersonRadiusSecret: got %q, err %v", gen, err)
	}
	if err := client.DeletePersonRadiusSecret(ctx, "tok", "alice"); err != nil {
		t.Fatalf("DeletePersonRadiusSecret: %v", err)
	}

	certs, err := client.GetPersonCertificates(ctx, "tok", "alice")
	if err != nil || len(certs) != 2 || certs[0].UUID != "cert-1" || certs[1].UUID != "cert-2" {
		t.Fatalf("GetPersonCertificates(alice): got %+v, err %v", certs, err)
	}
	emptyCerts, err := client.GetPersonCertificates(ctx, "tok", "bob")
	if err != nil || len(emptyCerts) != 0 {
		t.Fatalf("GetPersonCertificates(bob): got %+v, err %v", emptyCerts, err)
	}
	if err := client.CreatePersonCertificate(ctx, "tok", "alice", "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"); err != nil {
		t.Fatalf("CreatePersonCertificate: %v", err)
	}

	pwds, err := client.ListPersonApplicationPasswords(ctx, "tok", "alice")
	if err != nil || len(pwds) != 1 || pwds[0].Label != "IMAP" {
		t.Fatalf("ListPersonApplicationPasswords: got %+v, err %v", pwds, err)
	}
	apps, err := client.ListScimApplications(ctx, "tok")
	if err != nil || len(apps) != 1 || apps[0].DisplayName != "IMAP Mail" {
		t.Fatalf("ListScimApplications: got %+v, err %v", apps, err)
	}
	created, err := client.CreatePersonApplicationPassword(ctx, "tok", "alice", domain.ApplicationPasswordCreateInput{
		ApplicationUUID: "22222222-2222-4222-8222-222222222222",
		Label:           "Laptop",
	})
	if err != nil || created.Secret != "app-secret-once" {
		t.Fatalf("CreatePersonApplicationPassword: got %+v, err %v", created, err)
	}
	if err := client.DeletePersonApplicationPassword(ctx, "tok", "alice", "11111111-1111-4111-8111-111111111111"); err != nil {
		t.Fatalf("DeletePersonApplicationPassword: %v", err)
	}

	var b strings.Builder
	for _, c := range calls {
		b.WriteString(c.Method + " " + c.Path + " " + c.Body + "\n")
	}
	joined := b.String()
	for _, want := range []string{
		`PUT /v1/person/alice/_attr/account_softlock_expire ["2026-01-01T00:00:00Z"]`,
		`PUT /v1/person/alice/_unix/_credential {"value":"posix-pass"}`,
		`DELETE /v1/person/alice/_unix/_credential `,
		`DELETE /v1/person/alice/_attr/gidnumber []`,
		`GET /v1/person/alice/_radius `,
		`POST /v1/person/alice/_radius `,
		`DELETE /v1/person/alice/_radius `,
		`GET /v1/person/alice/_certificate `,
		`POST /v1/person/alice/_certificate {"attrs":{"certificate":["-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"]}}`,
		`GET /scim/v1/Person/alice `,
		`GET /scim/v1/Application `,
		`POST /scim/v1/Person/alice/Application/_create_password {"applicationUuid":"22222222-2222-4222-8222-222222222222","label":"Laptop"}`,
		`DELETE /scim/v1/Person/alice/Application/11111111-1111-4111-8111-111111111111 `,
	} {
		requireCaptured(t, joined, want)
	}
}
