package kanidm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestSystemMessageQueueClient(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Message":
			io.WriteString(w, `{"resources":[{"id":"msg-1","send_after":"2026-01-01T00:00:00Z"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Message/msg-1":
			io.WriteString(w, `{"id":"msg-1","send_after":"2026-01-01T00:00:00Z","mail_destination":["alice@example.test"]}`)
		default:
			io.WriteString(w, `null`)
		}
	}))
	defer srv.Close()

	c, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	msgs, err := c.ListMessages(ctx, "tok")
	if err != nil || len(msgs) != 1 || msgs[0].ID != "msg-1" {
		t.Fatalf("ListMessages = %+v, %v", msgs, err)
	}
	msg, err := c.GetMessage(ctx, "tok", "msg-1")
	if err != nil || msg.ID != "msg-1" {
		t.Fatalf("GetMessage = %+v, %v", msg, err)
	}
	if err := c.MarkMessageSent(ctx, "tok", "msg-1"); err != nil {
		t.Fatalf("MarkMessageSent: %v", err)
	}
	if err := c.ResendMessage(ctx, "tok", "msg-1"); err != nil {
		t.Fatalf("ResendMessage: %v", err)
	}
	if err := c.SendTestMessage(ctx, "tok", "alice"); err != nil {
		t.Fatalf("SendTestMessage: %v", err)
	}

	want := []string{
		"GET /scim/v1/Message ",
		"GET /scim/v1/Message/msg-1 ",
		"POST /scim/v1/Message/msg-1/_sent null",
		"POST /scim/v1/Message/msg-1/_resend null",
		"GET /scim/v1/Person/alice/_message/_send_test ",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %#v, want %#v", calls, want)
	}
}

func TestSystemApplicationClient(t *testing.T) {
	var createPayload map[string]any
	var deleted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Application/imap_mail":
			io.WriteString(w, `{"id":"app-1","name":"imap_mail","displayname":"IMAP Mail","linked_group":{"value":"mail_users"}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/scim/v1/Application":
			json.NewDecoder(r.Body).Decode(&createPayload)
			io.WriteString(w, `{"id":"app-1","name":"imap_mail","displayname":"IMAP Mail","linked_group":{"value":"mail_users"}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/scim/v1/Application/imap_mail":
			deleted = true
			io.WriteString(w, `null`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	app, err := c.CreateScimApplication(ctx, "tok", domain.CreateApplicationInput{
		Name:        "imap_mail",
		DisplayName: "IMAP Mail",
		LinkedGroup: "mail_users",
	})
	if err != nil || app.LinkedGroup != "mail_users" {
		t.Fatalf("CreateScimApplication = %+v, %v", app, err)
	}
	lg, _ := createPayload["linked_group"].(map[string]any)
	if lg["value"] != "mail_users" {
		t.Fatalf("expected linked_group={value:mail_users}, got %#v", createPayload)
	}

	got, err := c.GetScimApplication(ctx, "tok", "imap_mail")
	if err != nil || got.Name != "imap_mail" {
		t.Fatalf("GetScimApplication = %+v, %v", got, err)
	}
	if err := c.DeleteScimApplication(ctx, "tok", "imap_mail"); err != nil || !deleted {
		t.Fatalf("DeleteScimApplication: err=%v deleted=%v", err, deleted)
	}
}

func TestSystemSyncAccountClient(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account":
			io.WriteString(w, `[{"attrs":{"uuid":["u1"],"name":["ipa_sync"]}}]`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/ipa_sync":
			io.WriteString(w, `{"attrs":{"uuid":["u1"],"name":["ipa_sync"],"description":["IPA"]}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/missing":
			io.WriteString(w, `null`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sync_account/ipa_sync/_sync_token":
			io.WriteString(w, `"sync-secret-jwt"`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/ipa_sync/_attr/sync_credential_portal":
			io.WriteString(w, `["https://portal.example.test"]`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/ipa_sync/_attr/sync_yield_authority":
			io.WriteString(w, `["mail","ssh_publickey"]`)
		default:
			io.WriteString(w, `null`)
		}
	}))
	defer srv.Close()

	c, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	list, err := c.ListSyncAccounts(ctx, "tok")
	if err != nil || len(list) != 1 || list[0].Name != "ipa_sync" {
		t.Fatalf("ListSyncAccounts = %+v, %v", list, err)
	}
	acct, err := c.GetSyncAccount(ctx, "tok", "ipa_sync")
	if err != nil || acct.Description != "IPA" {
		t.Fatalf("GetSyncAccount = %+v, %v", acct, err)
	}
	if _, err := c.GetSyncAccount(ctx, "tok", "missing"); err == nil {
		t.Fatal("expected missing sync account to return error")
	}
	if err := c.CreateSyncAccount(ctx, "tok", "ipa_sync", "IPA"); err != nil {
		t.Fatalf("CreateSyncAccount: %v", err)
	}
	secret, err := c.GenerateSyncAccountToken(ctx, "tok", "ipa_sync", "prod")
	if err != nil || secret != "sync-secret-jwt" {
		t.Fatalf("GenerateSyncAccountToken = %q, %v", secret, err)
	}
	if err := c.DestroySyncAccountToken(ctx, "tok", "ipa_sync"); err != nil {
		t.Fatalf("DestroySyncAccountToken: %v", err)
	}
	portal, err := c.GetSyncAccountCredentialPortal(ctx, "tok", "ipa_sync")
	if err != nil || portal != "https://portal.example.test" {
		t.Fatalf("GetSyncAccountCredentialPortal = %q, %v", portal, err)
	}
	if err := c.SetSyncAccountCredentialPortal(ctx, "tok", "ipa_sync", "https://portal.example.test"); err != nil {
		t.Fatalf("SetSyncAccountCredentialPortal: %v", err)
	}
	if err := c.SetSyncAccountCredentialPortal(ctx, "tok", "ipa_sync", ""); err != nil {
		t.Fatalf("SetSyncAccountCredentialPortal clear: %v", err)
	}
	attrs, err := c.GetSyncAccountYieldAttributes(ctx, "tok", "ipa_sync")
	if err != nil || !reflect.DeepEqual(attrs, []string{"mail", "ssh_publickey"}) {
		t.Fatalf("GetSyncAccountYieldAttributes = %v, %v", attrs, err)
	}
	if err := c.SetSyncAccountYieldAttributes(ctx, "tok", "ipa_sync", []string{"mail"}); err != nil {
		t.Fatalf("SetSyncAccountYieldAttributes: %v", err)
	}
	if err := c.ForceRefreshSyncAccount(ctx, "tok", "ipa_sync"); err != nil {
		t.Fatalf("ForceRefreshSyncAccount: %v", err)
	}
	if err := c.FinaliseSyncAccount(ctx, "tok", "ipa_sync"); err != nil {
		t.Fatalf("FinaliseSyncAccount: %v", err)
	}
	if err := c.TerminateSyncAccount(ctx, "tok", "ipa_sync"); err != nil {
		t.Fatalf("TerminateSyncAccount: %v", err)
	}

	wantSubstrings := []string{
		`POST /v1/sync_account/ipa_sync/_sync_token "prod"`,
		`DELETE /v1/sync_account/ipa_sync/_sync_token `,
		`PUT /v1/sync_account/ipa_sync/_attr/sync_credential_portal ["https://portal.example.test"]`,
		`PUT /v1/sync_account/ipa_sync/_attr/sync_credential_portal []`,
		`PUT /v1/sync_account/ipa_sync/_attr/sync_yield_authority ["mail"]`,
		`PATCH /v1/sync_account/ipa_sync {"attrs":{"sync_cookie":[]}}`,
		`GET /v1/sync_account/ipa_sync/_finalise `,
		`GET /v1/sync_account/ipa_sync/_terminate `,
	}
	joined := strings.Join(calls, "\n")
	for _, want := range wantSubstrings {
		if !strings.Contains(joined, want) {
			t.Errorf("missing expected call %q in:\n%s", want, joined)
		}
	}
}
