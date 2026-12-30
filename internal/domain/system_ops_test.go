package domain

import (
	"reflect"
	"testing"
)

func TestParseOutboundMessagesAndValidation(t *testing.T) {
	raw := map[string]any{
		"resources": []any{
			map[string]any{
				"id":               "msg-sent",
				"send_after":       "2026-01-02T00:00:00Z",
				"delete_after":     "2026-01-09T00:00:00Z",
				"sent_at":          "2026-01-02T00:01:00Z",
				"mail_destination": []any{"alice@example.test"},
				"message_template": map[string]any{"TestMessage": map[string]any{}},
			},
			map[string]any{
				"id":              "msg-queued",
				"sendAfter":       "2026-01-01T00:00:00Z",
				"deleteAfter":     "2026-01-08T00:00:00Z",
				"mailDestination": []any{map[string]any{"value": "bob@example.test"}},
				"messageTemplate": "PasswordReset",
			},
			map[string]any{
				"id": "",
			},
		},
	}

	msgs := ParseOutboundMessages(raw)
	if len(msgs) != 2 {
		t.Fatalf("len(msgs) = %d, want 2", len(msgs))
	}
	// Unsent messages sort first.
	if msgs[0].ID != "msg-queued" || msgs[0].IsSent() {
		t.Fatalf("msgs[0] = %+v, want msg-queued unsent", msgs[0])
	}
	if !reflect.DeepEqual(msgs[0].Recipients, []string{"bob@example.test"}) || msgs[0].Template != "PasswordReset" {
		t.Fatalf("msgs[0] fields = %+v", msgs[0])
	}
	if msgs[1].ID != "msg-sent" || !msgs[1].IsSent() || msgs[1].Template != "TestMessage" {
		t.Fatalf("msgs[1] = %+v, want msg-sent with TestMessage", msgs[1])
	}

	if _, err := ValidateMessageID("00000000-0000-0000-0000-000000000001"); err != nil {
		t.Fatalf("valid message id rejected: %v", err)
	}
	if _, err := ValidateMessageID("../bad"); err == nil {
		t.Fatal("expected invalid message id error")
	}
	if _, err := ValidatePersonTarget("alice@example.test"); err != nil {
		t.Fatalf("valid person target rejected: %v", err)
	}
	if _, err := ValidatePersonTarget("alice/bob"); err == nil {
		t.Fatal("expected invalid person target error")
	}
}

func TestScimApplicationParsingAndValidation(t *testing.T) {
	raw := map[string]any{
		"resources": []any{
			map[string]any{
				"id":           "app-uuid-1",
				"name":         "imap_mail",
				"displayname":  "IMAP Mail",
				"linked_group": map[string]any{"value": "mail_users"},
			},
		},
	}
	apps := ParseScimApplications(raw)
	if len(apps) != 1 {
		t.Fatalf("len(apps) = %d, want 1", len(apps))
	}
	if apps[0].TargetID() != "imap_mail" || apps[0].LinkedGroup != "mail_users" {
		t.Fatalf("apps[0] = %+v", apps[0])
	}

	input, err := ValidateCreateApplicationInput(" imap_mail ", " IMAP Mail ", " mail_users ")
	if err != nil {
		t.Fatalf("ValidateCreateApplicationInput: %v", err)
	}
	if input.Name != "imap_mail" || input.DisplayName != "IMAP Mail" || input.LinkedGroup != "mail_users" {
		t.Fatalf("unexpected input: %+v", input)
	}
	if _, err := ValidateCreateApplicationInput("bad name", "Display", "group"); err == nil {
		t.Fatal("expected space in app name to fail")
	}
	if _, err := ValidateCreateApplicationInput("good", "", "group"); err == nil {
		t.Fatal("expected empty display name to fail")
	}
	if _, err := ValidateCreateApplicationInput("good", "Display", ""); err == nil {
		t.Fatal("expected empty linked group to fail")
	}
}

func TestSyncAccountEntryAndValidators(t *testing.T) {
	acct, err := SyncAccountFromEntry(Entry{
		Attrs: map[string][]string{
			"uuid":                   {"sync-uuid-1"},
			"name":                   {"ipa_sync"},
			"spn":                    {"ipa_sync@example.test"},
			"description":            {"FreeIPA connector"},
			"sync_credential_portal": {"https://ipa.example.test"},
			"sync_yield_authority":   {"ssh_publickey", "mail"},
			"sync_token_session":     {"tok-1"},
			"sync_cookie":            {"cookie-data"},
		},
	})
	if err != nil {
		t.Fatalf("SyncAccountFromEntry: %v", err)
	}
	if acct.TargetID() != "ipa_sync" || !acct.HasCookie || acct.CredentialPortal != "https://ipa.example.test" {
		t.Fatalf("unexpected sync account: %+v", acct)
	}
	if !reflect.DeepEqual(acct.YieldAttributes, []string{"mail", "ssh_publickey"}) {
		t.Fatalf("YieldAttributes = %v", acct.YieldAttributes)
	}

	portal, err := ValidateCredentialPortalURL("https://portal.example.test/reset")
	if err != nil || portal != "https://portal.example.test/reset" {
		t.Fatalf("ValidateCredentialPortalURL: %q, %v", portal, err)
	}
	if cleared, err := ValidateCredentialPortalURL("   "); err != nil || cleared != "" {
		t.Fatalf("empty portal URL should clear: %q, %v", cleared, err)
	}
	if _, err := ValidateCredentialPortalURL("javascript:alert(1)"); err == nil {
		t.Fatal("expected non-http(s) URL to fail")
	}

	attrs, err := ParseYieldAttributes("ssh_publickey, mail\nMAIL\n")
	if err != nil {
		t.Fatalf("ParseYieldAttributes: %v", err)
	}
	if !reflect.DeepEqual(attrs, []string{"mail", "ssh_publickey"}) {
		t.Fatalf("attrs = %v", attrs)
	}
	if empty, err := ParseYieldAttributes("  \n "); err != nil || len(empty) != 0 {
		t.Fatalf("empty yield attributes should return empty slice: %v, %v", empty, err)
	}
	if _, err := ParseYieldAttributes("bad attr/name"); err == nil {
		t.Fatal("expected invalid yield attribute name error")
	}
}
