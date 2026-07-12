package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordIsJSONLAndSafe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	r := New(path, false)
	if err := r.Record(Event{Action: "person.create", TargetType: "person", TargetID: "alice", Result: "success", APICategory: "ok", Metadata: map[string]string{"attributes": "name,displayname"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.HasSuffix(text, "\n") || !strings.Contains(text, `"action":"person.create"`) {
		t.Fatalf("unexpected audit: %s", text)
	}
}
func TestUnavailableAuditFailsClosed(t *testing.T) {
	r := New(filepath.Join(t.TempDir(), "missing", "audit.jsonl"), false)
	if err := r.Check(); err == nil {
		t.Fatal("expected unavailable audit")
	}
}

func TestFailedEventContainsCategoryButNoSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	r := New(path, false)
	if err := r.Record(Event{OperatorSPN: "alice@example.test", Action: "group.member.add", TargetType: "group", TargetID: "admins", Result: "failure", APICategory: "permission_denied", Metadata: map[string]string{"member_identifier": "bob"}}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	text := string(data)
	if !strings.Contains(text, `"result":"failure"`) || !strings.Contains(text, `"api_result_category":"permission_denied"`) {
		t.Fatalf("unexpected failed event: %s", text)
	}
	for _, secret := range []string{"password", "Bearer ", "csrf", "uat-"} {
		if strings.Contains(text, secret) {
			t.Fatalf("secret-like value in audit: %s", text)
		}
	}
}
