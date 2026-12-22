package domain

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestServiceAccountFromEntryRejectsMultipleScalarValues(t *testing.T) {
	entry := Entry{Attrs: map[string][]string{
		"uuid": {"id"}, "name": {"svc"}, "displayname": {"Service"},
		"entry_managed_by": {"admins"}, "mail": {"svc@example.test", "ops@example.test"},
		"account_valid_from": {"2026-01-01T00:00:00Z"}, "account_expire": {"2028-01-01T00:00:00Z"},
	}}
	account, err := ServiceAccountFromEntry(entry)
	if err != nil || account.Name != "svc" || account.DisplayName != "Service" ||
		account.ManagedBy != "admins" || account.PrimaryEmail != "svc@example.test" ||
		!reflect.DeepEqual(account.Emails, []string{"svc@example.test", "ops@example.test"}) ||
		account.ValidFrom != "2026-01-01T00:00:00Z" || account.ExpireAt != "2028-01-01T00:00:00Z" {
		t.Fatalf("conversion: %#v %v", account, err)
	}
	entry.Attrs["name"] = []string{"one", "two"}
	if _, err := ServiceAccountFromEntry(entry); err == nil {
		t.Fatal("accepted multi-valued name")
	}
}

func TestServiceAccountTokenWireTimestamps(t *testing.T) {
	exp := time.Unix(1798761600, 0).UTC()
	raw, err := json.Marshal(CreateServiceAccountTokenInput{Label: "ci", Expiry: &exp, ReadWrite: true})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"label":"ci","expiry":1798761600,"read_write":true,"compact":false}`
	if string(raw) != want {
		t.Fatalf("marshaled %s, want %s", raw, want)
	}

	rawNoExpiry, err := json.Marshal(CreateServiceAccountTokenInput{Label: "ro"})
	if err != nil {
		t.Fatal(err)
	}
	wantNoExpiry := `{"label":"ro","expiry":null,"read_write":false,"compact":false}`
	if string(rawNoExpiry) != wantNoExpiry {
		t.Fatalf("marshaled %s, want %s", rawNoExpiry, wantNoExpiry)
	}

	var token ServiceAccountToken
	input := `{"account_id":"00000000-0000-0000-0000-000000000001","token_id":"00000000-0000-0000-0000-000000000002","label":"ci","purpose":"readwrite","issued_at":1700000000,"expiry":1798761600}`
	if err := json.Unmarshal([]byte(input), &token); err != nil {
		t.Fatal(err)
	}
	if token.ID != "00000000-0000-0000-0000-000000000002" || token.Purpose != "readwrite" ||
		token.IssuedAt.Unix() != 1700000000 || token.Expiry == nil || token.Expiry.Unix() != 1798761600 {
		t.Fatalf("unmarshaled unix token: %#v", token)
	}

	var noExpToken ServiceAccountToken
	inputNoExp := `{"account_id":"a","token_id":"t","label":"ro","purpose":"readonly","issued_at":1700000000,"expiry":null}`
	if err := json.Unmarshal([]byte(inputNoExp), &noExpToken); err != nil {
		t.Fatal(err)
	}
	if noExpToken.Expiry != nil || noExpToken.IssuedAt.Unix() != 1700000000 {
		t.Fatalf("unmarshaled null-expiry token: %#v", noExpToken)
	}
}
