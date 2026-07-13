package domain

import "testing"

func TestServiceAccountFromEntryRejectsMultipleScalarValues(t *testing.T) {
	entry := Entry{Attrs: map[string][]string{
		"uuid": {"id"}, "name": {"svc"}, "displayname": {"Service"},
	}}
	account, err := ServiceAccountFromEntry(entry)
	if err != nil || account.Name != "svc" || account.DisplayName != "Service" {
		t.Fatalf("conversion: %#v %v", account, err)
	}
	entry.Attrs["name"] = []string{"one", "two"}
	if _, err := ServiceAccountFromEntry(entry); err == nil {
		t.Fatal("accepted multi-valued name")
	}
}
