package domain

import "testing"

func TestRecycledEntryClassificationAndSensitiveAttributeFiltering(t *testing.T) {
	entry := RecycledEntryFromEntry(Entry{Attrs: map[string][]string{"uuid": {"id"}, "name": {"alice"}, "class": {"person", "account"}, "displayname": {"Alice"}, "primary_credential": {"must-not-render"}, "oauth2_rs_basic_secret": {"must-not-render"}}})
	if entry.Category != "person" || entry.Name != "alice" {
		t.Fatalf("unexpected entry %#v", entry)
	}
	if _, ok := entry.Attrs["primary_credential"]; ok {
		t.Fatal("credential attribute retained")
	}
	if _, ok := entry.Attrs["oauth2_rs_basic_secret"]; ok {
		t.Fatal("secret attribute retained")
	}
	if entry.Identifier() != "alice" || (RecycledEntry{ID: "uuid-only"}).Identifier() != "uuid-only" {
		t.Fatal("recycle-bin identifier fallback failed")
	}
}
