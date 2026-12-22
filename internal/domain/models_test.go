package domain

import (
	"reflect"
	"testing"
)

func TestEntryConversionsAreFriendlyAndIndependent(t *testing.T) {
	entry := Entry{Attrs: map[string][]string{
		"uuid":               {"u1"},
		"name":               {"alice"},
		"displayname":        {"Alice"},
		"legalname":          {"Alice Example"},
		"spn":                {"alice@example.test"},
		"mail":               {"alice@example.test", "alias@example.test"},
		"account_valid_from": {"2026-01-01T00:00:00Z"},
		"account_expire":     {"2027-01-01T00:00:00Z"},
		"memberof":           {"admins@example.test"},
	}}
	person := PersonFromEntry(entry)
	if person.ID != "u1" || person.Name != "alice" || person.LegalName != "Alice Example" ||
		person.PrimaryEmail != "alice@example.test" ||
		person.ValidFrom != "2026-01-01T00:00:00Z" ||
		person.ExpireAt != "2027-01-01T00:00:00Z" ||
		!reflect.DeepEqual(person.Emails, []string{"alice@example.test", "alias@example.test"}) ||
		!reflect.DeepEqual(person.Groups, []string{"admins@example.test"}) {
		t.Fatalf("unexpected person: %#v", person)
	}
	person.Attrs["name"][0] = "changed"
	if entry.Attrs["name"][0] != "alice" {
		t.Fatal("conversion aliased wire attributes")
	}
	identity := IdentityFromEntry(entry)
	if identity.SPN != "alice@example.test" || identity.UUID != "u1" {
		t.Fatalf("unexpected identity: %#v", identity)
	}

	groupEntry := Entry{Attrs: map[string][]string{
		"uuid":             {"g1"},
		"name":             {"devs"},
		"description":      {"Developers"},
		"mail":             {"devs@example.test", "eng@example.test"},
		"entry_managed_by": {"admins@example.test"},
		"member":           {"alice@example.test"},
	}}
	group := GroupFromEntry(groupEntry)
	if group.ID != "g1" || group.Name != "devs" || group.Description != "Developers" ||
		group.PrimaryEmail != "devs@example.test" || group.ManagedBy != "admins@example.test" ||
		!reflect.DeepEqual(group.Emails, []string{"devs@example.test", "eng@example.test"}) {
		t.Fatalf("unexpected group: %#v", group)
	}
}

func TestParseEmailsAndRFC3339(t *testing.T) {
	emails, err := ParseEmails(" primary@example.test \n alias@example.test, third@example.test ")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"primary@example.test", "alias@example.test", "third@example.test"}
	if !reflect.DeepEqual(emails, want) {
		t.Fatalf("got %v, want %v", emails, want)
	}
	empty, err := ParseEmails("   \n  ")
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty emails: %#v %v", empty, err)
	}
	for _, invalid := range []string{"not-an-email", "Alice <alice@example.test>", "a@example.test\nA@example.test"} {
		if _, err := ParseEmails(invalid); err == nil {
			t.Fatalf("accepted invalid emails %q", invalid)
		}
	}
	ts, err := ParseRFC3339Timestamp("2027-01-01T02:00:00+02:00")
	if err != nil || ts.Format("2006-01-02T15:04:05Z") != "2027-01-01T00:00:00Z" {
		t.Fatalf("parsed timestamp: %v %v", ts, err)
	}
	if _, err := ParseRFC3339Timestamp("not-a-timestamp"); err == nil {
		t.Fatal("accepted invalid timestamp")
	}
}

func TestFilteringAndSorting(t *testing.T) {
	got := FilterPeople([]Person{{Name: "zara", DisplayName: "Able"}, {Name: "alice", DisplayName: "Zulu"}}, "a", "displayname")
	if len(got) != 2 || got[0].Name != "zara" {
		t.Fatalf("unexpected result: %#v", got)
	}
}
