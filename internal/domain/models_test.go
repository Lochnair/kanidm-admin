package domain

import (
	"reflect"
	"testing"
)

func TestEntryConversionsAreFriendlyAndIndependent(t *testing.T) {
	entry := Entry{Attrs: map[string][]string{"uuid": {"u1"}, "name": {"alice"}, "displayname": {"Alice"}, "spn": {"alice@example.test"}, "mail": {"alice@example.test", "alias@example.test"}, "memberof": {"admins@example.test"}}}
	person := PersonFromEntry(entry)
	if person.ID != "u1" || person.Name != "alice" || person.PrimaryEmail != "alice@example.test" || !reflect.DeepEqual(person.Groups, []string{"admins@example.test"}) {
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
}

func TestFilteringAndSorting(t *testing.T) {
	got := FilterPeople([]Person{{Name: "zara", DisplayName: "Able"}, {Name: "alice", DisplayName: "Zulu"}}, "a", "displayname")
	if len(got) != 2 || got[0].Name != "zara" {
		t.Fatalf("unexpected result: %#v", got)
	}
}
