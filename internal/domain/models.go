package domain

import (
	"sort"
	"strings"
)

// Entry is the narrow Kanidm wire shape retained only at the conversion boundary.
type Entry struct {
	Attrs map[string][]string `json:"attrs"`
}

type Person struct {
	ID, Name, DisplayName, SPN, PrimaryEmail string
	Emails, Groups                           []string
	Attrs                                    map[string][]string
}

type Group struct {
	ID, Name, DisplayName, Description string
	Members                            []string
	Attrs                              map[string][]string
}

type Identity struct {
	UUID, Name, SPN, DisplayName string
	Groups                       []string
}

type CreatePersonInput struct{ Name, DisplayName string }
type UpdatePersonInput struct{ DisplayName string }
type CreateGroupInput struct{ Name string }

func first(attrs map[string][]string, key string) string {
	if values := attrs[key]; len(values) > 0 {
		return values[0]
	}
	return ""
}

func cloneAttrs(attrs map[string][]string) map[string][]string {
	result := make(map[string][]string, len(attrs))
	for key, values := range attrs {
		result[key] = append([]string(nil), values...)
	}
	return result
}

func PersonFromEntry(e Entry) Person {
	emails := append([]string(nil), e.Attrs["mail"]...)
	return Person{ID: first(e.Attrs, "uuid"), Name: first(e.Attrs, "name"), DisplayName: first(e.Attrs, "displayname"), SPN: first(e.Attrs, "spn"), PrimaryEmail: first(e.Attrs, "mail"), Emails: emails, Groups: append([]string(nil), e.Attrs["memberof"]...), Attrs: cloneAttrs(e.Attrs)}
}

func GroupFromEntry(e Entry) Group {
	return Group{ID: first(e.Attrs, "uuid"), Name: first(e.Attrs, "name"), DisplayName: first(e.Attrs, "displayname"), Description: first(e.Attrs, "description"), Members: append([]string(nil), e.Attrs["member"]...), Attrs: cloneAttrs(e.Attrs)}
}

func IdentityFromEntry(e Entry) Identity {
	return Identity{UUID: first(e.Attrs, "uuid"), Name: first(e.Attrs, "name"), SPN: first(e.Attrs, "spn"), DisplayName: first(e.Attrs, "displayname"), Groups: append([]string(nil), e.Attrs["memberof"]...)}
}

func FilterPeople(items []Person, query, sortBy string) []Person {
	q := strings.ToLower(strings.TrimSpace(query))
	result := make([]Person, 0, len(items))
	for _, item := range items {
		if q == "" || strings.Contains(strings.ToLower(item.Name), q) || strings.Contains(strings.ToLower(item.DisplayName), q) || strings.Contains(strings.ToLower(item.PrimaryEmail), q) {
			result = append(result, item)
		}
	}
	sort.SliceStable(result, func(i, j int) bool {
		if sortBy == "displayname" {
			return strings.ToLower(result[i].DisplayName) < strings.ToLower(result[j].DisplayName)
		}
		return strings.ToLower(result[i].Name) < strings.ToLower(result[j].Name)
	})
	return result
}

func FilterGroups(items []Group, query, sortBy string) []Group {
	q := strings.ToLower(strings.TrimSpace(query))
	result := make([]Group, 0, len(items))
	for _, item := range items {
		if q == "" || strings.Contains(strings.ToLower(item.Name), q) || strings.Contains(strings.ToLower(item.DisplayName), q) || strings.Contains(strings.ToLower(item.Description), q) {
			result = append(result, item)
		}
	}
	sort.SliceStable(result, func(i, j int) bool {
		if sortBy == "displayname" {
			return strings.ToLower(result[i].DisplayName) < strings.ToLower(result[j].DisplayName)
		}
		return strings.ToLower(result[i].Name) < strings.ToLower(result[j].Name)
	})
	return result
}
