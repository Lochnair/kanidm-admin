package domain

import (
	"sort"
	"strings"
)

type RecycledEntry struct {
	ID, Name, DisplayName, Category string
	Classes                         []string
	Attrs                           map[string][]string
}

func (e RecycledEntry) Identifier() string {
	if e.Name != "" {
		return e.Name
	}
	return e.ID
}

func RecycledEntryFromEntry(e Entry) RecycledEntry {
	classes := append([]string(nil), e.Attrs["class"]...)
	category := "other"
	for _, class := range classes {
		switch strings.ToLower(class) {
		case "person":
			category = "person"
		case "group":
			if category == "other" {
				category = "group"
			}
		case "service_account":
			if category == "other" {
				category = "service account"
			}
		case "oauth2_resource_server", "oauth2_resource_server_basic":
			if category == "other" {
				category = "OAuth2 client"
			}
		}
	}
	attrs := make(map[string][]string, len(e.Attrs))
	for name, values := range e.Attrs {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "credential") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "token_session") {
			continue
		}
		attrs[name] = append([]string(nil), values...)
	}
	return RecycledEntry{ID: recycledAttr(e.Attrs, "uuid"), Name: recycledAttr(e.Attrs, "name"), DisplayName: recycledAttr(e.Attrs, "displayname"), Category: category, Classes: classes, Attrs: attrs}
}

func recycledAttr(attrs map[string][]string, name string) string {
	if values := attrs[name]; len(values) > 0 {
		return values[0]
	}
	return ""
}

func FilterRecycled(entries []RecycledEntry, query, sortBy string) []RecycledEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]RecycledEntry, 0, len(entries))
	for _, entry := range entries {
		if q == "" || strings.Contains(strings.ToLower(entry.Name+" "+entry.DisplayName+" "+entry.ID+" "+entry.Category), q) {
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if sortBy == "category" {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}
