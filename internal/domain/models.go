package domain

import (
	"errors"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"time"
)

// Entry is the narrow Kanidm wire shape retained only at the conversion boundary.
type Entry struct {
	Attrs map[string][]string `json:"attrs"`
}

type Person struct {
	ID, Name, DisplayName, LegalName, SPN, PrimaryEmail string
	ValidFrom, ExpireAt                                 string
	Emails, Groups                                      []string
	Attrs                                               map[string][]string
}

type Group struct {
	ID, Name, DisplayName, Description, PrimaryEmail, ManagedBy string
	Emails, Members                                             []string
	Attrs                                                       map[string][]string
}

type Identity struct {
	UUID, Name, SPN, DisplayName string
	Groups                       []string
}

type CreatePersonInput struct{ Name, DisplayName string }
type UpdatePersonInput struct {
	Name        string
	DisplayName string
	LegalName   *string
	Emails      *[]string
}
type CreateGroupInput struct{ Name string }

func first(attrs map[string][]string, key string) string {
	if values := attrs[key]; len(values) > 0 {
		return values[0]
	}
	return ""
}

func firstOf(attrs map[string][]string, keys ...string) string {
	for _, key := range keys {
		if value := first(attrs, key); value != "" {
			return value
		}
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
	return Person{
		ID:           first(e.Attrs, "uuid"),
		Name:         first(e.Attrs, "name"),
		DisplayName:  first(e.Attrs, "displayname"),
		LegalName:    first(e.Attrs, "legalname"),
		SPN:          first(e.Attrs, "spn"),
		PrimaryEmail: first(e.Attrs, "mail"),
		ValidFrom:    firstOf(e.Attrs, "account_valid_from", "accountvalidfrom"),
		ExpireAt:     firstOf(e.Attrs, "account_expire", "accountexpire"),
		Emails:       emails,
		Groups:       append([]string(nil), e.Attrs["memberof"]...),
		Attrs:        cloneAttrs(e.Attrs),
	}
}

func GroupFromEntry(e Entry) Group {
	emails := append([]string(nil), e.Attrs["mail"]...)
	return Group{
		ID:           first(e.Attrs, "uuid"),
		Name:         first(e.Attrs, "name"),
		DisplayName:  first(e.Attrs, "displayname"),
		Description:  first(e.Attrs, "description"),
		PrimaryEmail: first(e.Attrs, "mail"),
		ManagedBy:    firstOf(e.Attrs, "entry_managed_by", "entrymanagedby"),
		Emails:       emails,
		Members:      append([]string(nil), e.Attrs["member"]...),
		Attrs:        cloneAttrs(e.Attrs),
	}
}

func IdentityFromEntry(e Entry) Identity {
	return Identity{UUID: first(e.Attrs, "uuid"), Name: first(e.Attrs, "name"), SPN: first(e.Attrs, "spn"), DisplayName: first(e.Attrs, "displayname"), Groups: append([]string(nil), e.Attrs["memberof"]...)}
}

// ParseEmails parses newline- or comma-separated email addresses, preserving order
// (Kanidm treats the first entry in the mail attribute as the primary address).
func ParseEmails(raw string) ([]string, error) {
	seen := map[string]bool{}
	emails := []string{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		candidate := strings.TrimSpace(part)
		if candidate == "" {
			continue
		}
		if len(candidate) > 254 || strings.ContainsAny(candidate, " \t\r\n\x00") {
			return nil, fmt.Errorf("invalid email address %q", candidate)
		}
		parsed, err := mail.ParseAddress(candidate)
		if err != nil || parsed.Address != candidate || !strings.Contains(parsed.Address, "@") {
			return nil, fmt.Errorf("invalid email address %q", candidate)
		}
		lower := strings.ToLower(candidate)
		if seen[lower] {
			return nil, fmt.Errorf("duplicate email address %q", candidate)
		}
		seen[lower] = true
		emails = append(emails, candidate)
	}
	return emails, nil
}

// ParseRFC3339Timestamp validates an RFC3339 timestamp and returns its parsed value.
func ParseRFC3339Timestamp(raw string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, errors.New("enter a valid RFC3339 timestamp, for example 2027-01-01T00:00:00Z")
	}
	return parsed.UTC(), nil
}

func FilterPeople(items []Person, query, sortBy string) []Person {
	q := strings.ToLower(strings.TrimSpace(query))
	result := make([]Person, 0, len(items))
	for _, item := range items {
		matched := q == "" ||
			strings.Contains(strings.ToLower(item.Name), q) ||
			strings.Contains(strings.ToLower(item.DisplayName), q) ||
			strings.Contains(strings.ToLower(item.LegalName), q) ||
			strings.Contains(strings.ToLower(item.PrimaryEmail), q)
		if !matched {
			for _, email := range item.Emails {
				if strings.Contains(strings.ToLower(email), q) {
					matched = true
					break
				}
			}
		}
		if matched {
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
		if q == "" ||
			strings.Contains(strings.ToLower(item.Name), q) ||
			strings.Contains(strings.ToLower(item.DisplayName), q) ||
			strings.Contains(strings.ToLower(item.Description), q) ||
			strings.Contains(strings.ToLower(item.PrimaryEmail), q) {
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
