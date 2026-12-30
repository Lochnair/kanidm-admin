package domain

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type OutboundMessage struct {
	ID          string
	SendAfter   string
	DeleteAfter string
	SentAt      string
	Recipients  []string
	Template    string
	Raw         map[string]any
}

func (m OutboundMessage) IsSent() bool {
	return strings.TrimSpace(m.SentAt) != ""
}

type CreateApplicationInput struct {
	Name        string
	DisplayName string
	LinkedGroup string
}

type SyncAccount struct {
	ID               string
	Name             string
	SPN              string
	Description      string
	CredentialPortal string
	YieldAttributes  []string
	TokenSessions    []string
	HasCookie        bool
	Attrs            map[string][]string
}

func (s SyncAccount) TargetID() string {
	if strings.TrimSpace(s.Name) != "" {
		return strings.TrimSpace(s.Name)
	}
	return strings.TrimSpace(s.ID)
}

var (
	scimIDPattern        = regexp.MustCompile(`^[A-Za-z0-9._:@-]{1,128}$`)
	syncAttrNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	applicationIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

func ParseOutboundMessage(m map[string]any) (OutboundMessage, error) {
	if len(m) == 0 {
		return OutboundMessage{}, errors.New("empty message response")
	}
	msg := OutboundMessage{
		ID:          scimString(m, "id", "uuid"),
		SendAfter:   scimString(m, "send_after", "sendAfter"),
		DeleteAfter: scimString(m, "delete_after", "deleteAfter"),
		SentAt:      scimString(m, "sent_at", "sentAt"),
		Recipients:  scimStringSlice(m, "mail_destination", "mailDestination", "recipients", "to"),
		Template:    scimTemplateSummary(m),
		Raw:         m,
	}
	if msg.ID == "" {
		return OutboundMessage{}, errors.New("message response missing id")
	}
	return msg, nil
}

func ParseOutboundMessages(raw map[string]any) []OutboundMessage {
	if len(raw) == 0 {
		return nil
	}
	var resources []any
	for _, key := range []string{"resources", "Resources"} {
		if list, ok := raw[key].([]any); ok {
			resources = list
			break
		}
	}
	if len(resources) == 0 {
		return nil
	}
	out := make([]OutboundMessage, 0, len(resources))
	for _, item := range resources {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		msg, err := ParseOutboundMessage(m)
		if err != nil {
			continue
		}
		out = append(out, msg)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsSent() != out[j].IsSent() {
			return !out[i].IsSent()
		}
		if out[i].SendAfter != out[j].SendAfter {
			return out[i].SendAfter > out[j].SendAfter
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func scimStringSlice(m map[string]any, keys ...string) []string {
	for _, key := range keys {
		val, ok := m[key]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return []string{s}
			}
		case map[string]any:
			if s := scimString(v, "value", "display", "address", "email", "mail"); s != "" {
				return []string{s}
			}
		case []any:
			var out []string
			for _, elem := range v {
				switch item := elem.(type) {
				case string:
					if s := strings.TrimSpace(item); s != "" {
						out = append(out, s)
					}
				case map[string]any:
					if s := scimString(item, "value", "display", "address", "email", "mail"); s != "" {
						out = append(out, s)
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

func scimTemplateSummary(m map[string]any) string {
	for _, key := range []string{"message_template", "messageTemplate", "template"} {
		val, ok := m[key]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		case map[string]any:
			if len(v) == 1 {
				for k := range v {
					return k
				}
			}
			if s := scimString(v, "type", "name", "kind", "subject"); s != "" {
				return s
			}
		}
	}
	return ""
}

func ValidateMessageID(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !scimIDPattern.MatchString(value) {
		return "", errors.New("invalid message identifier")
	}
	return value, nil
}

func ValidatePersonTarget(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("recipient person name or UUID is required")
	}
	if len(value) > 256 {
		return "", errors.New("recipient person identifier must be 256 characters or fewer")
	}
	if hasControlChar(value) || strings.ContainsAny(value, "/\\") {
		return "", errors.New("recipient person identifier contains invalid characters")
	}
	return value, nil
}

func ValidateApplicationID(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !applicationIDPattern.MatchString(value) {
		return "", errors.New("invalid application identifier")
	}
	return value, nil
}

func ValidateCreateApplicationInput(name, displayName, linkedGroup string) (CreateApplicationInput, error) {
	n := strings.TrimSpace(name)
	if !applicationIDPattern.MatchString(n) {
		return CreateApplicationInput{}, errors.New("application name must contain 1-128 letters, digits, dots, underscores, or hyphens")
	}
	d := strings.TrimSpace(displayName)
	if d == "" {
		return CreateApplicationInput{}, errors.New("display name is required")
	}
	if len(d) > 256 {
		return CreateApplicationInput{}, errors.New("display name must be 256 characters or fewer")
	}
	if hasControlChar(d) {
		return CreateApplicationInput{}, errors.New("display name must not contain control characters")
	}
	g := strings.TrimSpace(linkedGroup)
	if g == "" {
		return CreateApplicationInput{}, errors.New("linked group is required")
	}
	if len(g) > 256 || hasControlChar(g) || strings.ContainsAny(g, "/\\") {
		return CreateApplicationInput{}, errors.New("linked group contains invalid characters")
	}
	return CreateApplicationInput{
		Name:        n,
		DisplayName: d,
		LinkedGroup: g,
	}, nil
}

func SyncAccountFromEntry(e Entry) (SyncAccount, error) {
	var out SyncAccount
	var err error
	if out.ID, err = single(e.Attrs, "uuid"); err != nil {
		return out, err
	}
	if out.Name, err = single(e.Attrs, "name"); err != nil {
		return out, err
	}
	if out.SPN, err = single(e.Attrs, "spn"); err != nil {
		return out, err
	}
	if out.Description, err = single(e.Attrs, "description"); err != nil {
		return out, err
	}
	if out.CredentialPortal, err = single(e.Attrs, "sync_credential_portal", "synccredentialportal"); err != nil {
		return out, err
	}
	out.YieldAttributes = append([]string(nil), attr(e.Attrs, "sync_yield_authority", "syncyieldauthority")...)
	sort.Strings(out.YieldAttributes)
	out.TokenSessions = append([]string(nil), attr(e.Attrs, "sync_token_session", "synctokensession")...)
	out.HasCookie = len(attr(e.Attrs, "sync_cookie", "synccookie")) > 0
	out.Attrs = cloneAttrs(e.Attrs)
	if out.ID == "" && out.Name == "" {
		return out, errors.New("sync account entry missing uuid and name")
	}
	return out, nil
}

func SortSyncAccounts(accounts []SyncAccount) {
	sort.SliceStable(accounts, func(i, j int) bool {
		li := strings.ToLower(accounts[i].TargetID())
		lj := strings.ToLower(accounts[j].TargetID())
		if li != lj {
			return li < lj
		}
		return accounts[i].ID < accounts[j].ID
	})
}

func ValidateSyncAccountName(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !applicationIDPattern.MatchString(value) {
		return "", errors.New("sync account name must contain 1-128 letters, digits, dots, underscores, or hyphens")
	}
	return value, nil
}

func ValidateSyncAccountDescription(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if len(value) > 512 {
		return "", errors.New("description must be 512 characters or fewer")
	}
	if hasControlChar(value) {
		return "", errors.New("description must not contain control characters")
	}
	return value, nil
}

func ValidateSyncTokenLabel(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("token label is required")
	}
	if len(value) > 128 {
		return "", errors.New("token label must be 128 characters or fewer")
	}
	if hasControlChar(value) {
		return "", errors.New("token label must not contain control characters")
	}
	return value, nil
}

func ValidateCredentialPortalURL(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if len(value) > 512 {
		return "", errors.New("credential portal URL must be 512 characters or fewer")
	}
	if hasControlChar(value) {
		return "", errors.New("credential portal URL must not contain control characters")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", errors.New("credential portal URL must be a valid http:// or https:// URL")
	}
	return parsed.String(), nil
}

func ParseYieldAttributes(raw string) ([]string, error) {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t'
	})
	seen := make(map[string]struct{}, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		name := strings.TrimSpace(tok)
		if name == "" {
			continue
		}
		if !syncAttrNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid attribute name %q", name)
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}
