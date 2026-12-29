package domain

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type OAuth2Client struct {
	ID, Name, DisplayName, ClientID, ClientType, LandingURL string
	Origins                                                 []string
	ScopeMaps, SupplementalScopeMaps                        []OAuth2ScopeMap
	ClaimMaps                                               []OAuth2ClaimMap
	DeviceFlow, StrictRedirect, AllowLocalhost              *bool
	ConsentPrompt, PreferShortUsername                      *bool
	RefreshTokenExpiry                                      *uint32
	Attrs                                                   map[string][]string
}

type OAuth2ScopeMap struct {
	GroupID, GroupName string
	Scopes             []string
}

type OAuth2ClaimMap struct {
	Claim, GroupID, GroupName, Join string
	Values                          []string
}

type CreateOAuth2ClientInput struct {
	Name, DisplayName, LandingURL string
	Public                        bool
}

type UpdateOAuth2ClientInput struct {
	Name                    string
	DisplayName, LandingURL string
	StrictRedirect          *bool
	AllowLocalhost          *bool
	ConsentPrompt           *bool
	PreferShortUsername     *bool
	RefreshTokenExpiry      *uint32
	ClearRefreshTokenExpiry bool
}

type OAuth2ClientUpdateValues struct {
	Name                    string
	DisplayName, LandingURL string
	StrictRedirect          bool
	AllowLocalhost          bool
	ConsentPrompt           bool
	PreferShortUsername     bool
	RefreshTokenExpiry      *uint32
	ClearRefreshTokenExpiry bool
}

func (input UpdateOAuth2ClientInput) HasPatchAttrs() bool {
	return input.Name != "" ||
		input.DisplayName != "" ||
		input.LandingURL != "" ||
		input.StrictRedirect != nil ||
		input.AllowLocalhost != nil ||
		input.ConsentPrompt != nil ||
		input.PreferShortUsername != nil ||
		input.RefreshTokenExpiry != nil
}

func (input UpdateOAuth2ClientInput) AttributeNames() []string {
	attributes := make([]string, 0, 8)
	if input.Name != "" {
		attributes = append(attributes, "name")
	}
	if input.DisplayName != "" {
		attributes = append(attributes, "displayname")
	}
	if input.LandingURL != "" {
		attributes = append(attributes, "oauth2_rs_origin_landing")
	}
	if input.StrictRedirect != nil {
		attributes = append(attributes, "oauth2_strict_redirect_uri")
	}
	if input.AllowLocalhost != nil {
		attributes = append(attributes, "oauth2_allow_localhost_redirect")
	}
	if input.ConsentPrompt != nil {
		attributes = append(attributes, "oauth2_consent_prompt_enable")
	}
	if input.PreferShortUsername != nil {
		attributes = append(attributes, "oauth2_prefer_short_username")
	}
	if input.RefreshTokenExpiry != nil || input.ClearRefreshTokenExpiry {
		attributes = append(attributes, "oauth2_refresh_token_expiry")
	}
	return attributes
}

func DiffOAuth2ClientUpdate(current OAuth2Client, desired OAuth2ClientUpdateValues) (UpdateOAuth2ClientInput, error) {
	if current.ClientType != "public" && current.ClientType != "confidential" {
		return UpdateOAuth2ClientInput{}, errors.New("unsupported OAuth2 client type")
	}

	var input UpdateOAuth2ClientInput
	if desired.Name != "" && desired.Name != current.Name {
		input.Name = desired.Name
	}
	if desired.DisplayName != current.DisplayName {
		input.DisplayName = desired.DisplayName
	}
	if desired.LandingURL != current.LandingURL {
		input.LandingURL = desired.LandingURL
	}
	if desired.StrictRedirect != effectiveBool(current.StrictRedirect, true) {
		input.StrictRedirect = boolPointer(desired.StrictRedirect)
	}
	if desired.AllowLocalhost != effectiveBool(current.AllowLocalhost, false) {
		input.AllowLocalhost = boolPointer(desired.AllowLocalhost)
	}
	// Kanidm enables consent prompts by default and only allows toggling the attribute
	// on confidential (basic) resource servers.
	if current.ClientType == "confidential" && desired.ConsentPrompt != effectiveBool(current.ConsentPrompt, true) {
		input.ConsentPrompt = boolPointer(desired.ConsentPrompt)
	}
	if desired.PreferShortUsername != effectiveBool(current.PreferShortUsername, false) {
		input.PreferShortUsername = boolPointer(desired.PreferShortUsername)
	}
	if desired.RefreshTokenExpiry != nil {
		if current.RefreshTokenExpiry == nil || *desired.RefreshTokenExpiry != *current.RefreshTokenExpiry {
			value := *desired.RefreshTokenExpiry
			input.RefreshTokenExpiry = &value
		}
	} else if desired.ClearRefreshTokenExpiry && current.RefreshTokenExpiry != nil {
		input.ClearRefreshTokenExpiry = true
	}
	return input, nil
}

func effectiveBool(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}

func boolPointer(value bool) *bool { return &value }

func OAuth2ClientFromEntry(e Entry) (OAuth2Client, error) {
	var out OAuth2Client
	var err error
	fields := []struct {
		dest  *string
		names []string
	}{
		{&out.ID, []string{"uuid"}}, {&out.Name, []string{"name", "oauth2rsname", "oauth2_rs_name"}},
		{&out.DisplayName, []string{"displayname"}}, {&out.ClientID, []string{"oauth2clientid", "oauth2_client_id", "oauth2_rs_name", "oauth2rsname", "name"}},
		{&out.LandingURL, []string{"oauth2rsoriginlanding", "oauth2_rs_origin_landing"}},
	}
	for _, field := range fields {
		*field.dest, err = single(e.Attrs, field.names...)
		if err != nil {
			return out, err
		}
	}
	classes := attr(e.Attrs, "class")
	for _, class := range classes {
		switch class {
		case "oauth2_resource_server_basic":
			out.ClientType = "confidential"
		case "oauth2_resource_server_public":
			out.ClientType = "public"
		}
	}
	if out.ClientType == "" && len(attr(e.Attrs, "oauth2rsbasicsecret", "oauth2_rs_basic_secret")) > 0 {
		out.ClientType = "confidential"
	}
	out.Origins = append([]string(nil), attr(e.Attrs, "oauth2rsorigin", "oauth2_rs_origin")...)
	if out.DeviceFlow, err = boolAttr(e.Attrs, "oauth2deviceflowenable", "oauth2_device_flow_enable"); err != nil {
		return out, err
	}
	if out.StrictRedirect, err = boolAttr(e.Attrs, "oauth2strictredirecturi", "oauth2_strict_redirect_uri"); err != nil {
		return out, err
	}
	if out.AllowLocalhost, err = boolAttr(e.Attrs, "oauth2allowlocalhostredirect", "oauth2_allow_localhost_redirect"); err != nil {
		return out, err
	}
	if out.ConsentPrompt, err = boolAttr(e.Attrs, "oauth2consentpromptenable", "oauth2_consent_prompt_enable"); err != nil {
		return out, err
	}
	if out.PreferShortUsername, err = boolAttr(e.Attrs, "oauth2prefershortusername", "oauth2_prefer_short_username"); err != nil {
		return out, err
	}
	if out.RefreshTokenExpiry, err = uint32Attr(e.Attrs, "oauth2refreshtokenexpiry", "oauth2_refresh_token_expiry"); err != nil {
		return out, err
	}
	out.ScopeMaps = parseScopeMaps(attr(e.Attrs, "oauth2rsscopemap", "oauth2_rs_scope_map"))
	out.SupplementalScopeMaps = parseScopeMaps(attr(e.Attrs, "oauth2rssupscopemap", "oauth2_rs_sup_scope_map"))
	out.ClaimMaps = parseClaimMaps(attr(e.Attrs, "oauth2rsclaimmap", "oauth2_rs_claim_map"))
	out.Attrs = cloneAttrs(e.Attrs)
	return out, nil
}

func parseScopeMaps(values []string) []OAuth2ScopeMap {
	out := make([]OAuth2ScopeMap, 0, len(values))
	for _, value := range values {
		parts := strings.SplitN(value, ":", 2)
		if len(parts) != 2 {
			continue
		}
		scopes := strings.FieldsFunc(strings.TrimSpace(parts[1]), func(r rune) bool { return r == '{' || r == '}' || r == ',' || r == '"' || r == ' ' })
		out = append(out, OAuth2ScopeMap{GroupID: strings.TrimSpace(parts[0]), Scopes: scopes})
	}
	return out
}

var claimProto = regexp.MustCompile(`^([^:]+):\s+([^ ]+)\s+"(.*)"$`)

func parseClaimMaps(values []string) []OAuth2ClaimMap {
	out := make([]OAuth2ClaimMap, 0, len(values))
	for _, value := range values {
		match := claimProto.FindStringSubmatch(value)
		if len(match) != 4 {
			continue
		}
		out = append(out, OAuth2ClaimMap{Claim: match[1], GroupID: match[2], Join: "server-defined", Values: []string{strings.Trim(match[3], `"`)}})
	}
	return out
}

func ResolveOAuth2Groups(client *OAuth2Client, groups []Group) {
	names := make(map[string]string, len(groups))
	for _, group := range groups {
		names[group.ID] = group.Name
	}
	for i := range client.ScopeMaps {
		client.ScopeMaps[i].GroupName = names[client.ScopeMaps[i].GroupID]
	}
	for i := range client.SupplementalScopeMaps {
		client.SupplementalScopeMaps[i].GroupName = names[client.SupplementalScopeMaps[i].GroupID]
	}
	for i := range client.ClaimMaps {
		client.ClaimMaps[i].GroupName = names[client.ClaimMaps[i].GroupID]
	}
}

func ValidateHTTPURL(raw string, allowLocalhostHTTP bool) error {
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("enter an absolute URL without credentials or a fragment")
	}
	if u.Scheme != "https" && !(allowLocalhostHTTP && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return errors.New("URL must use HTTPS (HTTP is allowed only for loopback redirects)")
	}
	return nil
}

func ParseUniqueWords(raw string) ([]string, error) {
	seen := map[string]bool{}
	values := []string{}
	for _, value := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' ' }) {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if len(value) > 128 || strings.ContainsAny(value, "\x00\r\n") {
			return nil, errors.New("values must be short opaque strings without control characters")
		}
		if seen[value] {
			return nil, fmt.Errorf("duplicate value %q", value)
		}
		seen[value] = true
		values = append(values, value)
	}
	if len(values) == 0 {
		return nil, errors.New("at least one value is required")
	}
	sort.Strings(values)
	return values, nil
}

var claimName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`)

func ValidClaimName(value string) bool { return claimName.MatchString(value) }

func FilterOAuth2Clients(items []OAuth2Client, query, sortBy string) []OAuth2Client {
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]OAuth2Client, 0, len(items))
	for _, item := range items {
		if q == "" || strings.Contains(strings.ToLower(item.Name+" "+item.DisplayName+" "+item.ClientID), q) {
			out = append(out, item)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if sortBy == "displayname" {
			return strings.ToLower(out[i].DisplayName) < strings.ToLower(out[j].DisplayName)
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}
