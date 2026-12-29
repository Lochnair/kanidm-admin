package domain

import (
	"reflect"
	"testing"
)

func TestOAuth2ClientFromEntryRejectsMultipleScalarValues(t *testing.T) {
	entry := Entry{Attrs: map[string][]string{
		"uuid": {"id"}, "name": {"client"}, "displayname": {"Client"},
		"class": {"oauth2_resource_server_public"}, "oauth2clientid": {"client-id"},
		"oauth2rsoriginlanding": {"https://app.example/"}, "oauth2deviceflowenable": {"true"},
	}}
	client, err := OAuth2ClientFromEntry(entry)
	if err != nil || client.ClientType != "public" || client.DeviceFlow == nil || !*client.DeviceFlow {
		t.Fatalf("conversion: %#v %v", client, err)
	}
	entry.Attrs["displayname"] = []string{"one", "two"}
	if _, err := OAuth2ClientFromEntry(entry); err == nil {
		t.Fatal("accepted multi-valued displayname")
	}
}

func TestOAuth2ClientFromEntryUsesRSNameAsClientID(t *testing.T) {
	entry := Entry{Attrs: map[string][]string{
		"uuid":                     {"id"},
		"oauth2_rs_name":           {"gitea"},
		"displayname":              {"Gitea"},
		"class":                    {"oauth2_resource_server_basic"},
		"oauth2_rs_origin_landing": {"https://git.example/"},
	}}
	client, err := OAuth2ClientFromEntry(entry)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.Name != "gitea" || client.ClientID != "gitea" {
		t.Fatalf("expected Name and ClientID to be gitea, got Name=%q ClientID=%q", client.Name, client.ClientID)
	}

	nameOnly := Entry{Attrs: map[string][]string{
		"uuid":        {"id"},
		"name":        {"horizon"},
		"displayname": {"Horizon"},
		"class":       {"oauth2_resource_server_basic"},
	}}
	client, err = OAuth2ClientFromEntry(nameOnly)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.ClientID != "horizon" {
		t.Fatalf("expected ClientID to fall back to name, got %q", client.ClientID)
	}
}

func TestValidateHTTPURL(t *testing.T) {
	if err := ValidateHTTPURL("https://app.example/callback", false); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"javascript:alert(1)", "http://app.example/callback", "https://user:pass@app.example/"} {
		if ValidateHTTPURL(raw, false) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if ValidateHTTPURL("http://localhost/callback", true) != nil {
		t.Fatal("localhost HTTP rejected")
	}
}

func TestParseUniqueWordsRejectsDuplicates(t *testing.T) {
	if _, err := ParseUniqueWords("openid openid"); err == nil {
		t.Fatal("accepted duplicate scopes")
	}
}

func TestDiffOAuth2ClientUpdateUsesEffectiveBooleanDefaults(t *testing.T) {
	current := OAuth2Client{
		ClientType:  "public",
		DisplayName: "App",
		LandingURL:  "https://app.example/",
	}
	desired := OAuth2ClientUpdateValues{
		DisplayName:    current.DisplayName,
		LandingURL:     current.LandingURL,
		StrictRedirect: true,
	}
	input, err := DiffOAuth2ClientUpdate(current, desired)
	if err != nil {
		t.Fatal(err)
	}
	if attributes := input.AttributeNames(); len(attributes) != 0 {
		t.Fatalf("nil values matching form defaults changed attributes: %v", attributes)
	}

	desired.StrictRedirect = false
	input, err = DiffOAuth2ClientUpdate(current, desired)
	if err != nil {
		t.Fatal(err)
	}
	if input.StrictRedirect == nil || *input.StrictRedirect || !reflect.DeepEqual(input.AttributeNames(), []string{"oauth2_strict_redirect_uri"}) {
		t.Fatalf("strict-redirect fallback change: %#v, attributes %v", input, input.AttributeNames())
	}
}

func TestDiffOAuth2ClientUpdateIsTypeAwareAndMinimal(t *testing.T) {
	currentExpiry := uint32(3600)
	unchangedExpiry := uint32(3600)
	current := OAuth2Client{
		ClientType:         "public",
		DisplayName:        "App",
		LandingURL:         "https://app.example/",
		RefreshTokenExpiry: &currentExpiry,
	}
	desired := OAuth2ClientUpdateValues{
		DisplayName:         "Changed",
		LandingURL:          current.LandingURL,
		StrictRedirect:      true,
		ConsentPrompt:       true,
		PreferShortUsername: true,
		RefreshTokenExpiry:  &unchangedExpiry,
	}
	input, err := DiffOAuth2ClientUpdate(current, desired)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"displayname", "oauth2_prefer_short_username"}
	if !reflect.DeepEqual(input.AttributeNames(), want) {
		t.Fatalf("attributes %v, want %v", input.AttributeNames(), want)
	}
	if input.ConsentPrompt != nil || input.RefreshTokenExpiry != nil {
		t.Fatalf("public consent or unchanged expiry included: %#v", input)
	}

	current.ClientType = "confidential"
	current.DisplayName = desired.DisplayName
	desired.PreferShortUsername = false
	desired.ConsentPrompt = true
	input, err = DiffOAuth2ClientUpdate(current, desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(input.AttributeNames()) != 0 {
		t.Fatalf("nil confidential consent prompt with desired=true should be a no-op, got %#v", input)
	}

	desired.ConsentPrompt = false
	input, err = DiffOAuth2ClientUpdate(current, desired)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(input.AttributeNames(), []string{"oauth2_consent_prompt_enable"}) || input.ConsentPrompt == nil || *input.ConsentPrompt {
		t.Fatalf("confidential consent disable change: %#v", input)
	}

	desired.ConsentPrompt = true
	desired.Name = "renamed-client"
	desired.RefreshTokenExpiry = nil
	desired.ClearRefreshTokenExpiry = true
	input, err = DiffOAuth2ClientUpdate(current, desired)
	if err != nil {
		t.Fatal(err)
	}
	wantRenameClear := []string{"name", "oauth2_refresh_token_expiry"}
	if !reflect.DeepEqual(input.AttributeNames(), wantRenameClear) || input.Name != "renamed-client" || !input.ClearRefreshTokenExpiry {
		t.Fatalf("rename+clear expiry diff: %#v", input)
	}
}

func TestDiffOAuth2ClientUpdateRejectsUnsupportedType(t *testing.T) {
	_, err := DiffOAuth2ClientUpdate(OAuth2Client{}, OAuth2ClientUpdateValues{})
	if err == nil {
		t.Fatal("accepted an OAuth2 client with no supported type")
	}
}
