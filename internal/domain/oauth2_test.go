package domain

import (
	"bytes"
	"reflect"
	"testing"
	"time"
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

func TestOAuth2ClientFromEntryParsesSecurityCryptoKeysAndImage(t *testing.T) {
	entry := Entry{Attrs: map[string][]string{
		"uuid":                                      {"id"},
		"name":                                      {"demo"},
		"displayname":                               {"Demo"},
		"class":                                     {"oauth2_resource_server_basic"},
		"oauth2_rs_origin_landing":                  {"https://demo.example/"},
		"oauth2_allow_insecure_client_disable_pkce": {"true"},
		"oauth2_jwt_legacy_crypto_enable":           {"true"},
		"image":                                     {"demo.png"},
		"key_internal_data": {
			"8ba2fba530a3: valid jws_es256 0",
			"56f8e5344e08: retained jws_es256 1745462028",
		},
	}}
	client, err := OAuth2ClientFromEntry(entry)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.PKCEEnabled() {
		t.Fatal("expected PKCE disabled when oauth2_allow_insecure_client_disable_pkce=true")
	}
	if !client.LegacyCryptoEnabled() {
		t.Fatal("expected legacy crypto enabled")
	}
	if !client.HasImage {
		t.Fatal("expected HasImage=true")
	}
	if len(client.CryptoKeys) != 2 {
		t.Fatalf("expected 2 crypto keys, got %#v", client.CryptoKeys)
	}
	if client.CryptoKeys[0].ID != "56f8e5344e08" || client.CryptoKeys[0].Status != "retained" || client.CryptoKeys[0].Algorithm != "jws_es256" || client.CryptoKeys[0].ValidFrom != "1745462028" {
		t.Fatalf("unexpected first key: %#v", client.CryptoKeys[0])
	}
	if client.CryptoKeys[1].ID != "8ba2fba530a3" || client.CryptoKeys[1].Status != "valid" {
		t.Fatalf("unexpected second key: %#v", client.CryptoKeys[1])
	}

	defaults, err := OAuth2ClientFromEntry(Entry{Attrs: map[string][]string{
		"uuid": {"id2"}, "name": {"def"}, "displayname": {"Def"}, "class": {"oauth2_resource_server_public"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !defaults.PKCEEnabled() || defaults.LegacyCryptoEnabled() || defaults.HasImage {
		t.Fatalf("unexpected defaults: pkce=%v legacy=%v image=%v", defaults.PKCEEnabled(), defaults.LegacyCryptoEnabled(), defaults.HasImage)
	}
}

func TestParseKeyRotateAtAndValidCryptoKeyID(t *testing.T) {
	fixedNow := time.Date(2026, 6, 5, 11, 22, 2, 0, time.UTC)
	got, err := ParseKeyRotateAt("now", fixedNow)
	if err != nil || got != "2026-06-05T11:22:02Z" {
		t.Fatalf("now -> %q %v", got, err)
	}
	got, err = ParseKeyRotateAt("", fixedNow)
	if err != nil || got != "2026-06-05T11:22:02Z" {
		t.Fatalf("empty -> %q %v", got, err)
	}
	got, err = ParseKeyRotateAt("2026-06-05T21:22:02+10:00", fixedNow)
	if err != nil || got != "2026-06-05T11:22:02Z" {
		t.Fatalf("rfc3339 -> %q %v", got, err)
	}
	if _, err := ParseKeyRotateAt("tomorrow", fixedNow); err == nil {
		t.Fatal("accepted invalid rotate_at")
	}
	if !ValidCryptoKeyID("56f8e5344e08") || !ValidCryptoKeyID("key_1-abc") {
		t.Fatal("rejected valid key ID")
	}
	for _, bad := range []string{"", "has space", "bad/slash", "bad:colon"} {
		if ValidCryptoKeyID(bad) {
			t.Fatalf("accepted invalid key ID %q", bad)
		}
	}
}

func TestValidateOAuth2Image(t *testing.T) {
	cases := []struct {
		name     string
		filename string
		data     []byte
		wantType string
		wantName string
	}{
		{"png", "../logo.png", append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, make([]byte, 16)...), "image/png", "logo.png"},
		{"jpeg", "photo.jpg", []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}, "image/jpeg", "photo.jpg"},
		{"gif", "anim.gif", []byte("GIF89a\x01\x00\x01\x00"), "image/gif", "anim.gif"},
		{"webp", "icon.webp", []byte("RIFF\x10\x00\x00\x00WEBPVP8 "), "image/webp", "icon.webp"},
		{"svg", "", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>`), "image/svg+xml", "icon.svg"},
		{"xml-svg", "my icon!.svg", []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>`), "image/svg+xml", "my_icon_.svg"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotName, gotType, err := ValidateOAuth2Image(tc.filename, tc.data)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotType != tc.wantType || gotName != tc.wantName {
				t.Fatalf("got (%q, %q), want (%q, %q)", gotName, gotType, tc.wantName, tc.wantType)
			}
		})
	}
	if _, _, err := ValidateOAuth2Image("empty.png", nil); err == nil {
		t.Fatal("accepted empty image")
	}
	oversized := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0}, MaxOAuth2ImageBytes)...)
	if _, _, err := ValidateOAuth2Image("big.png", oversized); err == nil {
		t.Fatal("accepted oversized image")
	}
	if _, _, err := ValidateOAuth2Image("fake.png", []byte("not an image at all")); err == nil {
		t.Fatal("accepted non-image payload")
	}
}
