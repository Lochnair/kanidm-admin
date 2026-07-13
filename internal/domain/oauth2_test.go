package domain

import "testing"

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
