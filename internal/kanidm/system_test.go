package kanidm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSystemDomainClientMethods(t *testing.T) {
	type call struct {
		method      string
		path        string
		contentType string
		body        string
	}
	var calls []call

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		calls = append(calls, call{
			method:      r.Method,
			path:        r.URL.Path,
			contentType: r.Header.Get("Content-Type"),
			body:        string(raw),
		})
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/domain":
			io.WriteString(w, `{"attrs":{"uuid":["u-1"],"domain_name":["idm.example.test"],"domain_display_name":["Example"],"version":["10"],"domain_allow_account_recovery":["true"]}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/system/_attr/badlist_password":
			io.WriteString(w, `["zebra","alpha"]`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/system/_attr/denied_name":
			io.WriteString(w, `["root","admin"]`)
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Feature":
			io.WriteString(w, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"resources":[{"id":"f-2","name":"beta_feat","description":"Beta","enabled":false},{"id":"f-1","name":"alpha_feat","description":"Alpha","enabled":true}]}`)
		default:
			io.WriteString(w, "null")
		}
	}))
	defer srv.Close()

	client, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	info, err := client.GetDomain(ctx, "tok")
	if err != nil || info == nil || info.Name != "idm.example.test" || info.DisplayName != "Example" {
		t.Fatalf("GetDomain = %+v, %v", info, err)
	}

	if err := client.SetDomainDisplayName(ctx, "tok", "New Display"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDomainLDAPBaseDN(ctx, "tok", "dc=example,dc=com"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDomainLDAPMaxQueryableAttrs(ctx, "tok", 24); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDomainLDAPAllowUnixPWBind(ctx, "tok", false); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDomainAllowAccountRecovery(ctx, "tok", true); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDomainAllowEasterEggs(ctx, "tok", true); err != nil {
		t.Fatal(err)
	}
	if err := client.RevokeDomainKey(ctx, "tok", "key-123"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDomainImage(ctx, "tok", "logo.png", "image/png", []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteDomainImage(ctx, "tok"); err != nil {
		t.Fatal(err)
	}

	badlist, err := client.GetPasswordBadlist(ctx, "tok")
	if err != nil || len(badlist) != 2 || badlist[0] != "alpha" || badlist[1] != "zebra" {
		t.Fatalf("GetPasswordBadlist = %+v, %v", badlist, err)
	}
	if err := client.AppendPasswordBadlist(ctx, "tok", []string{"p1", "p2"}); err != nil {
		t.Fatal(err)
	}

	denied, err := client.GetDeniedNames(ctx, "tok")
	if err != nil || len(denied) != 2 || denied[0] != "admin" || denied[1] != "root" {
		t.Fatalf("GetDeniedNames = %+v, %v", denied, err)
	}
	if err := client.AppendDeniedNames(ctx, "tok", []string{"foo"}); err != nil {
		t.Fatal(err)
	}
	if err := client.RemoveDeniedNames(ctx, "tok", []string{"bar"}); err != nil {
		t.Fatal(err)
	}

	features, err := client.ListFeatures(ctx, "tok")
	if err != nil || len(features) != 2 || features[0].Name != "alpha_feat" || !features[0].Enabled || features[1].Name != "beta_feat" || features[1].Enabled {
		t.Fatalf("ListFeatures = %+v, %v", features, err)
	}
	if err := client.SetFeatureEnabled(ctx, "tok", "beta_feat", true); err != nil {
		t.Fatal(err)
	}
	if err := client.SetFeatureEnabled(ctx, "tok", "alpha_feat", false); err != nil {
		t.Fatal(err)
	}

	expected := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/domain", ""},
		{http.MethodPut, "/v1/domain/_attr/domain_display_name", `["New Display"]`},
		{http.MethodPut, "/v1/domain/_attr/domain_ldap_basedn", `["dc=example,dc=com"]`},
		{http.MethodPut, "/v1/domain/_attr/ldap_max_queryable_attrs", `["24"]`},
		{http.MethodPut, "/v1/domain/_attr/ldap_allow_unix_pw_bind", `["false"]`},
		{http.MethodPut, "/v1/domain/_attr/domain_allow_account_recovery", `["true"]`},
		{http.MethodPut, "/v1/domain/_attr/domain_allow_easter_eggs", `["true"]`},
		{http.MethodPut, "/v1/domain/_attr/key_action_revoke", `["key-123"]`},
		{http.MethodPost, "/v1/domain/_image", "MULTIPART"},
		{http.MethodDelete, "/v1/domain/_image", ""},
		{http.MethodGet, "/v1/system/_attr/badlist_password", ""},
		{http.MethodPost, "/v1/system/_attr/badlist_password", `["p1","p2"]`},
		{http.MethodGet, "/v1/system/_attr/denied_name", ""},
		{http.MethodPost, "/v1/system/_attr/denied_name", `["foo"]`},
		{http.MethodDelete, "/v1/system/_attr/denied_name", `["bar"]`},
		{http.MethodGet, "/scim/v1/Feature", ""},
		{http.MethodPost, "/scim/v1/Feature/beta_feat/_enable", "true"},
		{http.MethodPost, "/scim/v1/Feature/alpha_feat/_enable", "false"},
	}

	if len(calls) != len(expected) {
		t.Fatalf("got %d calls, want %d", len(calls), len(expected))
	}
	for i, want := range expected {
		got := calls[i]
		if got.method != want.method || got.path != want.path {
			t.Fatalf("call %d: got %s %s, want %s %s", i, got.method, got.path, want.method, want.path)
		}
		if want.body == "MULTIPART" {
			if !strings.HasPrefix(got.contentType, "multipart/form-data;") || !strings.Contains(got.body, "Content-Type: image/png") {
				t.Fatalf("call %d: expected multipart image/png, got ct=%q body=%q", i, got.contentType, got.body)
			}
			continue
		}
		if got.body != want.body {
			t.Fatalf("call %d (%s %s): body = %q, want %q", i, got.method, got.path, got.body, want.body)
		}
	}
}

func TestGetDomainArrayResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]map[string]any{
			{"attrs": map[string][]string{"uuid": {"u-arr"}, "domain_name": {"array.example.test"}}},
		})
	}))
	defer srv.Close()

	client, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	info, err := client.GetDomain(context.Background(), "tok")
	if err != nil || info == nil || info.Name != "array.example.test" {
		t.Fatalf("GetDomain(array) = %+v, %v", info, err)
	}
}
