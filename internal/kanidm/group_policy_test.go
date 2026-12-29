package kanidm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestGroupPolicyBulkMembersAndUnixResetClient(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "null")
	}))
	defer srv.Close()

	client, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	steps := []struct {
		name string
		fn   func() error
		want string
	}{
		{"Enable", func() error { return client.EnableGroupAccountPolicy(ctx, "tok", "devs") }, `POST /v1/group/devs/_attr/class ["account_policy"]`},
		{"CredMin", func() error { return client.SetGroupCredentialTypeMinimum(ctx, "tok", "devs", "passkey") }, `PUT /v1/group/devs/_attr/credential_type_minimum ["passkey"]`},
		{"ResetCredMin", func() error { return client.ResetGroupCredentialTypeMinimum(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/credential_type_minimum []`},
		{"SetPassMin", func() error { return client.SetGroupPasswordMinimumLength(ctx, "tok", "devs", 16) }, `PUT /v1/group/devs/_attr/auth_password_minimum_length ["16"]`},
		{"ResetPassMin", func() error { return client.ResetGroupPasswordMinimumLength(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/auth_password_minimum_length []`},
		{"SetAuthExp", func() error { return client.SetGroupAuthExpiry(ctx, "tok", "devs", 3600) }, `PUT /v1/group/devs/_attr/authsession_expiry ["3600"]`},
		{"ResetAuthExp", func() error { return client.ResetGroupAuthExpiry(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/authsession_expiry []`},
		{"SetPrivExp", func() error { return client.SetGroupPrivilegeExpiry(ctx, "tok", "devs", 600) }, `PUT /v1/group/devs/_attr/privilege_expiry ["600"]`},
		{"ResetPrivExp", func() error { return client.ResetGroupPrivilegeExpiry(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/privilege_expiry []`},
		{"SetWebAuthnCA", func() error { return client.SetGroupWebAuthnAttestationCAList(ctx, "tok", "devs", `{"cas":{}}`) }, `PUT /v1/group/devs/_attr/webauthn_attestation_ca_list ["{\"cas\":{}}"]`},
		{"ResetWebAuthnCA", func() error { return client.ResetGroupWebAuthnAttestationCAList(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/webauthn_attestation_ca_list []`},
		{"SetMaxResults", func() error { return client.SetGroupLimitSearchMaxResults(ctx, "tok", "devs", 200) }, `PUT /v1/group/devs/_attr/limit_search_max_results ["200"]`},
		{"ResetMaxResults", func() error { return client.ResetGroupLimitSearchMaxResults(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/limit_search_max_results []`},
		{"SetMaxFilterTest", func() error { return client.SetGroupLimitSearchMaxFilterTest(ctx, "tok", "devs", 300) }, `PUT /v1/group/devs/_attr/limit_search_max_filter_test ["300"]`},
		{"ResetMaxFilterTest", func() error { return client.ResetGroupLimitSearchMaxFilterTest(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/limit_search_max_filter_test []`},
		{"SetFallback", func() error { return client.SetGroupAllowPrimaryCredFallback(ctx, "tok", "devs", true) }, `PUT /v1/group/devs/_attr/allow_primary_cred_fallback ["true"]`},
		{"ResetFallback", func() error { return client.ResetGroupAllowPrimaryCredFallback(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/allow_primary_cred_fallback []`},
		{"SetMembers", func() error { return client.SetGroupMembers(ctx, "tok", "devs", []string{"alice", "bob"}) }, `PUT /v1/group/devs/_attr/member ["alice","bob"]`},
		{"PurgeMembers", func() error { return client.PurgeGroupMembers(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/member []`},
		{"ResetGID", func() error { return client.ResetGroupUnixGID(ctx, "tok", "devs") }, `DELETE /v1/group/devs/_attr/gidnumber []`},
	}

	for _, step := range steps {
		if err := step.fn(); err != nil {
			t.Fatalf("%s failed: %v", step.name, err)
		}
	}

	mu.Lock()
	joined := strings.Join(calls, "\n")
	mu.Unlock()
	for _, step := range steps {
		if !strings.Contains(joined, step.want) {
			t.Fatalf("%s: missing %q in:\n%s", step.name, step.want, joined)
		}
	}
}
