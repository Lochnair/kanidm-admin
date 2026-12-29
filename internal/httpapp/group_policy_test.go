package httpapp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
)

func TestGroupPolicyAndBulkMembershipMutationsRequireCSRF(t *testing.T) {
	assertMutationsRequireCSRF(t,
		"/groups/devs/members/set",
		"/groups/devs/members/purge",
		"/groups/devs/unix/reset-gid",
		"/groups/devs/account-policy/enable",
		"/groups/devs/account-policy/update",
		"/groups/devs/account-policy/reset",
	)
}

func TestGroupBulkMembershipAndUnixResetGID(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/group/devs":
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":      {"g-devs"},
				"name":      {"devs"},
				"member":    {"alice"},
				"gidnumber": {"10042"},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person":
			io.WriteString(w, "[]")
		default:
			io.WriteString(w, "null")
		}
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")

	// Group detail renders bulk membership, unix reset GID, and disabled account policy.
	resp, err := client.Get(p.server.URL + "/groups/devs")
	if err != nil {
		t.Fatalf("GET /groups/devs: %v", err)
	}
	pageBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	page := string(pageBytes)
	for _, want := range []string{"/groups/devs/members/set", "/groups/devs/members/purge", "/groups/devs/unix/reset-gid", "/groups/devs/account-policy/enable"} {
		if !strings.Contains(page, want) {
			t.Fatalf("group detail missing %q", want)
		}
	}

	// Empty set-members fails validation.
	resp = postForm(t, client, p.server.URL+"/groups/devs/members/set", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "members": {"   "}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty set-members status = %d", resp.StatusCode)
	}

	// Valid set-members replaces exact member list.
	resp = postForm(t, client, p.server.URL+"/groups/devs/members/set", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "members": {"alice\nbob, alice"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups/devs?flash=Group+members+updated" {
		t.Fatalf("set-members response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Purge members requires recent auth and confirmation.
	resp = postForm(t, client, p.server.URL+"/groups/devs/members/purge", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"devs"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("expected reauth for purge-members, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	p.store.MarkRecentAuth(item.ID)
	resp = postForm(t, client, p.server.URL+"/groups/devs/members/purge", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong confirmation purge-members status = %d", resp.StatusCode)
	}
	resp = postForm(t, client, p.server.URL+"/groups/devs/members/purge", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"devs"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups/devs?flash=Group+members+purged" {
		t.Fatalf("purge-members response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Unix GID reset.
	resp = postForm(t, client, p.server.URL+"/groups/devs/unix/reset-gid", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups/devs?flash=Group+GID+reset+to+default" {
		t.Fatalf("reset-gid response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	mu.Lock()
	joined := strings.Join(calls, "\n")
	mu.Unlock()
	for _, want := range []string{
		`PUT /v1/group/devs/_attr/member ["alice","bob"]`,
		`DELETE /v1/group/devs/_attr/member []`,
		`DELETE /v1/group/devs/_attr/gidnumber []`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestGroupAccountPolicyFlow(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	policyEnabled := false
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		enabled := policyEnabled
		if r.Method == http.MethodPost && r.URL.Path == "/v1/group/devs/_attr/class" {
			policyEnabled = true
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/group/devs":
			attrs := map[string][]string{
				"uuid":  {"g-devs"},
				"name":  {"devs"},
				"class": {"object", "group"},
			}
			if enabled {
				attrs["class"] = []string{"object", "group", "account_policy"}
				attrs["credential_type_minimum"] = []string{"mfa"}
				attrs["auth_password_minimum_length"] = []string{"12"}
				attrs["authsession_expiry"] = []string{"3600"}
				attrs["privilege_expiry"] = []string{"600"}
				attrs["webauthn_attestation_ca_list"] = []string{"YubiKey 5 Series", "SoloKey 2"}
				attrs["limit_search_max_results"] = []string{"100"}
				attrs["limit_search_max_filter_test"] = []string{"150"}
				attrs["allow_primary_cred_fallback"] = []string{"false"}
			}
			json.NewEncoder(w).Encode(map[string]any{"attrs": attrs})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person":
			io.WriteString(w, "[]")
		default:
			io.WriteString(w, "null")
		}
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")

	// Enable requires recent auth.
	resp := postForm(t, client, p.server.URL+"/groups/devs/account-policy/enable", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("expected reauth for enable, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	p.store.MarkRecentAuth(item.ID)

	// Update before enable returns 400.
	resp = postForm(t, client, p.server.URL+"/groups/devs/account-policy/update", p.cfg.Origin(), url.Values{
		"csrf":                    {item.CSRF},
		"credential_type_minimum": {"passkey"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 before enable, got %d", resp.StatusCode)
	}

	// Enable succeeds.
	resp = postForm(t, client, p.server.URL+"/groups/devs/account-policy/enable", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups/devs?flash=Account+policy+enabled" {
		t.Fatalf("enable response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Group detail now shows enabled policy state and reset controls.
	resp, err := client.Get(p.server.URL + "/groups/devs")
	if err != nil {
		t.Fatalf("GET /groups/devs: %v", err)
	}
	pageBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	page := string(pageBytes)
	for _, want := range []string{"/groups/devs/account-policy/update", "/groups/devs/account-policy/reset", "12 characters", "3600 s", "Disallowed (false)", "YubiKey 5 Series", "SoloKey 2", "Reset credential minimum", "Reset WebAuthn CA list", "Reset primary cred fallback"} {
		if !strings.Contains(page, want) {
			t.Fatalf("enabled policy page missing %q", want)
		}
	}
	if !strings.Contains(page, `name="webauthn_attestation_ca_list" rows="3" placeholder='{"cas": {...}}'></textarea>`) {
		t.Fatalf("expected empty webauthn_attestation_ca_list textarea")
	}

	// Invalid credential type minimum fails validation.
	resp = postForm(t, client, p.server.URL+"/groups/devs/account-policy/update", p.cfg.Origin(), url.Values{
		"csrf":                    {item.CSRF},
		"credential_type_minimum": {"bogus"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid credential_type_minimum status = %d", resp.StatusCode)
	}

	// Update other fields with blank webauthn_attestation_ca_list (must leave CA list untouched) and numeric 0.
	resp = postForm(t, client, p.server.URL+"/groups/devs/account-policy/update", p.cfg.Origin(), url.Values{
		"csrf":                         {item.CSRF},
		"credential_type_minimum":      {"attested_passkey"},
		"password_minimum_length":      {"20"},
		"auth_expiry":                  {"7200"},
		"privilege_expiry":             {"1200"},
		"webauthn_attestation_ca_list": {""},
		"limit_search_max_results":     {"0"},
		"limit_search_max_filter_test": {"750"},
		"allow_primary_cred_fallback":  {"true"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups/devs?flash=Account+policy+updated" {
		t.Fatalf("update response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	mu.Lock()
	afterUpdate := strings.Join(calls, "\n")
	mu.Unlock()
	if strings.Contains(afterUpdate, "/_attr/webauthn_attestation_ca_list") {
		t.Fatalf("blank webauthn_attestation_ca_list should not touch CA list, got:\n%s", afterUpdate)
	}

	// Explicit resets for all 8 resettable fields.
	for _, field := range []string{
		"credential_type_minimum",
		"password_minimum_length",
		"auth_expiry",
		"privilege_expiry",
		"webauthn_attestation_ca_list",
		"limit_search_max_results",
		"limit_search_max_filter_test",
		"allow_primary_cred_fallback",
	} {
		resp = postForm(t, client, p.server.URL+"/groups/devs/account-policy/reset", p.cfg.Origin(), url.Values{
			"csrf":  {item.CSRF},
			"field": {field},
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups/devs?flash=Account+policy+attribute+reset" {
			t.Fatalf("reset %s response %d %q", field, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// Unknown reset field returns 400.
	resp = postForm(t, client, p.server.URL+"/groups/devs/account-policy/reset", p.cfg.Origin(), url.Values{
		"csrf":  {item.CSRF},
		"field": {"unknown"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown reset field status = %d", resp.StatusCode)
	}

	mu.Lock()
	joined := strings.Join(calls, "\n")
	mu.Unlock()
	for _, want := range []string{
		`POST /v1/group/devs/_attr/class ["account_policy"]`,
		`PUT /v1/group/devs/_attr/credential_type_minimum ["attested_passkey"]`,
		`PUT /v1/group/devs/_attr/auth_password_minimum_length ["20"]`,
		`PUT /v1/group/devs/_attr/authsession_expiry ["7200"]`,
		`PUT /v1/group/devs/_attr/privilege_expiry ["1200"]`,
		`DELETE /v1/group/devs/_attr/webauthn_attestation_ca_list []`,
		`PUT /v1/group/devs/_attr/limit_search_max_results ["0"]`,
		`PUT /v1/group/devs/_attr/limit_search_max_filter_test ["750"]`,
		`PUT /v1/group/devs/_attr/allow_primary_cred_fallback ["true"]`,
		`DELETE /v1/group/devs/_attr/credential_type_minimum []`,
		`DELETE /v1/group/devs/_attr/auth_password_minimum_length []`,
		`DELETE /v1/group/devs/_attr/authsession_expiry []`,
		`DELETE /v1/group/devs/_attr/privilege_expiry []`,
		`DELETE /v1/group/devs/_attr/limit_search_max_results []`,
		`DELETE /v1/group/devs/_attr/limit_search_max_filter_test []`,
		`DELETE /v1/group/devs/_attr/allow_primary_cred_fallback []`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestGroupAccountPolicyPartialUpdateFailure(t *testing.T) {
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/group/devs":
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":                         {"g-devs"},
				"name":                         {"devs"},
				"class":                        {"object", "group", "account_policy"},
				"credential_type_minimum":      {"mfa"},
				"auth_password_minimum_length": {"12"},
			}})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/group/devs/_attr/credential_type_minimum":
			io.WriteString(w, "null")
		case r.Method == http.MethodPut && r.URL.Path == "/v1/group/devs/_attr/auth_password_minimum_length":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"accessdenied":null}`)
		default:
			io.WriteString(w, "null")
		}
	}))
	defer ks.Close()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)

	resp := postForm(t, client, p.server.URL+"/groups/devs/account-policy/update", p.cfg.Origin(), url.Values{
		"csrf":                    {item.CSRF},
		"credential_type_minimum": {"passkey"},
		"password_minimum_length": {"20"},
	})
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
	body := string(bodyBytes)
	if !strings.Contains(body, "Partial update: applied credential_type_minimum before auth_password_minimum_length failed.") {
		t.Fatalf("expected partial update details in error page, got:\n%s", body)
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	for _, want := range []string{`"applied_attributes":"credential_type_minimum"`, `"failed_attribute":"auth_password_minimum_length"`} {
		if !strings.Contains(auditText, want) {
			t.Fatalf("audit log missing %q:\n%s", want, auditText)
		}
	}
}

func TestGroupAccountPolicyAuditFailureAfterAllWritesSucceed(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/group/devs":
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":                         {"g-devs"},
				"name":                         {"devs"},
				"class":                        {"object", "group", "account_policy"},
				"credential_type_minimum":      {"mfa"},
				"auth_password_minimum_length": {"12"},
			}})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/group/devs/_attr/auth_password_minimum_length":
			// Break the audit path after Check() passed and all policy writes succeed.
			_ = os.Remove(auditPath)
			_ = os.Mkdir(auditPath, 0o700)
			io.WriteString(w, "null")
		default:
			io.WriteString(w, "null")
		}
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)

	resp := postForm(t, client, p.server.URL+"/groups/devs/account-policy/update", p.cfg.Origin(), url.Values{
		"csrf":                    {item.CSRF},
		"credential_type_minimum": {"passkey"},
		"password_minimum_length": {"20"},
	})
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", resp.StatusCode)
	}
	body := string(bodyBytes)
	want := "All policy changes were applied (credential_type_minimum, auth_password_minimum_length), but audit recording failed."
	if !strings.Contains(body, want) {
		t.Fatalf("expected %q in error page, got:\n%s", want, body)
	}
	if strings.Contains(body, "Partial update:") {
		t.Fatalf("did not expect Partial update message when all writes succeeded, got:\n%s", body)
	}
}
