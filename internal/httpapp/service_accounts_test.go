package httpapp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
)

func TestServiceAccountTokenSecretIsProtectedAndDefaultsReadOnly(t *testing.T) {
	ks := featureFakeKanidm(t)
	defer ks.Close()
	auditPath := t.TempDir() + "/audit.jsonl"
	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	values := url.Values{"label": {"backup"}, "no_expiry": {"on"}}
	resp := postForm(t, client, p.server.URL+"/service-accounts/svc/api-tokens", p.cfg.Origin(), values)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF accepted: %d", resp.StatusCode)
	}
	values.Set("csrf", item.CSRF)
	resp = postForm(t, client, p.server.URL+"/service-accounts/svc/api-tokens", p.cfg.Origin(), values)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "api-token-secret-value") {
		t.Fatalf("response: %d %s", resp.StatusCode, body)
	}
	data, _ := os.ReadFile(auditPath)
	if strings.Contains(string(data), "api-token-secret-value") || strings.Contains(p.logs.String(), "api-token-secret-value") {
		t.Fatal("API token leaked")
	}
	if !strings.Contains(string(data), `"access":"read-only"`) {
		t.Fatalf("read-only default not audited: %s", data)
	}
}
func TestServiceAccountMutationsRequireCSRF(t *testing.T) {
	assertMutationsRequireCSRF(t,
		"/service-accounts",
		"/service-accounts/svc/edit",
		"/service-accounts/svc/credential/generate",
		"/service-accounts/svc/sessions/00000000-0000-4000-8000-000000000100/revoke",
		"/service-accounts/svc/unix/reset-gid",
	)
}
func TestServiceAccountDeletionAndTokenExpiryValidation(t *testing.T) {
	ks := featureFakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	for _, tc := range []struct {
		path   string
		values url.Values
	}{{"/service-accounts/svc/delete", url.Values{"csrf": {item.CSRF}, "confirmation": {"wrong"}}}, {"/service-accounts/svc/api-tokens", url.Values{"csrf": {item.CSRF}, "label": {"expired"}, "expiry": {"2020-01-01T00:00:00Z"}}}} {
		resp := postForm(t, client, p.server.URL+tc.path, p.cfg.Origin(), tc.values)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status %d", tc.path, resp.StatusCode)
		}
	}
}

func TestServiceAccountEditEmailsRenameAndValidity(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/service_account/svc2" {
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":             {"sa-1"},
				"name":             {"svc2"},
				"displayname":      {"Service Two"},
				"entry_managed_by": {"ops"},
			}})
			return
		}
		io.WriteString(w, "null")
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)

	resp := postForm(t, client, p.server.URL+"/service-accounts/svc/edit", p.cfg.Origin(), url.Values{
		"csrf":        {item.CSRF},
		"name":        {"svc2"},
		"displayname": {"Service Two"},
		"managed_by":  {"ops"},
		"emails":      {"svc@example.test"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/service-accounts/svc2?flash=Service+account+updated" {
		t.Fatalf("service account edit response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp = postForm(t, client, p.server.URL+"/service-accounts/svc2/validity", p.cfg.Origin(), url.Values{
		"csrf":   {item.CSRF},
		"action": {"lock"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/service-accounts/svc2?flash=Account+locked+immediately" {
		t.Fatalf("service account validity response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	mu.Lock()
	joined := strings.Join(calls, "\n")
	mu.Unlock()
	for _, want := range []string{
		`PATCH /v1/service_account/svc {"attrs":{"displayname":["Service Two"],"entry_managed_by":["ops"],"mail":["svc@example.test"],"name":["svc2"]}}`,
		`PUT /v1/service_account/svc2/_attr/account_expire ["1970-01-01T00:00:00Z"]`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestServiceAccountExtrasCredentialSessionsAndUnixGIDReset(t *testing.T) {
	const (
		credUUID        = "00000000-0000-4000-8000-000000000055"
		sessionID       = "00000000-0000-4000-8000-000000000100"
		otherSessionID  = "00000000-0000-4000-8000-000000000200"
		generatedSecret = "super-secret-sa-password-value"
	)
	var mu sync.Mutex
	var calls []string
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/service_account/svc":
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":             {"sa-1"},
				"name":             {"svc"},
				"displayname":      {"Service"},
				"spn":              {"svc@example.test"},
				"entry_managed_by": {"ops"},
				"class":            {"object", "account", "service_account", "posixaccount"},
				"gidnumber":        {"10001"},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/service_account/svc/_credential/_status":
			json.NewEncoder(w).Encode(map[string]any{
				"creds": []any{map[string]any{"uuid": credUUID, "type_": "GeneratedPassword"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/service_account/svc/_credential/_generate":
			json.NewEncoder(w).Encode(generatedSecret)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/account/svc/_user_auth_token":
			json.NewEncoder(w).Encode([]any{map[string]any{
				"account_id": "00000000-0000-4000-8000-000000000001",
				"session_id": sessionID,
				"state":      map[string]any{"expiresat": 2000000000},
				"issued_at":  1900000000,
				"purpose":    "readwrite",
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/self/_uat":
			json.NewEncoder(w).Encode(map[string]any{"session_id": otherSessionID})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/account/svc/_user_auth_token/"+sessionID:
			io.WriteString(w, "null")
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/service_account/svc/_attr/gidnumber":
			io.WriteString(w, "null")
		default:
			io.WriteString(w, "null")
		}
	}))
	defer ks.Close()

	auditPath := t.TempDir() + "/audit.jsonl"
	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")

	// Detail page shows credential status, sessions link, and unix reset-gid form.
	status, body := getBody(t, client, p.server.URL+"/service-accounts/svc")
	if status != http.StatusOK {
		t.Fatalf("detail status %d", status)
	}
	for _, want := range []string{
		"GeneratedPassword",
		credUUID,
		"/service-accounts/svc/sessions",
		"/service-accounts/svc/credential/generate",
		"/service-accounts/svc/unix/reset-gid",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("detail missing %q", want)
		}
	}

	// Sensitive POSTs require recent reauthentication.
	for _, path := range []string{
		"/service-accounts/svc/credential/generate",
		"/service-accounts/svc/sessions/" + sessionID + "/revoke",
		"/service-accounts/svc/unix/reset-gid",
	} {
		resp := postForm(t, client, p.server.URL+path, p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {sessionID}})
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth") {
			t.Fatalf("%s without recent auth: %d %q", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	p.store.MarkRecentAuth(item.ID)

	// Generate password: returns secret once with no-store/no-cache, never logged.
	resp := postForm(t, client, p.server.URL+"/service-accounts/svc/credential/generate", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	genBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(genBody), generatedSecret) {
		t.Fatalf("generate response %d: %s", resp.StatusCode, genBody)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("missing cache headers: Cache-Control=%q Pragma=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}

	// Sessions list + revoke.
	status, sessionsBody := getBody(t, client, p.server.URL+"/service-accounts/svc/sessions")
	if status != http.StatusOK || !strings.Contains(sessionsBody, sessionID) {
		t.Fatalf("sessions page %d missing %s", status, sessionID)
	}
	resp = postForm(t, client, p.server.URL+"/service-accounts/svc/sessions/"+sessionID+"/revoke", p.cfg.Origin(), url.Values{
		"csrf":         {item.CSRF},
		"confirmation": {"wrong"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong session confirmation status %d", resp.StatusCode)
	}
	resp = postForm(t, client, p.server.URL+"/service-accounts/svc/sessions/"+sessionID+"/revoke", p.cfg.Origin(), url.Values{
		"csrf":         {item.CSRF},
		"confirmation": {sessionID},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/service-accounts/svc/sessions?flash=Service+account+session+revoked" {
		t.Fatalf("session revoke response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// POSIX GID reset.
	resp = postForm(t, client, p.server.URL+"/service-accounts/svc/unix/reset-gid", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/service-accounts/svc?flash=Service+account+GID+reset+to+default" {
		t.Fatalf("gid reset response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Verify Kanidm calls.
	mu.Lock()
	joined := strings.Join(calls, "\n")
	mu.Unlock()
	for _, want := range []string{
		"GET /v1/service_account/svc/_credential/_status",
		"GET /v1/service_account/svc/_credential/_generate",
		"GET /v1/account/svc/_user_auth_token",
		"DELETE /v1/account/svc/_user_auth_token/" + sessionID,
		"DELETE /v1/service_account/svc/_attr/gidnumber []",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing Kanidm call %q in:\n%s", want, joined)
		}
	}

	// Verify audit entries and zero secret leakage.
	auditData, _ := os.ReadFile(auditPath)
	auditStr := string(auditData)
	if strings.Contains(auditStr, generatedSecret) || strings.Contains(p.logs.String(), generatedSecret) {
		t.Fatal("generated service account password leaked to logs or audit")
	}
	for _, action := range []string{
		`"action":"service_account.credential.generate"`,
		`"action":"service_account.session.revoke"`,
		`"action":"service_account.unix.reset_gid"`,
	} {
		if !strings.Contains(auditStr, action) {
			t.Fatalf("missing audit action %s in:\n%s", action, auditStr)
		}
	}
}

func TestServiceAccountCredentialGeneratePreservesSecretOnAuditWriteFailure(t *testing.T) {
	const generatedSecret = "preserved-one-time-sa-password"
	auditPath := t.TempDir() + "/audit.jsonl"

	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/service_account/svc/_credential/_generate" {
			// Preflight already succeeded; sabotage the audit file path before Record() runs.
			_ = os.Remove(auditPath)
			if err := os.Mkdir(auditPath, 0700); err != nil {
				t.Errorf("mkdir sabotage failed: %v", err)
			}
			json.NewEncoder(w).Encode(generatedSecret)
			return
		}
		io.WriteString(w, "null")
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)

	resp := postForm(t, client, p.server.URL+"/service-accounts/svc/credential/generate", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(bodyBytes)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 preserving secret on post-generation audit failure, got %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("missing no-store/no-cache headers: Cache-Control=%q Pragma=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}
	if !strings.Contains(body, generatedSecret) {
		t.Fatalf("generated secret missing from response body")
	}
	if !strings.Contains(body, "recording the audit log entry failed") {
		t.Fatalf("audit failure warning missing from response body")
	}
	if strings.Contains(p.logs.String(), generatedSecret) {
		t.Fatal("generated secret leaked into logs")
	}
}
