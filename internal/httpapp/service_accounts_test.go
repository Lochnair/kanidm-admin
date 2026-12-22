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
	assertMutationsRequireCSRF(t, "/service-accounts", "/service-accounts/svc/edit")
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
