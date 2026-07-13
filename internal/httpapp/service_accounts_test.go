package httpapp

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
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
