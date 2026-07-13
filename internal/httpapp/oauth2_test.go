package httpapp

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
)

func TestOAuth2SecretIsSessionBoundNoStoreAndRedacted(t *testing.T) {
	ks := featureFakeKanidm(t)
	defer ks.Close()
	auditPath := t.TempDir() + "/audit.jsonl"
	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	aliceBrowser, bobBrowser := browser(t), browser(t)
	alice, _ := attachSession(t, p, aliceBrowser, "alice", "alice-uat")
	bob, _ := attachSession(t, p, bobBrowser, "bob", "bob-uat")
	if !p.store.MarkRecentAuth(alice.ID) {
		t.Fatal("could not mark Alice recent")
	}
	resp := postForm(t, aliceBrowser, p.server.URL+"/oauth2/demo/secret", p.cfg.Origin(), url.Values{"csrf": {alice.CSRF}})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "oauth-secret-value") {
		t.Fatalf("Alice secret response: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("secret cache headers: %#v", resp.Header)
	}
	resp = postForm(t, bobBrowser, p.server.URL+"/oauth2/demo/secret", p.cfg.Origin(), url.Values{"csrf": {bob.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("Bob reused Alice recent auth: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if p.store.IsRecentAuth(bob.ID, recentAuthWindow) {
		t.Fatal("Bob marked recently authenticated")
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "oauth-secret-value") || strings.Contains(p.logs.String(), "oauth-secret-value") {
		t.Fatal("OAuth secret leaked")
	}
	stored, _ := p.store.Get(alice.ID)
	if stored.Token != "alice-uat" || strings.Contains(stored.Token, "oauth-secret-value") {
		t.Fatal("secret persisted in session")
	}
}

func TestOAuth2MutationsRequireCSRF(t *testing.T) {
	assertMutationsRequireCSRF(t, "/oauth2", "/oauth2/demo/scope-maps/set")
}

func TestOAuth2DeletionRequiresMatchingConfirmation(t *testing.T) {
	ks := featureFakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	resp := postForm(t, client, p.server.URL+"/oauth2/demo/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
