package httpapp

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"net/http"
	"net/url"
	"testing"
)

func TestUnixMutationsRequireCSRFAndOrigin(t *testing.T) {
	assertMutationsRequireCSRF(t, "/groups/users/unix")
	ks := featureFakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	resp := postForm(t, client, p.server.URL+"/people/alice/unix", "https://evil.example", url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong Origin status %d", resp.StatusCode)
	}
}
