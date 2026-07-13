package httpapp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
)

func TestRecycleBinMethodsConfirmationAndRedirect(t *testing.T) {
	var listMethod, detailMethod, reviveMethod string
	entry := map[string]any{"attrs": map[string][]string{"uuid": {"00000000-0000-4000-8000-000000000300"}, "name": {"alice"}, "displayname": {"Alice"}, "class": {"person", "account"}}}
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/recycle_bin":
			listMethod = r.Method
			json.NewEncoder(w).Encode([]any{entry})
		case "/v1/recycle_bin/alice":
			detailMethod = r.Method
			json.NewEncoder(w).Encode(entry)
		case "/v1/recycle_bin/alice/_revive":
			reviveMethod = r.Method
			io.WriteString(w, "null")
		default:
			http.NotFound(w, r)
		}
	}))
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	status, _ := getBody(t, client, p.server.URL+"/recycle-bin")
	if status != http.StatusOK || listMethod != http.MethodGet {
		t.Fatalf("list %d %s", status, listMethod)
	}
	status, _ = getBody(t, client, p.server.URL+"/recycle-bin/alice")
	if status != http.StatusOK || detailMethod != http.MethodGet {
		t.Fatalf("detail %d %s", status, detailMethod)
	}
	resp, _ := postAndRead(t, client, p.server.URL+"/recycle-bin/alice/revive", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"wrong"}})
	if resp.StatusCode != http.StatusBadRequest || reviveMethod != "" {
		t.Fatalf("bad confirmation status %d method %s", resp.StatusCode, reviveMethod)
	}
	resp, _ = postAndRead(t, client, p.server.URL+"/recycle-bin/alice/revive", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"alice"}})
	if resp.StatusCode != http.StatusSeeOther || reviveMethod != http.MethodPost || resp.Header.Get("Location") != "/people/alice?flash=Entry+restored" {
		t.Fatalf("revive %d %s %s", resp.StatusCode, reviveMethod, resp.Header.Get("Location"))
	}
}

func TestCredentialSessionAndRecycleMutationsRequireCSRF(t *testing.T) {
	assertMutationsRequireCSRF(t, "/people/alice/credentials/recovery-link", "/people/alice/credentials/recovery-email", "/people/alice/credentials/update/start", "/credential-updates/opaque/password", "/credential-updates/opaque/commit", "/people/alice/sessions/00000000-0000-4000-8000-000000000100/revoke", "/recycle-bin/alice/revive")
}
