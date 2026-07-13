package httpapp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
)

func TestCurrentKanidmSessionRevocationLogsPanelOut(t *testing.T) {
	const sessionID = "00000000-0000-4000-8000-000000000100"
	var method, path string
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/person/alice":
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{"uuid": {"person-alice"}, "name": {"alice"}, "displayname": {"Alice"}, "spn": {"alice@example.test"}}})
		case r.URL.Path == "/v1/account/alice/_user_auth_token":
			json.NewEncoder(w).Encode([]any{map[string]any{"account_id": "00000000-0000-4000-8000-000000000200", "session_id": sessionID, "state": map[string]any{"expiresat": 2000000000}, "issued_at": 1900000000, "purpose": "readwrite"}})
		case r.URL.Path == "/v1/self/_uat":
			json.NewEncoder(w).Encode(map[string]any{"session_id": sessionID})
		case strings.Contains(r.URL.Path, "/_user_auth_token/"):
			method, path = r.Method, r.URL.Path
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
	status, body := getBody(t, client, p.server.URL+"/people/alice/sessions")
	if status != http.StatusOK || !strings.Contains(body, "current panel UAT") || strings.Contains(body, "alice-uat") {
		t.Fatalf("unsafe session page: %d", status)
	}
	resp, _ := postAndRead(t, client, p.server.URL+"/people/alice/sessions/"+sessionID+"/revoke", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {sessionID}, "current_confirmation": {item.Principal}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke %d", resp.StatusCode)
	}
	if method != http.MethodDelete || path != "/v1/account/alice/_user_auth_token/"+sessionID {
		t.Fatalf("got %s %s", method, path)
	}
	if _, ok := p.store.Get(item.ID); ok {
		t.Fatal("panel session survived current UAT revocation")
	}
}
