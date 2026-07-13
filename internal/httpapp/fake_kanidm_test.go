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
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
)

func featureFakeKanidm(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/oauth2/demo/_basic_secret" && r.Method == http.MethodGet:
			json.NewEncoder(w).Encode("oauth-secret-value")
		case r.URL.Path == "/v1/service_account/svc/_api_token" && r.Method == http.MethodPost:
			json.NewEncoder(w).Encode("api-token-secret-value")
		default:
			io.WriteString(w, "null")
		}
	}))
}

func attachSession(t *testing.T, p testPanel, client *http.Client, name, token string) (session.Session, *url.URL) {
	t.Helper()
	item, err := p.store.NewSession(token, "uuid-"+name, name+"@example.test", strings.ToUpper(name))
	if err != nil {
		t.Fatal(err)
	}
	panelURL, _ := url.Parse(p.server.URL)
	client.Jar.SetCookies(panelURL, []*http.Cookie{{Name: session.CookieName, Value: item.ID, Path: "/"}})
	return item, panelURL
}

func assertMutationsRequireCSRF(t *testing.T, paths ...string) {
	t.Helper()
	ks := featureFakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	attachSession(t, p, client, "alice", "alice-uat")
	for _, path := range paths {
		resp := postForm(t, client, p.server.URL+path, p.cfg.Origin(), url.Values{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s missing CSRF status %d", path, resp.StatusCode)
		}
	}
}
