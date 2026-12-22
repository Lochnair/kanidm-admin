package httpapp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
)

func TestRecentAuthenticationIsPerSession(t *testing.T) {
	store := session.New(time.Hour, time.Hour, time.Minute)
	alice, _ := store.NewSession("a", "a", "a", "a")
	bob, _ := store.NewSession("b", "b", "b", "b")
	store.MarkRecentAuth(alice.ID)
	if !store.IsRecentAuth(alice.ID, recentAuthWindow) || store.IsRecentAuth(bob.ID, recentAuthWindow) {
		t.Fatal("recent-auth state crossed sessions")
	}
}

func TestReauthFallsBackWhenSessionMayNotReauthAndAllowsRecoveryLink(t *testing.T) {
	var mu sync.Mutex
	var logouts []string
	var authUser string
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/reauth" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, `"sessionmaynotreauth"`)
		case r.URL.Path == "/v1/auth" && r.Method == http.MethodPost:
			var req struct {
				Step map[string]json.RawMessage `json:"step"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch {
			case req.Step["init2"] != nil:
				var init struct {
					Username string `json:"username"`
				}
				_ = json.Unmarshal(req.Step["init2"], &init)
				mu.Lock()
				authUser = init.Username
				mu.Unlock()
				w.Header().Set("X-KANIDM-AUTH-SESSION-ID", "fallback-flow")
				writeAuth(w, map[string]any{"choose": []string{"password"}})
			case req.Step["begin"] != nil:
				w.Header().Set("X-KANIDM-AUTH-SESSION-ID", "fallback-flow")
				writeAuth(w, map[string]any{"continue": []string{"password"}})
			case req.Step["cred"] != nil:
				if strings.Contains(string(req.Step["cred"]), `"correct-password"`) {
					writeAuth(w, map[string]any{"success": "temp-verify-uat"})
				} else {
					writeAuth(w, map[string]any{"denied": "invalid credentials"})
				}
			default:
				http.Error(w, `"invalidrequest"`, http.StatusBadRequest)
			}
		case r.URL.Path == "/v1/logout" && r.Method == http.MethodGet:
			mu.Lock()
			logouts = append(logouts, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			mu.Unlock()
			io.WriteString(w, "null")
		case r.URL.Path == "/v1/person/ksvee" && r.Method == http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{"uuid": {"uuid-ksvee"}, "name": {"ksvee"}, "displayname": {"Ksvee"}, "spn": {"ksvee@example.test"}}})
		case r.URL.Path == "/v1/person/ksvee/_credential/_update_intent/900" && r.Method == http.MethodGet:
			if r.Header.Get("Authorization") != "Bearer idm-admin-uat" {
				http.Error(w, "wrong token", http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"token": "intent-secret-1", "expiry_time": 2000000000})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "idm_admin", "idm-admin-uat")

	resp, body := postAndRead(t, client, p.server.URL+"/reauth", p.cfg.Origin(), url.Values{
		"csrf":     {item.CSRF},
		"return":   {"/people/ksvee/credentials"},
		"password": {"correct-password"},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/ksvee/credentials" {
		t.Fatalf("expected redirect after fallback reauth, got status %d (location %q): %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	mu.Lock()
	gotUser := authUser
	gotLogouts := append([]string(nil), logouts...)
	mu.Unlock()
	if gotUser != "idm_admin@example.test" {
		t.Fatalf("expected fallback auth for idm_admin@example.test, got %q", gotUser)
	}
	if len(gotLogouts) != 1 || gotLogouts[0] != "temp-verify-uat" {
		t.Fatalf("expected temporary verification token to be logged out, got %#v", gotLogouts)
	}

	resp, body = postAndRead(t, client, p.server.URL+"/people/ksvee/credentials/recovery-link", p.cfg.Origin(), url.Values{
		"csrf": {item.CSRF},
		"ttl":  {"900"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, ks.URL+"/ui/reset?token=intent-secret-1") {
		t.Fatalf("recovery link failed after reauth: status %d: %s", resp.StatusCode, body)
	}
}

func TestReauthUpdatesSessionTokenOnPrivilegeCapableReauth(t *testing.T) {
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-KANIDM-AUTH-SESSION-ID", "reauth-flow")
		switch r.URL.Path {
		case "/v1/reauth":
			writeAuth(w, map[string]any{"continue": []string{"password"}})
		case "/v1/auth":
			writeAuth(w, map[string]any{"success": "elevated-uat"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "initial-uat")

	resp, body := postAndRead(t, client, p.server.URL+"/reauth", p.cfg.Origin(), url.Values{
		"csrf":     {item.CSRF},
		"return":   {"/people/alice/credentials"},
		"password": {"correct-password"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect, got status %d: %s", resp.StatusCode, body)
	}
	updated, ok := p.store.Get(item.ID)
	if !ok || updated.Token != "elevated-uat" {
		t.Fatalf("expected session token to be refreshed to elevated-uat, got %q", updated.Token)
	}
}

func TestReauthFailureLogsSafeDiagnosticsWithoutSecrets(t *testing.T) {
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `"internalbackenderror"`)
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-secret-uat")

	resp, _ := postAndRead(t, client, p.server.URL+"/reauth", p.cfg.Origin(), url.Values{
		"csrf":     {item.CSRF},
		"return":   {"/people/alice/credentials"},
		"password": {"super-secret-password"},
		"totp":     {"654321"},
	})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", resp.StatusCode)
	}
	logs := p.logs.String()
	for _, want := range []string{`"reauthentication failed"`, `"POST /v1/reauth"`, `"internalbackenderror"`, `"status":500`} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %s in logs:\n%s", want, logs)
		}
	}
	for _, secret := range []string{"super-secret-password", "654321", "alice-secret-uat"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("secret %q leaked into logs:\n%s", secret, logs)
		}
	}
}

func TestFreshInteractiveLoginCountsAsRecentAuth(t *testing.T) {
	ks, _ := fakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	_, item := login(t, p, client, "alice")
	if !p.store.IsRecentAuth(item.ID, recentAuthWindow) {
		t.Fatal("fresh interactive login did not satisfy recent authentication window")
	}
}

func TestSafeReturnAllowsGroupsAndBlocksExternalRedirects(t *testing.T) {
	if got := safeReturn("/groups/devs/delete"); got != "/groups/devs/delete" {
		t.Fatalf("safeReturn rejected group delete path: %q", got)
	}
	for _, bad := range []string{"//evil.test/people", "https://evil.test", "/unknown/path", "/people\r\nSet-Cookie: x"} {
		if got := safeReturn(bad); got != "/" {
			t.Fatalf("safeReturn accepted %q -> %q", bad, got)
		}
	}
}

func TestReauthIsRateLimited(t *testing.T) {
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `"invalidcredentials"`)
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")

	for i := 0; i < 10; i++ {
		resp, _ := postAndRead(t, client, p.server.URL+"/reauth", p.cfg.Origin(), url.Values{
			"csrf":     {item.CSRF},
			"return":   {"/people/alice/credentials"},
			"password": {"wrong"},
		})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d, want 401", i+1, resp.StatusCode)
		}
	}
	resp, body := postAndRead(t, client, p.server.URL+"/reauth", p.cfg.Origin(), url.Values{
		"csrf":     {item.CSRF},
		"return":   {"/people/alice/credentials"},
		"password": {"wrong"},
	})
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "Too many reauthentication attempts") {
		t.Fatalf("11th attempt: status %d, body %q", resp.StatusCode, body)
	}
}
