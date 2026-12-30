package httpapp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/config"
	"github.com/Lochnair/kanidm-admin/v2/internal/kanidm"
	"github.com/Lochnair/kanidm-admin/v2/internal/logsafe"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
)

type fakeState struct {
	mu             sync.Mutex
	bearerRequests []string
	logouts        []string
	mutations      []string
}

func fakeKanidm(t *testing.T) (*httptest.Server, *fakeState) {
	t.Helper()
	state := &fakeState{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		state.mu.Lock()
		if bearer != "" {
			state.bearerRequests = append(state.bearerRequests, r.URL.Path+"="+bearer)
		}
		state.mu.Unlock()
		switch r.URL.Path {
		case "/v1/auth":
			var request struct {
				Step map[string]json.RawMessage `json:"step"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Fatal(err)
			}
			flow := r.Header.Get("X-KANIDM-AUTH-SESSION-ID")
			if request.Step["init2"] != nil {
				var init struct {
					Username string `json:"username"`
				}
				json.Unmarshal(request.Step["init2"], &init)
				flow = "flow-" + init.Username
				w.Header().Set("X-KANIDM-AUTH-SESSION-ID", flow)
				writeAuth(w, map[string]any{"choose": []string{"password"}})
				return
			}
			w.Header().Set("X-KANIDM-AUTH-SESSION-ID", flow)
			if request.Step["begin"] != nil {
				writeAuth(w, map[string]any{"continue": []string{"password"}})
				return
			}
			writeAuth(w, map[string]any{"success": "uat-" + strings.TrimPrefix(flow, "flow-")})
		case "/v1/auth/valid":
			io.WriteString(w, "null")
		case "/v1/self":
			name := strings.TrimPrefix(bearer, "uat-")
			json.NewEncoder(w).Encode(map[string]any{"youare": map[string]any{"attrs": map[string][]string{"uuid": {"uuid-" + name}, "name": {name}, "spn": {name + "@example.test"}, "displayname": {strings.ToUpper(name)}}}})
		case "/status":
			io.WriteString(w, "true")
		case "/v1/person":
			if r.Method == http.MethodPost {
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), "forbidden") {
					http.Error(w, "denied", http.StatusForbidden)
					return
				}
				state.mu.Lock()
				state.mutations = append(state.mutations, bearer+":"+string(body))
				state.mu.Unlock()
				io.WriteString(w, "null")
				return
			}
			name := strings.TrimPrefix(bearer, "uat-")
			json.NewEncoder(w).Encode([]any{map[string]any{"attrs": map[string][]string{"uuid": {"person-" + name}, "name": {name + "-visible"}, "displayname": {name + " visible"}}}})
		case "/v1/group":
			json.NewEncoder(w).Encode([]any{})
		case "/v1/logout":
			state.mu.Lock()
			state.logouts = append(state.logouts, bearer)
			state.mu.Unlock()
			io.WriteString(w, "null")
		default:
			if strings.HasPrefix(r.URL.Path, "/v1/person/") {
				name := strings.TrimPrefix(r.URL.Path, "/v1/person/")
				if r.Method == http.MethodGet {
					json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{"uuid": {"uuid-" + name}, "name": {name}, "displayname": {name}}})
					return
				}
				if r.Method == http.MethodDelete {
					state.mu.Lock()
					state.mutations = append(state.mutations, bearer+":DELETE:"+name)
					state.mu.Unlock()
					io.WriteString(w, "null")
					return
				}
			}
			http.NotFound(w, r)
		}
	}))
	return srv, state
}

func writeAuth(w http.ResponseWriter, state any) {
	json.NewEncoder(w).Encode(map[string]any{"sessionid": "00000000-0000-0000-0000-000000000001", "state": state})
}

type testPanel struct {
	server *httptest.Server
	store  *session.Store
	cfg    config.Config
	logs   *bytes.Buffer
	app    *App
}

func newPanel(t *testing.T, kanidmURL string, recorder *audit.Recorder) testPanel {
	return newPanelConfig(t, kanidmURL, recorder, nil)
}
func newPanelConfig(t *testing.T, kanidmURL string, recorder *audit.Recorder, configure func(*config.Config)) testPanel {
	t.Helper()
	cfg := config.Config{Listen: "127.0.0.1:8080", KanidmURL: kanidmURL, AllowedPrincipals: []string{"alice@example.test", "bob@example.test"}, SessionIdleTimeout: 30 * time.Minute, SessionAbsoluteTimeout: 8 * time.Hour, PreAuthTimeout: 5 * time.Minute, AuditDisabled: true}
	if configure != nil {
		configure(&cfg)
	}
	client, err := kanidm.New(kanidmURL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	store := session.New(cfg.SessionIdleTimeout, cfg.SessionAbsoluteTimeout, cfg.PreAuthTimeout)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{ReplaceAttr: logsafe.ReplaceAttr}))
	app, err := New(cfg, client, store, recorder, logger, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		app.CloseCredentialFlows(ctx)
	})
	return testPanel{server: httptest.NewServer(app.Handler()), store: store, cfg: cfg, logs: &logs, app: app}
}

func browser(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}
func postForm(t *testing.T, client *http.Client, target, origin string, values url.Values) *http.Response {
	t.Helper()
	return postFormHeaders(t, client, target, "", origin, "", values)
}
func postFormHeaders(t *testing.T, client *http.Client, target, host, origin, secFetchSite string, values url.Values) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if host != "" {
		req.Host = host
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if secFetchSite != "" {
		req.Header.Set("Sec-Fetch-Site", secFetchSite)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestOriginGuardLoopbackCompatibility(t *testing.T) {
	defaultConfig := config.Config{Listen: "127.0.0.1:8080"}
	tests := []struct {
		name         string
		cfg          config.Config
		origin       string
		host         string
		secFetchSite string
		remoteAddr   string
		trustedCIDR  string
		want         int
	}{
		{name: "exact expected origin", cfg: defaultConfig, origin: "http://127.0.0.1:8080", host: "mismatched.example", want: http.StatusNoContent},
		{name: "incorrect concrete origin", cfg: defaultConfig, origin: "https://evil.example", host: "127.0.0.1:8080", secFetchSite: "same-origin", want: http.StatusForbidden},
		{name: "Firefox null origin", cfg: defaultConfig, origin: "null", host: "127.0.0.1:8080", secFetchSite: "same-origin", want: http.StatusNoContent},
		{name: "missing origin", cfg: defaultConfig, host: "127.0.0.1:8080", secFetchSite: "same-origin", want: http.StatusNoContent},
		{name: "localhost effective origin", cfg: config.Config{Listen: "127.0.0.1:8080", ExternalURL: "http://localhost:8080"}, origin: "null", host: "localhost:8080", secFetchSite: "same-origin", want: http.StatusNoContent},
		{name: "IPv6 loopback", cfg: config.Config{Listen: "[::1]:8080"}, origin: "null", host: "[::1]:8080", secFetchSite: "same-origin", want: http.StatusNoContent},
		{name: "implicit HTTP port", cfg: config.Config{Listen: "127.0.0.1:80"}, origin: "null", host: "127.0.0.1", secFetchSite: "same-origin", want: http.StatusNoContent},
		{name: "cross-site", cfg: defaultConfig, origin: "null", host: "127.0.0.1:8080", secFetchSite: "cross-site", want: http.StatusForbidden},
		{name: "same-site", cfg: defaultConfig, origin: "null", host: "127.0.0.1:8080", secFetchSite: "same-site", want: http.StatusForbidden},
		{name: "none", cfg: defaultConfig, origin: "null", host: "127.0.0.1:8080", secFetchSite: "none", want: http.StatusForbidden},
		{name: "missing Sec-Fetch-Site", cfg: defaultConfig, origin: "null", host: "127.0.0.1:8080", want: http.StatusForbidden},
		{name: "mismatched Host", cfg: defaultConfig, origin: "null", host: "localhost:8080", secFetchSite: "same-origin", want: http.StatusForbidden},
		{name: "unspecified IPv4 listener", cfg: config.Config{Listen: "0.0.0.0:8080", ExternalURL: "http://127.0.0.1:8080"}, origin: "null", host: "127.0.0.1:8080", secFetchSite: "same-origin", want: http.StatusForbidden},
		{name: "unspecified IPv6 listener", cfg: config.Config{Listen: "[::]:8080", ExternalURL: "http://[::1]:8080"}, origin: "null", host: "[::1]:8080", secFetchSite: "same-origin", want: http.StatusForbidden},
		{name: "LAN listener", cfg: config.Config{Listen: "192.168.1.10:8080", ExternalURL: "http://127.0.0.1:8080"}, origin: "null", host: "127.0.0.1:8080", secFetchSite: "same-origin", want: http.StatusForbidden},
		{name: "trusted reverse proxy", cfg: defaultConfig, origin: "null", host: "127.0.0.1:8080", secFetchSite: "same-origin", remoteAddr: "127.0.0.1:1234", trustedCIDR: "127.0.0.0/8", want: http.StatusForbidden},
		{name: "hosted HTTPS external URL", cfg: config.Config{Listen: "127.0.0.1:8080", ExternalURL: "https://panel.example.test"}, origin: "null", host: "panel.example.test", secFetchSite: "same-origin", want: http.StatusForbidden},
		{name: "non-loopback HTTP external URL", cfg: config.Config{Listen: "127.0.0.1:8080", ExternalURL: "http://panel.example.test"}, origin: "null", host: "panel.example.test", secFetchSite: "same-origin", want: http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			a := &App{cfg: tc.cfg, logger: slog.New(slog.NewJSONHandler(&logs, nil))}
			if tc.trustedCIDR != "" {
				_, network, err := net.ParseCIDR(tc.trustedCIDR)
				if err != nil {
					t.Fatal(err)
				}
				a.trusted = []*net.IPNet{network}
			}
			handler := a.requestIDs(a.originGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
			req := httptest.NewRequest(http.MethodPost, "http://server.test/mutate", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.secFetchSite)
			}
			if tc.remoteAddr != "" {
				req.RemoteAddr = tc.remoteAddr
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusForbidden {
				logText := logs.String()
				for _, field := range []string{`"request_id"`, `"method":"POST"`, `"path":"/mutate"`, `"origin"`, `"expected_origin"`, `"host"`, `"sec_fetch_site"`} {
					if !strings.Contains(logText, field) {
						t.Fatalf("origin rejection log missing %s: %s", field, logText)
					}
				}
			}
		})
	}
}

func TestLoopbackOriginCompatibilityDoesNotBypassCSRF(t *testing.T) {
	ks, _ := fakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()

	client := browser(t)
	_, item := login(t, p, client, "alice")
	resp := postFormHeaders(t, client, p.server.URL+"/logout", "127.0.0.1:8080", "null", "same-origin", url.Values{"csrf": {"wrong"}})
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "CSRF validation failed") {
		t.Fatalf("protected CSRF response: %d %s", resp.StatusCode, body)
	}
	if _, ok := p.store.Get(item.ID); !ok {
		t.Fatal("session was removed after rejected CSRF")
	}
}

func TestLoopbackOriginCompatibilityKeepsLoginPreAuthCSRF(t *testing.T) {
	ks, _ := fakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	resp, err := client.Get(p.server.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	resp = postFormHeaders(t, client, p.server.URL+"/login/start", "127.0.0.1:8080", "null", "same-origin", url.Values{"username": {"alice"}, "csrf": {"wrong"}})
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "request validation failed") {
		t.Fatalf("pre-auth CSRF response: %d %s", resp.StatusCode, body)
	}
}

func TestSecurityHeaders(t *testing.T) {
	a := &App{}
	rec := httptest.NewRecorder()
	a.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://panel.test/", nil))
	if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("Referrer-Policy = %q", got)
	}
	wantCSP := "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
	if got := rec.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Fatalf("Content-Security-Policy changed: %q", got)
	}
}
func login(t *testing.T, p testPanel, client *http.Client, name string) (*http.Cookie, session.Session) {
	t.Helper()
	resp, err := client.Get(p.server.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	panelURL, _ := url.Parse(p.server.URL)
	var preID string
	for _, cookie := range client.Jar.Cookies(panelURL) {
		if cookie.Name == session.PreAuthCookieName {
			preID = cookie.Value
		}
	}
	pre, ok := p.store.GetPreAuth(preID)
	if !ok {
		t.Fatal("pre-auth session missing")
	}
	resp = postForm(t, client, p.server.URL+"/login/start", p.cfg.Origin(), url.Values{"username": {name}, "csrf": {pre.CSRF}})
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("start status %d", resp.StatusCode)
	}
	resp = postForm(t, client, p.server.URL+"/login/credential", p.cfg.Origin(), url.Values{"credential": {"correct"}, "csrf": {pre.CSRF}})
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("credential status %d", resp.StatusCode)
	}
	var panelCookie *http.Cookie
	for _, cookie := range resp.Cookies() {
		if cookie.Name == session.CookieName {
			panelCookie = cookie
		}
	}
	if panelCookie == nil {
		t.Fatal("missing session cookie")
	}
	item, ok := p.store.Get(panelCookie.Value)
	if !ok {
		t.Fatal("session missing from server store")
	}
	return panelCookie, item
}
func getBody(t *testing.T, client *http.Client, target string) (int, string) {
	t.Helper()
	resp, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func TestConcurrentBrowserSessionIsolation(t *testing.T) {
	ks, state := fakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	aliceBrowser, bobBrowser, third := browser(t), browser(t), browser(t)
	aliceCookie, alice := login(t, p, aliceBrowser, "alice")
	bobCookie, bob := login(t, p, bobBrowser, "bob")
	if aliceCookie.Value == bobCookie.Value {
		t.Fatal("opaque cookies are equal")
	}
	if !aliceCookie.HttpOnly || aliceCookie.SameSite != http.SameSiteStrictMode || aliceCookie.Path != "/" || aliceCookie.Secure {
		t.Fatalf("unexpected local cookie flags: %#v", aliceCookie)
	}
	if status, body := getBody(t, aliceBrowser, p.server.URL+"/people"); status != 200 || !strings.Contains(body, "alice-visible") || strings.Contains(body, "bob-visible") {
		t.Fatalf("Alice response crossed sessions: %d %s", status, body)
	}
	if status, body := getBody(t, bobBrowser, p.server.URL+"/people"); status != 200 || !strings.Contains(body, "bob-visible") || strings.Contains(body, "alice-visible") {
		t.Fatalf("Bob response crossed sessions: %d %s", status, body)
	}
	if status, _ := getBody(t, third, p.server.URL+"/people"); status != http.StatusSeeOther {
		t.Fatalf("unauthenticated status %d", status)
	}
	state.mu.Lock()
	calls := strings.Join(state.bearerRequests, "\n")
	state.mu.Unlock()
	if !strings.Contains(calls, "/v1/person=uat-alice") || !strings.Contains(calls, "/v1/person=uat-bob") {
		t.Fatalf("per-user UATs not used:\n%s", calls)
	}
	resp := postForm(t, aliceBrowser, p.server.URL+"/logout", p.cfg.Origin(), url.Values{"csrf": {alice.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout status %d", resp.StatusCode)
	}
	if status, _ := getBody(t, aliceBrowser, p.server.URL+"/people"); status != http.StatusSeeOther {
		t.Fatalf("Alice remained logged in: %d", status)
	}
	if status, _ := getBody(t, bobBrowser, p.server.URL+"/people"); status != http.StatusOK {
		t.Fatalf("Alice logout affected Bob: %d", status)
	}
	if _, ok := p.store.Get(bob.ID); !ok {
		t.Fatal("Bob server session disappeared")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.logouts) != 1 || state.logouts[0] != "uat-alice" {
		t.Fatalf("remote logout crossed sessions: %#v", state.logouts)
	}
	if strings.Contains(p.logs.String(), "uat-alice") || strings.Contains(p.logs.String(), "correct") {
		t.Fatalf("secret leaked to logs: %s", p.logs.String())
	}
}

func TestCSRFOriginAndUntrustedForwarding(t *testing.T) {
	ks, _ := fakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	preauthBrowser := browser(t)
	preResp, err := preauthBrowser.Get(p.server.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	preResp.Body.Close()
	for _, csrf := range []string{"", "wrong"} {
		resp := postForm(t, preauthBrowser, p.server.URL+"/login/start", p.cfg.Origin(), url.Values{"username": {"alice"}, "csrf": {csrf}})
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("pre-auth CSRF status %d", resp.StatusCode)
		}
	}
	_, item := login(t, p, client, "alice")
	for name, values := range map[string][2]string{"missing csrf": {p.cfg.Origin(), ""}, "invalid csrf": {p.cfg.Origin(), "wrong"}, "wrong origin": {"https://evil.example", item.CSRF}} {
		t.Run(name, func(t *testing.T) {
			resp := postForm(t, client, p.server.URL+"/logout", values[0], url.Values{"csrf": {values[1]}})
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d", resp.StatusCode)
			}
		})
	}
	req := httptest.NewRequest(http.MethodGet, "http://panel/", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	clientObj, _ := kanidm.New(ks.URL, "", false)
	app, _ := New(p.cfg, clientObj, p.store, audit.New("", true), slog.Default(), "test")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		app.CloseCredentialFlows(ctx)
	})
	if got := app.clientIP(req); got != "192.0.2.10" {
		t.Fatalf("trusted untrusted forwarded IP: %s", got)
	}
}

func TestAuditFailurePreventsMutation(t *testing.T) {
	ks, state := fakeKanidm(t)
	defer ks.Close()
	recorder := audit.New(t.TempDir()+"/missing/audit.jsonl", false)
	p := newPanel(t, ks.URL, recorder)
	defer p.server.Close()
	client := browser(t)
	_, item := login(t, p, client, "alice")
	resp := postForm(t, client, p.server.URL+"/people", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "name": {"newperson"}, "displayname": {"New Person"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", resp.StatusCode)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.mutations) != 0 {
		t.Fatalf("mutation reached Kanidm despite audit failure: %#v", state.mutations)
	}
}

func TestDeleteConfirmationBlocksRequest(t *testing.T) {
	ks, state := fakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	_, item := login(t, p, client, "alice")
	resp := postForm(t, client, p.server.URL+"/people/alice/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.mutations) != 0 {
		t.Fatalf("delete reached Kanidm: %#v", state.mutations)
	}
}

func TestPersonDeleteRequiresRecentAuth(t *testing.T) {
	ks, state := fakeKanidm(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "uat-alice")
	resp := postForm(t, client, p.server.URL+"/people/alice/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"alice"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/reauth?return=%2Fpeople%2Falice%2Fdelete" {
		t.Fatalf("expected reauth redirect, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.mutations) != 0 {
		t.Fatalf("delete reached Kanidm without recent auth: %#v", state.mutations)
	}
}

func TestSecureCookieAndHSTSForHTTPSExternalURL(t *testing.T) {
	cfg := config.Config{ExternalURL: "https://panel.example.test"}
	app := &App{cfg: cfg}
	rec := httptest.NewRecorder()
	app.setCookie(rec, session.CookieName, "opaque", 60)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-"+session.CookieName || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected HTTPS cookie: %#v", cookies)
	}

	hdrRec := httptest.NewRecorder()
	app.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(hdrRec, httptest.NewRequest(http.MethodGet, "https://panel.example.test/", nil))
	if got := hdrRec.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=") {
		t.Fatalf("missing HSTS header on HTTPS app: %q", got)
	}
}

func TestLoginLimiterEvictsOldestInsteadOfGlobalLockout(t *testing.T) {
	l := newLoginLimiter(2)
	l.maxSize = 3
	if !l.Allow("attacker-1") || !l.Allow("attacker-2") || !l.Allow("attacker-3") {
		t.Fatal("initial limiter calls failed")
	}
	if !l.Allow("legit-admin") {
		t.Fatal("limiter globally locked out new key at capacity")
	}
	if !l.Allow("legit-admin") || l.Allow("legit-admin") {
		t.Fatal("per-key limit not enforced")
	}
}

func TestSuccessfulAndFailedMutationsAreAudited(t *testing.T) {
	ks, state := fakeKanidm(t)
	defer ks.Close()
	path := t.TempDir() + "/audit.jsonl"
	p := newPanel(t, ks.URL, audit.New(path, false))
	defer p.server.Close()
	client := browser(t)
	_, item := login(t, p, client, "alice")
	for _, name := range []string{"created", "forbidden"} {
		resp := postForm(t, client, p.server.URL+"/people", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "name": {name}, "displayname": {"Person"}})
		resp.Body.Close()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, `"result":"success"`) || !strings.Contains(text, `"result":"failure"`) || !strings.Contains(text, `"api_result_category":"permission_denied"`) {
		t.Fatalf("audit missing results: %s", text)
	}
	if strings.Contains(text, "uat-alice") || strings.Contains(text, item.CSRF) {
		t.Fatalf("secret leaked to audit: %s", text)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.mutations) != 1 || !strings.HasPrefix(state.mutations[0], "uat-alice:") {
		t.Fatalf("authenticated UAT not used safely: %#v", state.mutations)
	}
}
