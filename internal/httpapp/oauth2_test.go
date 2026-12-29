package httpapp

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
)

type oauth2EditRequest struct {
	Method, Path, Bearer, Body string
}

type oauth2EditCapture struct {
	mu       sync.Mutex
	requests []oauth2EditRequest
}

func (capture *oauth2EditCapture) snapshot() []oauth2EditRequest {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return append([]oauth2EditRequest(nil), capture.requests...)
}

func oauth2EditEntry(clientType string) domain.Entry {
	class := ""
	if clientType == "public" {
		class = "oauth2_resource_server_public"
	}
	if clientType == "confidential" {
		class = "oauth2_resource_server_basic"
	}
	attrs := map[string][]string{
		"uuid":                     {"oauth2-id"},
		"name":                     {"demo"},
		"displayname":              {"Demo"},
		"oauth2_client_id":         {"demo-client-id"},
		"oauth2_rs_origin_landing": {"https://app.example/"},
	}
	if class != "" {
		attrs["class"] = []string{class}
	}
	return domain.Entry{Attrs: attrs}
}

func newOAuth2EditPanel(t *testing.T, entry domain.Entry, recorder *audit.Recorder) (testPanel, *http.Client, session.Session, *oauth2EditCapture) {
	t.Helper()
	capture := &oauth2EditCapture{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capture.mu.Lock()
		capture.requests = append(capture.requests, oauth2EditRequest{Method: r.Method, Path: r.URL.Path, Bearer: r.Header.Get("Authorization"), Body: string(body)})
		capture.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/oauth2/demo/_attr/oauth2_refresh_token_expiry" && r.Method == http.MethodDelete {
			io.WriteString(w, "null")
			return
		}
		if r.URL.Path == "/v1/oauth2/demo-renamed/_attr/oauth2_refresh_token_expiry" && r.Method == http.MethodDelete {
			io.WriteString(w, "null")
			return
		}
		if r.URL.Path == "/v1/oauth2/demo/_image" && (r.Method == http.MethodPost || r.Method == http.MethodDelete) {
			io.WriteString(w, "null")
			return
		}
		if r.URL.Path == "/v1/group" && r.Method == http.MethodGet {
			io.WriteString(w, "[]")
			return
		}
		if r.URL.Path != "/v1/oauth2/demo" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(entry)
			return
		}
		if r.Method == http.MethodPatch {
			io.WriteString(w, "null")
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}))
	t.Cleanup(server.Close)
	panel := newPanel(t, server.URL, recorder)
	t.Cleanup(panel.server.Close)
	browser := browser(t)
	item, _ := attachSession(t, panel, browser, "alice", "alice-uat")
	return panel, browser, item, capture
}

func oauth2EditForm(item session.Session) url.Values {
	return url.Values{
		"csrf":            {item.CSRF},
		"displayname":     {"Demo"},
		"landing_url":     {"https://app.example/"},
		"strict_redirect": {"on"},
	}
}

func assertOAuth2Patch(t *testing.T, capture *oauth2EditCapture, want map[string][]string) {
	t.Helper()
	requests := capture.snapshot()
	var patches []oauth2EditRequest
	for _, request := range requests {
		if request.Method == http.MethodPatch {
			patches = append(patches, request)
		}
	}
	if len(patches) != 1 {
		t.Fatalf("captured %d PATCH requests in %#v", len(patches), requests)
	}
	if patches[0].Path != "/v1/oauth2/demo" {
		t.Fatalf("PATCH path %q", patches[0].Path)
	}
	var body domain.Entry
	if err := json.Unmarshal([]byte(patches[0].Body), &body); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(body.Attrs, want) {
		t.Fatalf("PATCH attrs %#v, want %#v; raw body %s", body.Attrs, want, patches[0].Body)
	}
}

func assertNoOAuth2Patch(t *testing.T, capture *oauth2EditCapture) {
	t.Helper()
	for _, request := range capture.snapshot() {
		if request.Method == http.MethodPatch {
			t.Fatalf("unexpected PATCH request: %#v", request)
		}
	}
}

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

func TestOAuth2PublicDisplayNameEditSendsExactMinimalPatch(t *testing.T) {
	auditPath := t.TempDir() + "/audit.jsonl"
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("public"), audit.New(auditPath, false))
	form := oauth2EditForm(item)
	form.Set("displayname", "Changed")
	form.Set("consent_prompt", "on")
	form.Set("client_type", "confidential")
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	assertOAuth2Patch(t, capture, map[string][]string{"displayname": {"Changed"}})
	requests := capture.snapshot()
	if len(requests) < 1 || requests[0].Method != http.MethodGet || requests[0].Path != "/v1/oauth2/demo" || requests[0].Bearer != "Bearer alice-uat" {
		t.Fatalf("current client was not loaded with the operator token: %#v", requests)
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var event audit.Event
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatal(err)
	}
	if event.Action != "oauth2.update" || event.Result != "success" || !reflect.DeepEqual(event.Metadata, map[string]string{"attributes": "displayname"}) {
		t.Fatalf("audit event %#v", event)
	}
}

func TestOAuth2UnchangedEditDoesNotPatchOrAudit(t *testing.T) {
	entry := oauth2EditEntry("public")
	entry.Attrs["oauth2_refresh_token_expiry"] = []string{"3600"}
	auditPath := t.TempDir() + "/audit.jsonl"
	panel, browser, item, capture := newOAuth2EditPanel(t, entry, audit.New(auditPath, false))
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), oauth2EditForm(item))
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/oauth2/demo?flash=No+changes+to+save" {
		t.Fatalf("response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	assertNoOAuth2Patch(t, capture)
	if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
		t.Fatalf("no-op created an audit record: %v", err)
	}
}

func TestOAuth2PublicCheckboxEditSendsOnlyChangedAttribute(t *testing.T) {
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("public"), audit.New("", true))
	form := oauth2EditForm(item)
	form.Set("allow_localhost", "on")
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	assertOAuth2Patch(t, capture, map[string][]string{"oauth2_allow_localhost_redirect": {"true"}})
}

func TestOAuth2ConfidentialConsentPromptDiffing(t *testing.T) {
	t.Run("disabled from default", func(t *testing.T) {
		panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("confidential"), audit.New("", true))
		form := oauth2EditForm(item)
		// consent_prompt omitted (unchecked) disables Kanidm's default-enabled consent prompt.
		resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", resp.StatusCode)
		}
		assertOAuth2Patch(t, capture, map[string][]string{"oauth2_consent_prompt_enable": {"false"}})
	})

	t.Run("unchanged default enabled", func(t *testing.T) {
		panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("confidential"), audit.New("", true))
		form := oauth2EditForm(item)
		form.Set("consent_prompt", "on")
		resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", resp.StatusCode)
		}
		assertNoOAuth2Patch(t, capture)
	})

	t.Run("re-enabled from false", func(t *testing.T) {
		entry := oauth2EditEntry("confidential")
		entry.Attrs["oauth2_consent_prompt_enable"] = []string{"false"}
		panel, browser, item, capture := newOAuth2EditPanel(t, entry, audit.New("", true))
		form := oauth2EditForm(item)
		form.Set("consent_prompt", "on")
		resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", resp.StatusCode)
		}
		assertOAuth2Patch(t, capture, map[string][]string{"oauth2_consent_prompt_enable": {"true"}})
	})
}

func TestOAuth2EditRenameAndClearRefreshTokenExpiry(t *testing.T) {
	entry := oauth2EditEntry("public")
	entry.Attrs["oauth2_refresh_token_expiry"] = []string{"3600"}
	panel, browser, item, capture := newOAuth2EditPanel(t, entry, audit.New("", true))
	form := oauth2EditForm(item)
	form.Set("name", "demo-renamed")
	form.Set("refresh_token_expiry", "")
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/oauth2/demo-renamed?flash=OAuth2+client+updated" {
		t.Fatalf("response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	assertOAuth2Patch(t, capture, map[string][]string{"name": {"demo-renamed"}})
	foundDelete := false
	for _, req := range capture.snapshot() {
		if req.Method == http.MethodDelete && req.Path == "/v1/oauth2/demo-renamed/_attr/oauth2_refresh_token_expiry" && req.Body == "[]" {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("missing DELETE refresh_token_expiry in %#v", capture.snapshot())
	}
}

func TestOAuth2SecretResetRequiresRecentAuthAndConfirmation(t *testing.T) {
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("confidential"), audit.New("", true))
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/secret/reset", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"demo"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("expected reauth redirect, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	panel.store.MarkRecentAuth(item.ID)
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/secret/reset", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong confirmation status %d", resp.StatusCode)
	}
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/secret/reset", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"demo"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/oauth2/demo?flash=Confidential+client+secret+reset" {
		t.Fatalf("reset response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	assertOAuth2Patch(t, capture, map[string][]string{"oauth2_rs_basic_secret": {}})
}

func TestOAuth2EditIncludesMultipleChangedFieldsOnly(t *testing.T) {
	entry := oauth2EditEntry("public")
	entry.Attrs["oauth2_refresh_token_expiry"] = []string{"3600"}
	auditPath := t.TempDir() + "/audit.jsonl"
	panel, browser, item, capture := newOAuth2EditPanel(t, entry, audit.New(auditPath, false))
	form := oauth2EditForm(item)
	form.Set("displayname", "Changed")
	form.Set("landing_url", "https://changed.example/")
	form.Del("strict_redirect")
	form.Set("allow_localhost", "on")
	form.Set("prefer_short_username", "on")
	form.Set("refresh_token_expiry", "7200")
	form.Set("consent_prompt", "on")
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	assertOAuth2Patch(t, capture, map[string][]string{
		"displayname":                     {"Changed"},
		"oauth2_allow_localhost_redirect": {"true"},
		"oauth2_prefer_short_username":    {"true"},
		"oauth2_refresh_token_expiry":     {"7200"},
		"oauth2_rs_origin_landing":        {"https://changed.example/"},
		"oauth2_strict_redirect_uri":      {"false"},
	})
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var event audit.Event
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatal(err)
	}
	wantAttributes := "displayname,oauth2_rs_origin_landing,oauth2_strict_redirect_uri,oauth2_allow_localhost_redirect,oauth2_prefer_short_username,oauth2_refresh_token_expiry"
	if event.Metadata["attributes"] != wantAttributes {
		t.Fatalf("audited attributes %q, want %q", event.Metadata["attributes"], wantAttributes)
	}
}

func TestOAuth2EditRejectsUnsupportedLoadedClientType(t *testing.T) {
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry(""), audit.New("", true))
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), oauth2EditForm(item))
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "client type returned by Kanidm is unsupported") {
		t.Fatalf("response %d %s", resp.StatusCode, body)
	}
	assertNoOAuth2Patch(t, capture)
}

func TestOAuth2EditReturnsSafeErrorWhenCurrentClientCannotBeLoaded(t *testing.T) {
	entry := oauth2EditEntry("public")
	entry.Attrs["displayname"] = []string{"one", "two"}
	panel, browser, item, capture := newOAuth2EditPanel(t, entry, audit.New("", true))
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), oauth2EditForm(item))
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body), "An internal error occurred.") {
		t.Fatalf("response %d %s", resp.StatusCode, body)
	}
	assertNoOAuth2Patch(t, capture)
}

func TestOAuth2EditStillFailsClosedWhenAuditIsUnavailable(t *testing.T) {
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("public"), audit.New(t.TempDir()+"/missing/audit.jsonl", false))
	form := oauth2EditForm(item)
	form.Set("displayname", "Changed")
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/edit", panel.cfg.Origin(), form)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", resp.StatusCode)
	}
	assertNoOAuth2Patch(t, capture)
}

func TestOAuth2PKCEAndLegacyCryptoToggles(t *testing.T) {
	auditPath := t.TempDir() + "/audit.jsonl"
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("confidential"), audit.New(auditPath, false))

	// Recent auth required before disabling PKCE
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/pkce", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"disable"}, "confirmation": {"demo"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("expected reauth redirect, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	panel.store.MarkRecentAuth(item.ID)
	// Wrong confirmation rejected
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/pkce", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"disable"}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong pkce confirmation status %d", resp.StatusCode)
	}

	// Disable PKCE with confirmation
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/pkce", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"disable"}, "confirmation": {"demo"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable pkce status %d", resp.StatusCode)
	}
	assertOAuth2Patch(t, capture, map[string][]string{"oauth2_allow_insecure_client_disable_pkce": {"true"}})

	// Re-enable PKCE without confirmation
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/pkce", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"enable"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("enable pkce status %d", resp.StatusCode)
	}

	// Enable legacy crypto requires confirmation
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/legacy-crypto", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"enable"}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong legacy confirmation status %d", resp.StatusCode)
	}
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/legacy-crypto", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"enable"}, "confirmation": {"demo"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("enable legacy status %d", resp.StatusCode)
	}
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/legacy-crypto", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"disable"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable legacy status %d", resp.StatusCode)
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"oauth2.pkce.update"`) || !strings.Contains(string(data), `"oauth2.legacy_crypto.update"`) {
		t.Fatalf("missing audit actions in %s", data)
	}
}

func TestOAuth2PublicClientCannotDisablePKCE(t *testing.T) {
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("public"), audit.New("", true))

	// Detail page for public client does not render Disable PKCE form.
	resp, err := browser.Get(panel.server.URL + "/oauth2/demo")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(page), "/oauth2/demo/pkce") {
		t.Fatalf("public client page unexpectedly rendered PKCE disable form")
	}
	if !strings.Contains(string(page), "requires PKCE for public OAuth2 clients") {
		t.Fatalf("public client page missing PKCE required note")
	}

	// Direct POST to disable PKCE on public client returns 400 and does not PATCH Kanidm.
	panel.store.MarkRecentAuth(item.ID)
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/pkce", panel.cfg.Origin(), url.Values{
		"csrf":         {item.CSRF},
		"action":       {"disable"},
		"confirmation": {"demo"},
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "PKCE cannot be disabled for public OAuth2 clients.") {
		t.Fatalf("public client disable PKCE response = %d %s", resp.StatusCode, body)
	}
	assertNoOAuth2Patch(t, capture)
}

func TestOAuth2CryptoKeyRotateAndRevoke(t *testing.T) {
	auditPath := t.TempDir() + "/audit.jsonl"
	panel, browser, item, capture := newOAuth2EditPanel(t, oauth2EditEntry("confidential"), audit.New(auditPath, false))

	// Require recent auth
	resp := postForm(t, browser, panel.server.URL+"/oauth2/demo/crypto-keys/rotate", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "rotate_at": {"now"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("expected reauth redirect, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	panel.store.MarkRecentAuth(item.ID)
	// Invalid timestamp rejected
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/crypto-keys/rotate", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "rotate_at": {"not-a-time"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid rotate_at status %d", resp.StatusCode)
	}

	// Valid RFC3339 timestamp
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/crypto-keys/rotate", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "rotate_at": {"2026-06-05T11:22:02+00:00"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("rotate status %d", resp.StatusCode)
	}
	assertOAuth2Patch(t, capture, map[string][]string{"key_action_rotate": {"2026-06-05T11:22:02Z"}})

	// Revoke requires matching confirmation
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/crypto-keys/revoke", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "key_id": {"56f8e5344e08"}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong revoke confirmation status %d", resp.StatusCode)
	}
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/crypto-keys/revoke", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "key_id": {"56f8e5344e08"}, "confirmation": {"56f8e5344e08"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke status %d", resp.StatusCode)
	}

	foundRevoke := false
	for _, req := range capture.snapshot() {
		if req.Method == http.MethodPatch && strings.Contains(req.Body, `"key_action_revoke":["56f8e5344e08"]`) {
			foundRevoke = true
		}
	}
	if !foundRevoke {
		t.Fatalf("missing key_action_revoke PATCH in %#v", capture.snapshot())
	}
}

func postMultipartImage(t *testing.T, client *http.Client, target, origin, csrf, filename string, data []byte) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if csrf != "" {
		if err := mw.WriteField("csrf", csrf); err != nil {
			t.Fatal(err)
		}
	}
	if filename != "" {
		fw, err := mw.CreateFormFile("image", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, target, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestOAuth2ImageUploadAndDelete(t *testing.T) {
	auditPath := t.TempDir() + "/audit.jsonl"
	entry := oauth2EditEntry("confidential")
	entry.Attrs["key_internal_data"] = []string{"56f8e5344e08: valid jws_es256 0"}
	entry.Attrs["image"] = []string{"demo.png"}
	panel, browser, item, capture := newOAuth2EditPanel(t, entry, audit.New(auditPath, false))

	// Detail page renders PKCE, legacy crypto, keys, and image sections
	resp, err := browser.Get(panel.server.URL + "/oauth2/demo")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"PKCE and legacy cryptography", "56f8e5344e08", "Custom image configured"} {
		if !strings.Contains(string(page), want) {
			t.Fatalf("detail page missing %q", want)
		}
	}

	pngBytes := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("testpngdata")...)

	// Missing CSRF on multipart upload is rejected with 403
	resp = postMultipartImage(t, browser, panel.server.URL+"/oauth2/demo/image", panel.cfg.Origin(), "", "logo.png", pngBytes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing multipart CSRF status %d, want 403", resp.StatusCode)
	}

	// Invalid file content is rejected with 400
	resp = postMultipartImage(t, browser, panel.server.URL+"/oauth2/demo/image", panel.cfg.Origin(), item.CSRF, "evil.png", []byte("not a png"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid image status %d, want 400", resp.StatusCode)
	}

	// Oversized (>256KB) file is rejected with 400
	bigPNG := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0}, domain.MaxOAuth2ImageBytes)...)
	resp = postMultipartImage(t, browser, panel.server.URL+"/oauth2/demo/image", panel.cfg.Origin(), item.CSRF, "big.png", bigPNG)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized image status %d, want 400", resp.StatusCode)
	}

	// Valid PNG succeeds and forwards to /v1/oauth2/demo/_image
	resp = postMultipartImage(t, browser, panel.server.URL+"/oauth2/demo/image", panel.cfg.Origin(), item.CSRF, "logo.png", pngBytes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/oauth2/demo?flash=Client+image+updated" {
		t.Fatalf("upload status %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Delete image succeeds
	resp = postForm(t, browser, panel.server.URL+"/oauth2/demo/image/delete", panel.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/oauth2/demo?flash=Client+image+removed" {
		t.Fatalf("delete image status %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	var sawUpload, sawDelete bool
	for _, req := range capture.snapshot() {
		if req.Method == http.MethodPost && req.Path == "/v1/oauth2/demo/_image" && strings.Contains(req.Body, `name="image"`) && strings.Contains(req.Body, "Content-Type: image/png") {
			sawUpload = true
		}
		if req.Method == http.MethodDelete && req.Path == "/v1/oauth2/demo/_image" {
			sawDelete = true
		}
	}
	if !sawUpload || !sawDelete {
		t.Fatalf("expected upload and delete image requests, got %#v", capture.snapshot())
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"oauth2.image.set"`) || !strings.Contains(string(data), `"oauth2.image.delete"`) {
		t.Fatalf("missing image audit actions in %s", data)
	}
}
