package httpapp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
)

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	testSyncAccountUUID = "11111111-1111-4111-8111-111111111111"
	testApplicationUUID = "44444444-4444-4444-8444-444444444444"
)

func fakeSystemOpsKanidm(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var ops []string
	record := func(entry string) {
		mu.Lock()
		ops = append(ops, entry)
		mu.Unlock()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Message":
			io.WriteString(w, `{"schemas":[],"totalResults":1,"resources":[{"id":"msg-1","send_after":"2026-01-01T00:00:00Z","delete_after":"2026-01-08T00:00:00Z","mail_destination":["alice@example.test"],"message_template":"TestMessage"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Message/msg-1":
			io.WriteString(w, `{"id":"msg-1","send_after":"2026-01-01T00:00:00Z","delete_after":"2026-01-08T00:00:00Z","mail_destination":["alice@example.test"],"message_template":"TestMessage"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Application":
			io.WriteString(w, `{"schemas":[],"totalResults":1,"resources":[{"id":"`+testApplicationUUID+`","name":"imap_mail","displayname":"IMAP Mail","linked_group":{"value":"mail_users"}}]}`)
		case r.Method == http.MethodGet && (r.URL.Path == "/scim/v1/Application/imap_mail" || r.URL.Path == "/scim/v1/Application/"+testApplicationUUID):
			io.WriteString(w, `{"id":"`+testApplicationUUID+`","name":"imap_mail","displayname":"IMAP Mail","linked_group":{"value":"mail_users"}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/scim/v1/Application":
			record("POST /scim/v1/Application " + strings.TrimSpace(string(raw)))
			io.WriteString(w, `{"id":"app-uuid-2","name":"smtp_relay","displayname":"SMTP Relay","linked_group":{"value":"mail_users"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account":
			io.WriteString(w, `[{"attrs":{"uuid":["`+testSyncAccountUUID+`"],"name":["ipa_sync"],"description":["FreeIPA"],"sync_credential_portal":["https://ipa.example.test"],"sync_yield_authority":["mail"]}}]`)
		case r.Method == http.MethodGet && (r.URL.Path == "/v1/sync_account/ipa_sync" || r.URL.Path == "/v1/sync_account/"+testSyncAccountUUID):
			io.WriteString(w, `{"attrs":{"uuid":["`+testSyncAccountUUID+`"],"name":["ipa_sync"],"spn":["ipa_sync@example.test"],"description":["FreeIPA"],"sync_cookie":["c1"]}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/ipa_sync/_attr/sync_credential_portal":
			io.WriteString(w, `["https://ipa.example.test"]`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/ipa_sync/_attr/sync_yield_authority":
			io.WriteString(w, `["mail","ssh_publickey"]`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sync_account/ipa_sync/_sync_token":
			record("POST /v1/sync_account/ipa_sync/_sync_token " + strings.TrimSpace(string(raw)))
			io.WriteString(w, `"super-secret-sync-bearer-token"`)
		default:
			record(r.Method + " " + r.URL.Path + " " + strings.TrimSpace(string(raw)))
			io.WriteString(w, `null`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &ops
}

func TestSystemOpsMessageQueueApplicationsAndSync(t *testing.T) {
	kanidmSrv, ops := fakeSystemOpsKanidm(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	recorder := audit.New(auditPath, false)

	panel := newPanel(t, kanidmSrv.URL, recorder)
	t.Cleanup(panel.server.Close)

	sess, err := panel.store.NewSession("uat-alice", "uuid-alice", "alice@example.test", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	panel.store.MarkRecentAuth(sess.ID)

	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})
	baseURL := panel.server.URL
	origin := panel.cfg.Origin()
	csrf := sess.CSRF

	// --- Message Queue ---
	resp, err := client.Get(baseURL + "/system/messages")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "msg-1") || !strings.Contains(body, "Sync Accounts") {
		t.Fatalf("GET /system/messages status=%d body=%s", resp.StatusCode, body)
	}

	resp, err = client.Get(baseURL + "/system/messages/msg-1")
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "alice@example.test") {
		t.Fatalf("GET /system/messages/msg-1 status=%d", resp.StatusCode)
	}

	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/system/messages/msg-1/sent", url.Values{"csrf": {csrf}}},
		{"/system/messages/msg-1/resend", url.Values{"csrf": {csrf}}},
		{"/system/messages/send-test", url.Values{"csrf": {csrf}, "person": {"alice"}}},
	} {
		r := postForm(t, client, baseURL+tc.path, origin, tc.form)
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s status = %d", tc.path, r.StatusCode)
		}
	}

	// --- Client Applications ---
	resp, err = client.Get(baseURL + "/system/applications")
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "imap_mail") || !strings.Contains(body, "mail_users") {
		t.Fatalf("GET /system/applications status=%d", resp.StatusCode)
	}

	resp = postForm(t, client, baseURL+"/system/applications", origin, url.Values{
		"csrf":         {csrf},
		"name":         {"smtp_relay"},
		"display_name": {"SMTP Relay"},
		"linked_group": {"mail_users"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /system/applications status = %d", resp.StatusCode)
	}

	resp, err = client.Get(baseURL + "/system/applications/imap_mail")
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "IMAP Mail") || !strings.Contains(body, `name="uuid" value="`+testApplicationUUID+`"`) {
		t.Fatalf("GET /system/applications/imap_mail status=%d", resp.StatusCode)
	}

	// Wrong confirmation rejected.
	resp = postForm(t, client, baseURL+"/system/applications/imap_mail/delete", origin, url.Values{
		"csrf":         {csrf},
		"uuid":         {testApplicationUUID},
		"confirmation": {"wrong"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /system/applications/imap_mail/delete bad confirm = %d, want 400", resp.StatusCode)
	}

	// Matching UUID and confirmation succeeds.
	resp = postForm(t, client, baseURL+"/system/applications/imap_mail/delete", origin, url.Values{
		"csrf":         {csrf},
		"uuid":         {testApplicationUUID},
		"confirmation": {"imap_mail"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /system/applications/imap_mail/delete status = %d", resp.StatusCode)
	}

	// --- External IDM Sync Accounts ---
	resp, err = client.Get(baseURL + "/system/sync")
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ipa_sync") {
		t.Fatalf("GET /system/sync status=%d", resp.StatusCode)
	}

	resp = postForm(t, client, baseURL+"/system/sync", origin, url.Values{
		"csrf":        {csrf},
		"name":        {"ldap_sync"},
		"description": {"OpenLDAP"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /system/sync status = %d", resp.StatusCode)
	}

	resp, err = client.Get(baseURL + "/system/sync/ipa_sync")
	if err != nil {
		t.Fatal(err)
	}
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "https://ipa.example.test") || !strings.Contains(body, "ssh_publickey") {
		t.Fatalf("GET /system/sync/ipa_sync status=%d", resp.StatusCode)
	}

	// Generate sync token: must return 200 with no-store/no-cache and display secret once.
	resp = postForm(t, client, baseURL+"/system/sync/ipa_sync/token/generate", origin, url.Values{
		"csrf":  {csrf},
		"label": {"prod-daemon"},
	})
	body = readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST token/generate status = %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("missing no-store/no-cache headers: Cache-Control=%q Pragma=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}
	if !strings.Contains(body, "super-secret-sync-bearer-token") {
		t.Fatalf("expected generated token in response body")
	}

	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/system/sync/ipa_sync/token/destroy", url.Values{"csrf": {csrf}}},
		{"/system/sync/ipa_sync/credential-portal", url.Values{"csrf": {csrf}, "url": {"https://portal.example.test"}}},
		{"/system/sync/ipa_sync/yield-attributes", url.Values{"csrf": {csrf}, "attributes": {"mail\nssh_publickey"}}},
		{"/system/sync/ipa_sync/force-refresh", url.Values{"csrf": {csrf}}},
	} {
		r := postForm(t, client, baseURL+tc.path, origin, tc.form)
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s status = %d", tc.path, r.StatusCode)
		}
	}

	// Finalise & Terminate require valid UUID and typed confirmation matching fetched account name.
	for _, action := range []string{"finalise", "terminate"} {
		bad := postForm(t, client, baseURL+"/system/sync/ipa_sync/"+action, origin, url.Values{
			"csrf":         {csrf},
			"uuid":         {testSyncAccountUUID},
			"confirmation": {"wrong"},
		})
		bad.Body.Close()
		if bad.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST %s bad confirm = %d, want 400", action, bad.StatusCode)
		}
		good := postForm(t, client, baseURL+"/system/sync/ipa_sync/"+action, origin, url.Values{
			"csrf":         {csrf},
			"uuid":         {testSyncAccountUUID},
			"confirmation": {"ipa_sync"},
		})
		good.Body.Close()
		if good.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s status = %d", action, good.StatusCode)
		}
	}

	// Verify backend operations and audit log (including secret redaction!).
	joinedOps := strings.Join(*ops, "\n")
	for _, expected := range []string{
		"POST /scim/v1/Message/msg-1/_sent",
		"POST /scim/v1/Message/msg-1/_resend",
		"GET /scim/v1/Person/alice/_message/_send_test",
		"POST /scim/v1/Application",
		"DELETE /scim/v1/Application/" + testApplicationUUID,
		"POST /v1/sync_account",
		`POST /v1/sync_account/ipa_sync/_sync_token "prod-daemon"`,
		"DELETE /v1/sync_account/ipa_sync/_sync_token",
		`PUT /v1/sync_account/ipa_sync/_attr/sync_credential_portal ["https://portal.example.test"]`,
		`PUT /v1/sync_account/ipa_sync/_attr/sync_yield_authority ["mail","ssh_publickey"]`,
		`PATCH /v1/sync_account/ipa_sync {"attrs":{"sync_cookie":[]}}`,
		"GET /v1/sync_account/" + testSyncAccountUUID + "/_finalise",
		"GET /v1/sync_account/" + testSyncAccountUUID + "/_terminate",
	} {
		if !strings.Contains(joinedOps, expected) {
			t.Errorf("expected backend op %q in:\n%s", expected, joinedOps)
		}
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditLog := string(auditBytes)
	if strings.Contains(auditLog, "super-secret-sync-bearer-token") {
		t.Fatal("CRITICAL: sync bearer token leaked into audit log!")
	}
	for _, action := range []string{
		"system.message.mark_sent",
		"system.message.resend",
		"system.message.send_test",
		"system.application.create",
		"system.application.delete",
		"system.sync_account.create",
		"system.sync_account.token.generate",
		"system.sync_account.token.destroy",
		"system.sync_account.credential_portal.set",
		"system.sync_account.yield_attributes.set",
		"system.sync_account.force_refresh",
		"system.sync_account.finalise",
		"system.sync_account.terminate",
	} {
		if !strings.Contains(auditLog, action) {
			t.Errorf("expected audit action %q in audit log", action)
		}
	}
}

func TestSystemOpsRequireRecentAuth(t *testing.T) {
	kanidmSrv, _ := fakeSystemOpsKanidm(t)
	panel := newPanel(t, kanidmSrv.URL, audit.New(filepath.Join(t.TempDir(), "audit.jsonl"), false))
	t.Cleanup(panel.server.Close)

	// Session WITHOUT recent auth.
	sess, err := panel.store.NewSession("uat-bob", "uuid-bob", "bob@example.test", "Bob")
	if err != nil {
		t.Fatal(err)
	}
	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})
	baseURL := panel.server.URL
	origin := panel.cfg.Origin()

	for _, path := range []string{
		"/system/messages/msg-1/sent",
		"/system/applications",
		"/system/sync/ipa_sync/token/generate",
		"/system/sync/ipa_sync/finalise",
		"/system/sync/ipa_sync/terminate",
	} {
		resp := postForm(t, client, baseURL+path, origin, url.Values{"csrf": {sess.CSRF}})
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?return=") {
			t.Fatalf("POST %s without recent auth: status=%d location=%q", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestSystemOpsSyncFinaliseTerminateUUIDBinding(t *testing.T) {
	const renamedUUID = "22222222-2222-4222-8222-222222222222"
	const missingUUID = "33333333-3333-4333-8333-333333333333"
	var mu sync.Mutex
	var destructiveCalls []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/"+renamedUUID:
			io.WriteString(w, `{"attrs":{"uuid":["`+renamedUUID+`"],"name":["ipa_sync_renamed"]}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sync_account/"+missingUUID:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `"nomatchingentries"`)
		case strings.HasSuffix(r.URL.Path, "/_finalise") || strings.HasSuffix(r.URL.Path, "/_terminate"):
			mu.Lock()
			destructiveCalls = append(destructiveCalls, r.Method+" "+r.URL.Path)
			mu.Unlock()
			io.WriteString(w, "null")
		default:
			io.WriteString(w, "null")
		}
	}))
	defer srv.Close()

	panel := newPanel(t, srv.URL, audit.New("", true))
	defer panel.server.Close()
	sess, err := panel.store.NewSession("uat-alice", "uuid-alice", "alice@example.test", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	panel.store.MarkRecentAuth(sess.ID)
	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})
	origin := panel.cfg.Origin()

	for _, action := range []string{"finalise", "terminate"} {
		// 1. Missing/invalid UUID -> 400.
		resp := postForm(t, client, panel.server.URL+"/system/sync/ipa_sync/"+action, origin, url.Values{
			"csrf":         {sess.CSRF},
			"uuid":         {"not-a-uuid"},
			"confirmation": {"ipa_sync"},
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s invalid UUID status = %d, want 400", action, resp.StatusCode)
		}

		// 2. Account was renamed after page load -> typed old name rejected with 400.
		resp = postForm(t, client, panel.server.URL+"/system/sync/ipa_sync/"+action, origin, url.Values{
			"csrf":         {sess.CSRF},
			"uuid":         {renamedUUID},
			"confirmation": {"ipa_sync"},
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s renamed account status = %d, want 400", action, resp.StatusCode)
		}

		// 3. Deleted/missing UUID -> 404.
		resp = postForm(t, client, panel.server.URL+"/system/sync/ipa_sync/"+action, origin, url.Values{
			"csrf":         {sess.CSRF},
			"uuid":         {missingUUID},
			"confirmation": {"ipa_sync"},
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s missing UUID status = %d, want 404", action, resp.StatusCode)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(destructiveCalls) != 0 {
		t.Fatalf("expected zero destructive Kanidm calls on rejected requests, got %v", destructiveCalls)
	}
}

func TestSystemOpsApplicationDeleteUUIDBinding(t *testing.T) {
	const renamedUUID = "55555555-5555-4555-8555-555555555555"
	const missingUUID = "66666666-6666-4666-8666-666666666666"
	var mu sync.Mutex
	var deleteCalls []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Application/"+renamedUUID:
			io.WriteString(w, `{"id":"`+renamedUUID+`","name":"imap_mail_renamed","displayname":"IMAP Mail"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Application/"+missingUUID:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `"nomatchingentries"`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/scim/v1/Application/"):
			mu.Lock()
			deleteCalls = append(deleteCalls, r.Method+" "+r.URL.Path)
			mu.Unlock()
			io.WriteString(w, "null")
		default:
			io.WriteString(w, "null")
		}
	}))
	defer srv.Close()

	panel := newPanel(t, srv.URL, audit.New("", true))
	defer panel.server.Close()
	sess, err := panel.store.NewSession("uat-alice", "uuid-alice", "alice@example.test", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	panel.store.MarkRecentAuth(sess.ID)
	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})
	origin := panel.cfg.Origin()

	// 1. Missing/invalid UUID -> 400.
	resp := postForm(t, client, panel.server.URL+"/system/applications/imap_mail/delete", origin, url.Values{
		"csrf":         {sess.CSRF},
		"uuid":         {"not-a-uuid"},
		"confirmation": {"imap_mail"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid UUID status = %d, want 400", resp.StatusCode)
	}

	// 2. Application was renamed after page load -> typed old name rejected with 400.
	resp = postForm(t, client, panel.server.URL+"/system/applications/imap_mail/delete", origin, url.Values{
		"csrf":         {sess.CSRF},
		"uuid":         {renamedUUID},
		"confirmation": {"imap_mail"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("renamed application status = %d, want 400", resp.StatusCode)
	}

	// 3. Missing UUID -> 404.
	resp = postForm(t, client, panel.server.URL+"/system/applications/imap_mail/delete", origin, url.Values{
		"csrf":         {sess.CSRF},
		"uuid":         {missingUUID},
		"confirmation": {"imap_mail"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing UUID status = %d, want 404", resp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(deleteCalls) != 0 {
		t.Fatalf("expected zero delete calls on rejected requests, got %v", deleteCalls)
	}
}
