package httpapp

import (
	"bytes"
	"io"
	"mime/multipart"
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

func fakeSystemKanidm(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var ops []string
	record := func(entry string) {
		mu.Lock()
		ops = append(ops, entry)
		mu.Unlock()
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/domain":
			io.WriteString(w, `{"attrs":{"uuid":["dom-uuid"],"domain_name":["idm.example.test"],"domain_display_name":["Example Domain"],"version":["10"],"domain_ldap_basedn":["dc=idm,dc=example,dc=test"],"ldap_max_queryable_attrs":["16"],"ldap_allow_unix_pw_bind":["false"],"domain_allow_account_recovery":["true"],"domain_allow_easter_eggs":["false"],"key_internal_data":["key-abc: valid Es256 2026-01-01T00:00:00Z"]}}`)
		case "/v1/domain/_image":
			raw, _ := io.ReadAll(r.Body)
			if r.Method == http.MethodPost {
				if !strings.Contains(string(raw), "Content-Type: image/png") {
					http.Error(w, "bad mime", http.StatusBadRequest)
					return
				}
				record("POST /v1/domain/_image")
			} else {
				record("DELETE /v1/domain/_image")
			}
			io.WriteString(w, "null")
		case "/v1/system/_attr/badlist_password":
			if r.Method == http.MethodGet {
				io.WriteString(w, `["VeryBadPass123!"]`)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			record(r.Method + " " + r.URL.Path + " " + string(raw))
			io.WriteString(w, "null")
		case "/v1/system/_attr/denied_name":
			if r.Method == http.MethodGet {
				io.WriteString(w, `["root","postmaster"]`)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			record(r.Method + " " + r.URL.Path + " " + string(raw))
			io.WriteString(w, "null")
		case "/scim/v1/Feature":
			io.WriteString(w, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"resources":[{"id":"feat-uuid","name":"demo_feature","description":"Demo flag","enabled":false}]}`)
		default:
			raw, _ := io.ReadAll(r.Body)
			record(r.Method + " " + r.URL.Path + " " + string(raw))
			io.WriteString(w, "null")
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &ops
}

func TestSystemDomainAndSecurityAndFeatures(t *testing.T) {
	kanidmSrv, ops := fakeSystemKanidm(t)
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
	csrf := sess.CSRF

	// GET /system redirects to /system/domain
	resp, err := client.Get(panel.server.URL + "/system")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/system/domain" {
		t.Fatalf("GET /system -> %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// GET /system/domain renders domain info, signing keys, and flash messages
	domResp, err := client.Get(panel.server.URL + "/system/domain?flash=Domain+display+name+updated")
	if err != nil {
		t.Fatal(err)
	}
	domBody, _ := io.ReadAll(domResp.Body)
	domResp.Body.Close()
	if domResp.StatusCode != http.StatusOK || !strings.Contains(string(domBody), "Example Domain") || !strings.Contains(string(domBody), "key-abc") || !strings.Contains(string(domBody), ">10<") || !strings.Contains(string(domBody), "Domain display name updated") {
		t.Fatalf("GET /system/domain -> %d, missing expected fields or flash", domResp.StatusCode)
	}

	origin := panel.cfg.Origin()
	// Domain settings mutations
	for _, p := range []struct {
		path string
		form url.Values
	}{
		{"/system/domain/displayname", url.Values{"csrf": {csrf}, "display_name": {"Updated Domain"}}},
		{"/system/domain/ldap-basedn", url.Values{"csrf": {csrf}, "ldap_basedn": {"dc=new,dc=example"}}},
		{"/system/domain/ldap-queryable-attrs", url.Values{"csrf": {csrf}, "max_queryable_attrs": {"32"}}},
		{"/system/domain/ldap-unix-pw-bind", url.Values{"csrf": {csrf}, "allow": {"true"}}},
		{"/system/domain/account-recovery", url.Values{"csrf": {csrf}, "allow": {"false"}}},
		{"/system/domain/easter-eggs", url.Values{"csrf": {csrf}, "allow": {"true"}}},
	} {
		r := postForm(t, client, panel.server.URL+p.path, origin, p.form)
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s status = %d", p.path, r.StatusCode)
		}
	}

	// Domain key revoke rejects mismatched confirmation
	badRevoke := postForm(t, client, panel.server.URL+"/system/domain/keys/revoke", origin, url.Values{
		"csrf":         {csrf},
		"key_id":       {"key-abc"},
		"confirmation": {"wrong"},
	})
	badRevoke.Body.Close()
	if badRevoke.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on mismatched key revoke confirmation, got %d", badRevoke.StatusCode)
	}

	// Domain logo upload (multipart PNG) & delete
	var mbuf bytes.Buffer
	mw := multipart.NewWriter(&mbuf)
	_ = mw.WriteField("csrf", csrf)
	part, _ := mw.CreateFormFile("image", "logo.png")
	_, _ = part.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0})
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, panel.server.URL+"/system/domain/image", &mbuf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", origin)
	imgResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	imgResp.Body.Close()
	if imgResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /system/domain/image status = %d", imgResp.StatusCode)
	}

	delImg := postForm(t, client, panel.server.URL+"/system/domain/image/delete", origin, url.Values{"csrf": {csrf}})
	delImg.Body.Close()
	if delImg.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /system/domain/image/delete status = %d", delImg.StatusCode)
	}

	// Security lists: GET + flash + badlist upload + denied names append & remove
	secResp, err := client.Get(panel.server.URL + "/system/security?flash=Password+badlist+updated")
	if err != nil {
		t.Fatal(err)
	}
	secBody, _ := io.ReadAll(secResp.Body)
	secResp.Body.Close()
	if secResp.StatusCode != http.StatusOK || !strings.Contains(string(secBody), "VeryBadPass123!") || !strings.Contains(string(secBody), "postmaster") || !strings.Contains(string(secBody), "Password badlist updated") {
		t.Fatalf("GET /system/security -> %d", secResp.StatusCode)
	}

	for _, p := range []struct {
		path string
		form url.Values
	}{
		{"/system/security/badlist/upload", url.Values{"csrf": {csrf}, "entries": {"SecretBadPass1!\nSecretBadPass2!"}}},
		{"/system/security/denied-names/append", url.Values{"csrf": {csrf}, "names": {"sysadmin\nsecurity"}}},
		{"/system/security/denied-names/remove", url.Values{"csrf": {csrf}, "names": {"postmaster"}}},
	} {
		r := postForm(t, client, panel.server.URL+p.path, origin, p.form)
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST %s status = %d", p.path, r.StatusCode)
		}
	}

	// Features: GET + flash + enable toggle
	featResp, err := client.Get(panel.server.URL + "/system/features?flash=Feature+enabled")
	if err != nil {
		t.Fatal(err)
	}
	featBody, _ := io.ReadAll(featResp.Body)
	featResp.Body.Close()
	if featResp.StatusCode != http.StatusOK || !strings.Contains(string(featBody), "demo_feature") || !strings.Contains(string(featBody), "Feature enabled") {
		t.Fatalf("GET /system/features -> %d", featResp.StatusCode)
	}

	toggleResp := postForm(t, client, panel.server.URL+"/system/features/demo_feature/toggle", origin, url.Values{
		"csrf":    {csrf},
		"enabled": {"true"},
	})
	toggleResp.Body.Close()
	if toggleResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /system/features/demo_feature/toggle status = %d", toggleResp.StatusCode)
	}

	// Domain key revoke succeeds with matching confirmation, deletes the local panel session,
	// clears the session cookie, and redirects to /login with an explanatory message.
	goodRevoke := postForm(t, client, panel.server.URL+"/system/domain/keys/revoke", origin, url.Values{
		"csrf":         {csrf},
		"key_id":       {"key-abc"},
		"confirmation": {"key-abc"},
	})
	goodRevoke.Body.Close()
	if goodRevoke.StatusCode != http.StatusSeeOther || !strings.HasPrefix(goodRevoke.Header.Get("Location"), "/login?error=") {
		t.Fatalf("expected 303 to /login?error=... after valid key revoke, got %d %q", goodRevoke.StatusCode, goodRevoke.Header.Get("Location"))
	}
	if _, ok := panel.store.Get(sess.ID); ok {
		t.Fatal("expected local panel session to be deleted after domain key revocation")
	}
	clearedCookie := false
	for _, c := range goodRevoke.Cookies() {
		if c.Name == session.CookieName && c.MaxAge < 0 {
			clearedCookie = true
			break
		}
	}
	if !clearedCookie {
		t.Fatal("expected session cookie to be cleared after domain key revocation")
	}
	afterRevoke, err := client.Get(panel.server.URL + "/system/domain")
	if err != nil {
		t.Fatal(err)
	}
	afterRevoke.Body.Close()
	if afterRevoke.StatusCode != http.StatusSeeOther || afterRevoke.Header.Get("Location") != "/login" {
		t.Fatalf("expected subsequent request to redirect to /login, got %d %q", afterRevoke.StatusCode, afterRevoke.Header.Get("Location"))
	}

	// Verify Kanidm received all expected calls
	joined := strings.Join(*ops, "\n")
	for _, want := range []string{
		`PUT /v1/domain/_attr/domain_display_name ["Updated Domain"]`,
		`PUT /v1/domain/_attr/domain_ldap_basedn ["dc=new,dc=example"]`,
		`PUT /v1/domain/_attr/ldap_max_queryable_attrs ["32"]`,
		`PUT /v1/domain/_attr/ldap_allow_unix_pw_bind ["true"]`,
		`PUT /v1/domain/_attr/domain_allow_account_recovery ["false"]`,
		`PUT /v1/domain/_attr/domain_allow_easter_eggs ["true"]`,
		`PUT /v1/domain/_attr/key_action_revoke ["key-abc"]`,
		`POST /v1/domain/_image`,
		`DELETE /v1/domain/_image`,
		`POST /v1/system/_attr/badlist_password ["SecretBadPass1!","SecretBadPass2!"]`,
		`POST /v1/system/_attr/denied_name ["sysadmin","security"]`,
		`DELETE /v1/system/_attr/denied_name ["postmaster"]`,
		`POST /scim/v1/Feature/demo_feature/_enable true`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing Kanidm call %q in:\n%s", want, joined)
		}
	}

	// Verify audit log recorded mutations and NEVER leaked badlist password values
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditData := string(auditBytes)
	if strings.Contains(auditData, "SecretBadPass1!") {
		t.Fatal("audit log leaked badlist password value")
	}
	for _, action := range []string{
		"system.domain.displayname.set",
		"system.domain.key.revoke",
		"system.pw_badlist.append",
		"system.denied_names.append",
		"system.denied_names.remove",
		"system.feature.enable",
	} {
		if !strings.Contains(auditData, action) {
			t.Fatalf("missing audit action %q", action)
		}
	}
}

func TestSystemMutationsRequireRecentAuth(t *testing.T) {
	kanidmSrv, _ := fakeSystemKanidm(t)
	panel := newPanel(t, kanidmSrv.URL, nil)
	t.Cleanup(panel.server.Close)

	sess, err := panel.store.NewSession("uat-alice", "uuid-alice", "alice@example.test", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})

	resp := postForm(t, client, panel.server.URL+"/system/domain/displayname", panel.cfg.Origin(), url.Values{
		"csrf":         {sess.CSRF},
		"display_name": {"New Name"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/reauth?return=%2Fsystem%2Fdomain" {
		t.Fatalf("expected reauth redirect to /system/domain, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Missing/invalid CSRF is rejected with 403
	badCSRF := postForm(t, client, panel.server.URL+"/system/domain/displayname", panel.cfg.Origin(), url.Values{
		"csrf":         {"bad-token"},
		"display_name": {"New Name"},
	})
	badCSRF.Body.Close()
	if badCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad CSRF, got %d", badCSRF.StatusCode)
	}
}

func TestSystemOversizedFormReturns413(t *testing.T) {
	kanidmSrv, _ := fakeSystemKanidm(t)
	panel := newPanel(t, kanidmSrv.URL, nil)
	t.Cleanup(panel.server.Close)

	sess, err := panel.store.NewSession("uat-alice", "uuid-alice", "alice@example.test", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	panel.store.MarkRecentAuth(sess.ID)
	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})

	oversized := strings.Repeat("a", (1<<20)+1024)
	for _, tc := range []struct {
		path  string
		field string
	}{
		{"/system/security/badlist/upload", "entries"},
		{"/system/security/denied-names/append", "names"},
	} {
		resp := postForm(t, client, panel.server.URL+tc.path, panel.cfg.Origin(), url.Values{
			"csrf":   {sess.CSRF},
			tc.field: {oversized},
		})
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("POST %s oversized form status = %d, want 413", tc.path, resp.StatusCode)
		}
	}
}

func TestSystemSecurityPartialFailureUsesNeutralMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/system/_attr/badlist_password":
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `"unavailable"`)
		case "/v1/system/_attr/denied_name":
			io.WriteString(w, `["root"]`)
		default:
			io.WriteString(w, "null")
		}
	}))
	defer srv.Close()

	panel := newPanel(t, srv.URL, nil)
	defer panel.server.Close()

	sess, err := panel.store.NewSession("uat-alice", "uuid-alice", "alice@example.test", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})

	status, body := getBody(t, client, panel.server.URL+"/system/security")
	if status != http.StatusOK {
		t.Fatalf("GET /system/security status = %d", status)
	}
	if !strings.Contains(body, "Could not load the password badlist") {
		t.Fatalf("expected neutral badlist error message, got:\n%s", body)
	}
	if strings.Contains(body, "with your current permissions") {
		t.Fatalf("error message should not blame permissions for 503 failure")
	}
}
