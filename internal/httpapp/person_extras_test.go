package httpapp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
)

func generateTestCertPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "alice@example.test"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestPersonExtrasMutationsRequireCSRF(t *testing.T) {
	assertMutationsRequireCSRF(t,
		"/people/alice/credentials/softlock-reset",
		"/people/alice/unix/password",
		"/people/alice/unix/password/delete",
		"/people/alice/unix/reset-gid",
		"/people/alice/radius/reveal",
		"/people/alice/radius/generate",
		"/people/alice/radius/delete",
		"/people/alice/certificate",
		"/people/alice/applications/passwords",
		"/people/alice/applications/passwords/11111111-1111-4111-8111-111111111111/delete",
	)
}

func TestPersonExtrasHandlersAndSecretRedaction(t *testing.T) {
	certPEM := generateTestCertPEM(t)
	var mu sync.Mutex
	var calls []string

	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/alice":
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":        {"u-alice"},
				"name":        {"alice"},
				"displayname": {"Alice"},
				"class":       {"object", "account", "person", "posixaccount"},
				"gidnumber":   {"1001"},
				"loginshell":  {"/bin/zsh"},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/alice/_radius":
			json.NewEncoder(w).Encode("super-secret-radius-value")
		case r.Method == http.MethodPost && r.URL.Path == "/v1/person/alice/_radius":
			json.NewEncoder(w).Encode("generated-radius-secret-value")
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/alice/_certificate":
			json.NewEncoder(w).Encode([]map[string]any{
				{"attrs": map[string][]string{
					"uuid":        {"cert-uuid-1"},
					"certificate": {certPEM},
				}},
				{"attrs": map[string][]string{
					"uuid":        {"cert-uuid-2"},
					"certificate": {certPEM},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/bob":
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":        {"u-bob"},
				"name":        {"bob"},
				"displayname": {"Bob"},
				"class":       {"object", "account", "person"},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person/bob/_certificate":
			io.WriteString(w, "[]")
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Person/alice":
			json.NewEncoder(w).Encode(map[string]any{
				"id": "u-alice",
				"application_password": []any{
					map[string]any{
						"uuid":            "11111111-1111-4111-8111-111111111111",
						"label":           "Existing Mail",
						"applicationUuid": "22222222-2222-4222-8222-222222222222",
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/scim/v1/Application":
			json.NewEncoder(w).Encode(map[string]any{
				"resources": []any{
					map[string]any{"id": "22222222-2222-4222-8222-222222222222", "name": "imap", "displayname": "IMAP Mail"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/scim/v1/Person/alice/Application/_create_password":
			json.NewEncoder(w).Encode(map[string]any{
				"uuid":   "33333333-3333-4333-8333-333333333333",
				"label":  "Work Laptop",
				"secret": "one-time-app-secret-value",
			})
		default:
			io.WriteString(w, "null")
		}
	}))
	defer ks.Close()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")

	// Detail page renders cert status, app passwords, POSIX controls, and NEVER fetches RADIUS secret.
	status, detailBody := getBody(t, client, p.server.URL+"/people/alice")
	if status != http.StatusOK {
		t.Fatalf("GET /people/alice status = %d", status)
	}
	for _, want := range []string{"Reset GID to default", "Set POSIX password", "RADIUS secret", "cert-uuid-1", "cert-uuid-2", "Existing Mail", "IMAP Mail"} {
		if !strings.Contains(detailBody, want) {
			t.Fatalf("detail page missing %q", want)
		}
	}
	if strings.Contains(detailBody, "super-secret-radius-value") {
		t.Fatal("detail page must never display RADIUS secret on GET")
	}

	// Empty certificate array renders cleanly without error.
	bobStatus, bobBody := getBody(t, client, p.server.URL+"/people/bob")
	if bobStatus != http.StatusOK || !strings.Contains(bobBody, "No client certificates configured.") {
		t.Fatalf("GET /people/bob status=%d, expected empty certificate message", bobStatus)
	}

	// Without recent auth, sensitive actions redirect to /reauth.
	resp := postForm(t, client, p.server.URL+"/people/alice/credentials/softlock-reset", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?return=") {
		t.Fatalf("expected reauth redirect for softlock reset, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Elevate session with recent auth.
	p.store.MarkRecentAuth(item.ID)

	// 1. Softlock reset (explicit RFC3339).
	resp = postForm(t, client, p.server.URL+"/people/alice/credentials/softlock-reset", p.cfg.Origin(), url.Values{
		"csrf":     {item.CSRF},
		"datetime": {"2026-06-01T12:00:00Z"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/alice/credentials?flash=Credential+softlocks+reset" {
		t.Fatalf("softlock reset got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 2. POSIX password set (mismatch rejected, match succeeds) & delete & GID reset.
	resp = postForm(t, client, p.server.URL+"/people/alice/unix/password", p.cfg.Origin(), url.Values{
		"csrf":         {item.CSRF},
		"password":     {"posix-secret-pw"},
		"confirmation": {"different"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatched posix password got %d, want 400", resp.StatusCode)
	}
	resp = postForm(t, client, p.server.URL+"/people/alice/unix/password", p.cfg.Origin(), url.Values{
		"csrf":         {item.CSRF},
		"password":     {"posix-secret-pw"},
		"confirmation": {"posix-secret-pw"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/alice?flash=POSIX+password+updated" {
		t.Fatalf("posix password set got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp = postForm(t, client, p.server.URL+"/people/alice/unix/password/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/alice?flash=POSIX+password+removed" {
		t.Fatalf("posix password delete got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp = postForm(t, client, p.server.URL+"/people/alice/unix/reset-gid", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/alice?flash=Person+GID+reset+to+default" {
		t.Fatalf("posix reset gid got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 3. RADIUS reveal, generate, delete.
	resp, body := postAndRead(t, client, p.server.URL+"/people/alice/radius/reveal", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "super-secret-radius-value") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("radius reveal failed: status=%d cc=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	resp, body = postAndRead(t, client, p.server.URL+"/people/alice/radius/generate", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "generated-radius-secret-value") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("radius generate failed: status=%d cc=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	resp = postForm(t, client, p.server.URL+"/people/alice/radius/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/alice?flash=RADIUS+secret+deleted" {
		t.Fatalf("radius delete got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 4. Client certificate create (rejects private key, accepts valid PEM).
	resp = postForm(t, client, p.server.URL+"/people/alice/certificate", p.cfg.Origin(), url.Values{
		"csrf":        {item.CSRF},
		"certificate": {"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("private key upload got %d, want 400", resp.StatusCode)
	}
	resp = postForm(t, client, p.server.URL+"/people/alice/certificate", p.cfg.Origin(), url.Values{
		"csrf":        {item.CSRF},
		"certificate": {certPEM},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/alice?flash=Client+certificate+registered" {
		t.Fatalf("certificate create got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 5. Application password create & delete.
	resp, body = postAndRead(t, client, p.server.URL+"/people/alice/applications/passwords", p.cfg.Origin(), url.Values{
		"csrf":             {item.CSRF},
		"application_uuid": {"22222222-2222-4222-8222-222222222222"},
		"label":            {"Work Laptop"},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "one-time-app-secret-value") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("app password create failed: status=%d cc=%q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	resp = postForm(t, client, p.server.URL+"/people/alice/applications/passwords/11111111-1111-4111-8111-111111111111/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/alice?flash=Application+password+deleted" {
		t.Fatalf("app password delete got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Verify audit log recorded mutations and NEVER leaked any secret or password!
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	auditText := string(auditRaw)
	for _, secret := range []string{"posix-secret-pw", "super-secret-radius-value", "generated-radius-secret-value", "one-time-app-secret-value"} {
		if strings.Contains(auditText, secret) {
			t.Fatalf("secret %q leaked into audit log", secret)
		}
		if strings.Contains(p.logs.String(), secret) {
			t.Fatalf("secret %q leaked into structured logs", secret)
		}
	}
	for _, action := range []string{
		"person.credential.softlock_reset",
		"person.unix.password.set",
		"person.unix.password.delete",
		"person.unix.reset_gid",
		"person.radius.reveal",
		"person.radius.generate",
		"person.radius.delete",
		"person.certificate.create",
		"person.application_password.create",
		"person.application_password.delete",
	} {
		if !strings.Contains(auditText, action) {
			t.Fatalf("expected audit action %q in audit log", action)
		}
	}
}
