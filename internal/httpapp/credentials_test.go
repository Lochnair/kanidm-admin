package httpapp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/config"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

type credentialFakeState struct {
	mu          sync.Mutex
	cancels     []string
	sawPassword bool
}

func cuStatus(reg any, canCommit bool) map[string]any {
	return map[string]any{"spn": "alice@example.test", "displayname": "Alice", "ext_cred_portal": "None", "mfaregstate": reg, "can_commit": canCommit, "warnings": []string{}, "primary": map[string]any{"uuid": "00000000-0000-4000-8000-000000000010", "type_": "Password"}, "primary_state": "Modifiable", "passkeys": []any{}, "passkeys_state": "Modifiable", "attested_passkeys": []any{}, "attested_passkeys_state": "AccessDeny", "attested_passkeys_allowed_devices": []string{}, "unixcred": nil, "unixcred_state": "AccessDeny", "sshkeys": map[string]any{}, "sshkeys_state": "AccessDeny"}
}
func credentialFake(t *testing.T) (*httptest.Server, *credentialFakeState) {
	t.Helper()
	state := &credentialFakeState{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/status":
			io.WriteString(w, "true")
		case strings.HasPrefix(r.URL.Path, "/v1/person/") && strings.HasSuffix(r.URL.Path, "/_credential/_status"):
			json.NewEncoder(w).Encode(map[string]any{"creds": []any{map[string]any{"uuid": "00000000-0000-4000-8000-000000000010", "type_": map[string]any{"PasswordMfa": []any{[]string{"phone"}, []string{"legacy"}, 4}}}}})
		case strings.HasPrefix(r.URL.Path, "/v1/account/") && strings.HasSuffix(r.URL.Path, "/_user_auth_token"):
			json.NewEncoder(w).Encode([]any{})
		case r.URL.Path == "/v1/self/_uat":
			json.NewEncoder(w).Encode(map[string]any{"session_id": "00000000-0000-4000-8000-000000000100"})
		case strings.HasPrefix(r.URL.Path, "/v1/person/") && strings.Contains(r.URL.Path, "/_credential/_update_intent/"):
			json.NewEncoder(w).Encode(map[string]any{"token": "intent-bearer-secret", "expiry_time": 2000000000})
		case strings.HasPrefix(r.URL.Path, "/v1/person/") && strings.HasSuffix(r.URL.Path, "/_credential/_update_intent_send"):
			io.WriteString(w, "null")
		case strings.HasPrefix(r.URL.Path, "/v1/person/") && strings.HasSuffix(r.URL.Path, "/_credential/_update"):
			name := strings.Split(r.URL.Path, "/")[3]
			json.NewEncoder(w).Encode([]any{map[string]any{"token": "cu-token-" + name}, cuStatus("None", false)})
		case r.URL.Path == "/v1/credential/_status":
			json.NewEncoder(w).Encode(cuStatus("None", false))
		case r.URL.Path == "/v1/credential/_cancel":
			var token struct {
				Token string `json:"token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&token)
			state.mu.Lock()
			state.cancels = append(state.cancels, token.Token)
			state.mu.Unlock()
			io.WriteString(w, "null")
		case r.URL.Path == "/v1/credential/_commit":
			io.WriteString(w, "null")
		case r.URL.Path == "/v1/credential/_update":
			raw, _ := io.ReadAll(r.Body)
			var fields []json.RawMessage
			_ = json.Unmarshal(raw, &fields)
			request := ""
			if len(fields) > 0 {
				request = string(fields[0])
			}
			switch {
			case request == `"totpgenerate"`:
				json.NewEncoder(w).Encode(cuStatus(map[string]any{"TotpCheck": map[string]any{"accountname": "alice@example.test", "issuer": "Example ID", "secret": []int{1, 2, 3, 4}, "algo": "sha256", "step": 30, "digits": 6}}, false))
			case request == `"backupcodegenerate"`:
				json.NewEncoder(w).Encode(cuStatus(map[string]any{"BackupCodes": []string{"code-one", "code-two"}}, true))
			case strings.Contains(request, "password"):
				state.mu.Lock()
				state.sawPassword = true
				state.mu.Unlock()
				json.NewEncoder(w).Encode(cuStatus("None", true))
			default:
				json.NewEncoder(w).Encode(cuStatus("None", true))
			}
			for i := range raw {
				raw[i] = 0
			}
		case r.URL.Path == "/v1/logout":
			io.WriteString(w, "null")
		case strings.HasPrefix(r.URL.Path, "/v1/person/"):
			name := strings.Split(r.URL.Path, "/")[3]
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{"uuid": {"uuid-" + name}, "name": {name}, "displayname": {strings.ToUpper(name)}, "spn": {name + "@example.test"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	return server, state
}

func enabledConfig(c *config.Config) { c.EnableAssistedCredentialUpdates = true }
func postAndRead(t *testing.T, client *http.Client, target, origin string, values url.Values) (*http.Response, string) {
	t.Helper()
	resp := postForm(t, client, target, origin, values)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func TestAssistedCredentialUpdatesAreRejectedWhenDisabled(t *testing.T) {
	ks, _ := credentialFake(t)
	defer ks.Close()
	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	browser := browser(t)
	item, _ := attachSession(t, p, browser, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	resp, _ := postAndRead(t, browser, p.server.URL+"/people/alice/credentials/update/start", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"alice"}})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if p.app.flows.Len() != 0 {
		t.Fatal("disabled start created a flow")
	}
}

func TestRecoveryLinkIsOneTimeNonCacheableAndUsesKanidmURL(t *testing.T) {
	ks, _ := credentialFake(t)
	defer ks.Close()
	auditPath := t.TempDir() + "/audit.jsonl"
	p := newPanel(t, ks.URL, audit.New(auditPath, false))
	defer p.server.Close()
	browser := browser(t)
	item, _ := attachSession(t, p, browser, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	resp, body := postAndRead(t, browser, p.server.URL+"/people/alice/credentials/recovery-link", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "ttl": {"900"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(body, ks.URL+"/ui/reset?token=intent-bearer-secret") || strings.Contains(body, p.server.URL+"/ui/reset") {
		t.Fatalf("wrong recovery URL")
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("cache headers %#v", resp.Header)
	}
	auditBody, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditBody), "intent-bearer-secret") || strings.Contains(p.logs.String(), "intent-bearer-secret") {
		t.Fatal("intent token leaked to audit or log")
	}
	if p.app.flows.Len() != 0 {
		t.Fatal("intent token entered flow store")
	}
	status, next := getBody(t, browser, p.server.URL+"/people/alice/credentials")
	if status != http.StatusOK || strings.Contains(next, "intent-bearer-secret") {
		t.Fatal("intent token was revealable later")
	}
}

func TestCredentialFlowIsolationLogoutAndSecretRedaction(t *testing.T) {
	ks, state := credentialFake(t)
	defer ks.Close()
	auditPath := t.TempDir() + "/audit.jsonl"
	p := newPanelConfig(t, ks.URL, audit.New(auditPath, false), enabledConfig)
	defer p.server.Close()
	aliceBrowser, bobBrowser := browser(t), browser(t)
	alice, _ := attachSession(t, p, aliceBrowser, "alice", "alice-uat")
	bob, _ := attachSession(t, p, bobBrowser, "bob", "bob-uat")
	p.store.MarkRecentAuth(alice.ID)
	p.store.MarkRecentAuth(bob.ID)
	start := func(client *http.Client, itemID, csrf, name string) string {
		resp, _ := postAndRead(t, client, p.server.URL+"/people/"+name+"/credentials/update/start", p.cfg.Origin(), url.Values{"csrf": {csrf}, "confirmation": {name}})
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("start %s status %d", name, resp.StatusCode)
		}
		return resp.Header.Get("Location")
	}
	aliceFlow, bobFlow := start(aliceBrowser, alice.ID, alice.CSRF, "alice"), start(bobBrowser, bob.ID, bob.CSRF, "bob")
	if aliceFlow == bobFlow {
		t.Fatal("flow IDs equal")
	}
	status, body := getBody(t, aliceBrowser, p.server.URL+bobFlow)
	if status != http.StatusForbidden {
		t.Fatalf("cross-flow status %d: %s", status, body)
	}
	status, body = getBody(t, bobBrowser, p.server.URL+aliceFlow)
	if status != http.StatusForbidden {
		t.Fatalf("reverse cross-flow status %d: %s", status, body)
	}
	status, body = getBody(t, aliceBrowser, p.server.URL+aliceFlow)
	if status != http.StatusOK || strings.Contains(body, "cu-token-alice") {
		t.Fatal("CU token reached browser")
	}
	flowID := strings.TrimPrefix(aliceFlow, "/credential-updates/")
	resp, body := postAndRead(t, aliceBrowser, p.server.URL+aliceFlow+"/password", p.cfg.Origin(), url.Values{"csrf": {alice.CSRF}, "password": {"synthetic-candidate"}, "confirmation": {"synthetic-candidate"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("password status %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "synthetic-candidate") || strings.Contains(p.logs.String(), "synthetic-candidate") {
		t.Fatal("password leaked")
	}
	auditBody, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditBody), "synthetic-candidate") {
		t.Fatal("password leaked to audit log")
	}
	flow, err := p.app.flows.Get(alice.ID, flowID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(flow)
	if strings.Contains(string(encoded), "synthetic-candidate") {
		t.Fatal("password retained in flow")
	}
	resp, _ = postAndRead(t, aliceBrowser, p.server.URL+"/logout", p.cfg.Origin(), url.Values{"csrf": {alice.CSRF}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout %d", resp.StatusCode)
	}
	if _, err := p.app.flows.Get(bob.ID, strings.TrimPrefix(bobFlow, "/credential-updates/")); err != nil {
		t.Fatalf("Bob flow affected: %v", err)
	}
	state.mu.Lock()
	cancels := strings.Join(state.cancels, ",")
	state.mu.Unlock()
	if !strings.Contains(cancels, "cu-token-alice") || strings.Contains(cancels, "cu-token-bob") {
		t.Fatalf("wrong cancellations %s", cancels)
	}
}

func TestTOTPAndBackupCodesShownOnceAndClearedFromFlow(t *testing.T) {
	ks, _ := credentialFake(t)
	defer ks.Close()
	auditPath := t.TempDir() + "/audit.jsonl"
	p := newPanelConfig(t, ks.URL, audit.New(auditPath, false), enabledConfig)
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	start, _ := postAndRead(t, client, p.server.URL+"/people/alice/credentials/update/start", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"alice"}})
	flowPath := start.Header.Get("Location")
	flowID := strings.TrimPrefix(flowPath, "/credential-updates/")
	resp, body := postAndRead(t, client, p.server.URL+flowPath+"/totp/start", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "otpauth://totp/") || !strings.Contains(body, "AEBAGBA") {
		t.Fatalf("TOTP response missing enrollment material")
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("TOTP cache headers %#v", resp.Header)
	}
	flow, _ := p.app.flows.Get(item.ID, flowID)
	if flow.Status.MFARegState.TOTP != nil || flow.PendingOneTimeSecret {
		t.Fatal("TOTP secret retained after response")
	}
	if strings.Contains(p.logs.String(), "AEBAGBA") {
		t.Fatal("TOTP secret logged")
	}
	auditBody, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditBody), "AEBAGBA") {
		t.Fatal("TOTP secret leaked to audit log")
	}
	resp, body = postAndRead(t, client, p.server.URL+flowPath+"/backup-codes/generate", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirm": {"on"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "code-one") {
		t.Fatalf("backup codes not shown once")
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("backup-code cache headers %#v", resp.Header)
	}
	flow, _ = p.app.flows.Get(item.ID, flowID)
	if len(flow.Status.MFARegState.BackupCodes) != 0 || flow.PendingOneTimeSecret {
		t.Fatal("backup codes retained")
	}
	_, later := getBody(t, client, p.server.URL+flowPath)
	if strings.Contains(later, "code-one") {
		t.Fatal("backup codes revealed later")
	}
	auditBody, _ = os.ReadFile(auditPath)
	if strings.Contains(string(auditBody), "code-one") {
		t.Fatal("backup codes leaked to audit log")
	}
}

func TestCommitUsesFreshServerCanCommitAndRejectsFalse(t *testing.T) {
	ks, _ := credentialFake(t)
	defer ks.Close()
	p := newPanelConfig(t, ks.URL, audit.New("", true), enabledConfig)
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")
	p.store.MarkRecentAuth(item.ID)
	start, _ := postAndRead(t, client, p.server.URL+"/people/alice/credentials/update/start", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"alice"}})
	flowPath := start.Header.Get("Location")
	flowID := strings.TrimPrefix(flowPath, "/credential-updates/")
	flow, _ := p.app.flows.Get(item.ID, flowID)
	flow, _ = p.app.flows.SetStatus(item.ID, flowID, cuStatusDomain(true), "password", false)
	_ = flow
	resp, body := postAndRead(t, client, p.server.URL+flowPath+"/commit", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"alice"}})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(body, "prohibits commit") {
		t.Fatalf("commit status %d: %s", resp.StatusCode, body)
	}
}

func cuStatusDomain(canCommit bool) domain.CUStatus {
	return domain.CUStatus{CanCommit: canCommit, PrimaryState: domain.CUCredModifiable, PasskeysState: domain.CUCredModifiable, MFARegState: domain.CURegState{Kind: "None"}}
}
