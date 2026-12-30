package httpapp

import (
	"encoding/json"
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

func newAuthedToolsClient(t *testing.T, panel testPanel) (*http.Client, string) {
	t.Helper()
	sess, err := panel.store.NewSession("uat-alice", "uuid-alice", "alice@example.test", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	panel.store.MarkRecentAuth(sess.ID)
	client := browser(t)
	serverURL, _ := url.Parse(panel.server.URL)
	client.Jar.SetCookies(serverURL, []*http.Cookie{{Name: session.CookieName, Value: sess.ID, Path: "/"}})
	return client, sess.CSRF
}

func fakeToolsKanidm(t *testing.T) (*httptest.Server, *[]string) {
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
		record(r.Method + " " + r.URL.Path + " " + strings.TrimSpace(string(raw)))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/group":
			_, _ = io.WriteString(w, `[
				{"attrs":{"uuid":["00000000-0000-0000-0000-000000000001"],"name":["idm_admins"],"spn":["idm_admins@example.test"],"class":["group","object"],"member":["devs@example.test","alice@example.test"]}},
				{"attrs":{"uuid":["11111111-1111-1111-1111-111111111111"],"name":["devs"],"spn":["devs@example.test"],"class":["group","object"],"member":["bob@example.test","svc_ci@example.test"]}}
			]`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/person":
			_, _ = io.WriteString(w, `[
				{"attrs":{"uuid":["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],"name":["alice"],"spn":["alice@example.test"],"displayname":["Alice"]}},
				{"attrs":{"uuid":["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"],"name":["bob"],"spn":["bob@example.test"],"displayname":["Bob"]}}
			]`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/service_account":
			_, _ = io.WriteString(w, `[
				{"attrs":{"uuid":["cccccccc-cccc-cccc-cccc-cccccccccccc"],"name":["svc_ci"],"spn":["svc_ci@example.test"],"displayname":["CI Bot"]}}
			]`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/person/bob/_identify/_user":
			body := strings.TrimSpace(string(raw))
			switch body {
			case `"Start"`:
				_, _ = io.WriteString(w, `{"ProvideCode":{"step":30,"totp":4219}}`)
			case `"DisplayCode"`:
				_, _ = io.WriteString(w, `"WaitForCode"`)
			case `{"SubmitCode":{"other_totp":123456}}`:
				_, _ = io.WriteString(w, `"Success"`)
			default:
				_, _ = io.WriteString(w, `"CodeFailure"`)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/person/charlie/_identify/_user":
			_, _ = io.WriteString(w, `"IdentityVerificationUnavailable"`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `null`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &ops
}

func TestSystemGraphExport(t *testing.T) {
	kanidmSrv, ops := fakeToolsKanidm(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	recorder := audit.New(auditPath, false)

	panel := newPanel(t, kanidmSrv.URL, recorder)
	t.Cleanup(panel.server.Close)
	client, _ := newAuthedToolsClient(t, panel)

	// Default Graphviz view
	resp, err := client.Get(panel.server.URL + "/system/graph")
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /system/graph status = %d", resp.StatusCode)
	}
	for _, want := range []string{"digraph {", "idm_admins@example.test", "devs@example.test", "svc_ci@example.test", "alice@example.test", "5 nodes", "4 edges"} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET /system/graph missing %q", want)
		}
	}

	// Download Mermaid ELK with filter
	dlResp, err := client.Get(panel.server.URL + "/system/graph?format=mermaid-elk&filter=group&filter=person&download=1")
	if err != nil {
		t.Fatal(err)
	}
	dlBody := readBody(t, dlResp)
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d", dlResp.StatusCode)
	}
	if cd := dlResp.Header.Get("Content-Disposition"); !strings.Contains(cd, `attachment; filename="kanidm-membership-graph.mmd"`) {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if !strings.HasPrefix(dlBody, "%%{init: {\"flowchart\": {\"defaultRenderer\": \"elk\"}} }%%\ngraph RL\n") {
		t.Fatalf("unexpected mermaid-elk download:\n%s", dlBody)
	}
	if strings.Contains(dlBody, "idm_admins@example.test") || strings.Contains(dlBody, "svc_ci@example.test") {
		t.Fatalf("filtered graph should not include builtin-group or service-account:\n%s", dlBody)
	}

	// Invalid format returns 400
	badResp, err := client.Get(panel.server.URL + "/system/graph?format=invalid")
	if err != nil {
		t.Fatal(err)
	}
	_ = readBody(t, badResp)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid format status = %d, want 400", badResp.StatusCode)
	}

	// Never touches /v1/raw/
	for _, op := range *ops {
		if strings.Contains(op, "/v1/raw/") {
			t.Fatalf("unexpected raw endpoint call: %s", op)
		}
	}
}

func TestSystemIdentifyUserFlowAndAudit(t *testing.T) {
	kanidmSrv, _ := fakeToolsKanidm(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	recorder := audit.New(auditPath, false)

	panel := newPanel(t, kanidmSrv.URL, recorder)
	t.Cleanup(panel.server.Close)
	client, csrf := newAuthedToolsClient(t, panel)
	origin := panel.cfg.Origin()

	// GET with pre-filled target
	getResp, err := client.Get(panel.server.URL + "/system/identify-user?target=bob")
	if err != nil {
		t.Fatal(err)
	}
	getBody := readBody(t, getResp)
	if getResp.StatusCode != http.StatusOK || !strings.Contains(getBody, `value="bob"`) {
		t.Fatalf("GET /system/identify-user status = %d", getResp.StatusCode)
	}

	// Start -> ProvideCode
	startResp := postForm(t, client, panel.server.URL+"/system/identify-user", origin, url.Values{
		"csrf":      {csrf},
		"target_id": {"bob"},
		"action":    {"start"},
	})
	startBody := readBody(t, startResp)
	if startResp.StatusCode != http.StatusOK || !strings.Contains(startBody, "004219") || !strings.Contains(startBody, "30 seconds") {
		t.Fatalf("start response unexpected: %d\n%s", startResp.StatusCode, startBody)
	}

	// DisplayCode -> WaitForCode
	dispResp := postForm(t, client, panel.server.URL+"/system/identify-user", origin, url.Values{
		"csrf":      {csrf},
		"target_id": {"bob"},
		"action":    {"display"},
	})
	dispBody := readBody(t, dispResp)
	if dispResp.StatusCode != http.StatusOK || !strings.Contains(dispBody, "read their verification code") {
		t.Fatalf("display response unexpected: %d", dispResp.StatusCode)
	}

	// Submit valid code -> Success
	okResp := postForm(t, client, panel.server.URL+"/system/identify-user", origin, url.Values{
		"csrf":      {csrf},
		"target_id": {"bob"},
		"action":    {"submit"},
		"totp":      {"123456"},
	})
	okBody := readBody(t, okResp)
	if okResp.StatusCode != http.StatusOK || !strings.Contains(okBody, "Verification succeeded!") {
		t.Fatalf("submit success response unexpected: %d", okResp.StatusCode)
	}

	// Submit wrong code -> CodeFailure
	failResp := postForm(t, client, panel.server.URL+"/system/identify-user", origin, url.Values{
		"csrf":      {csrf},
		"target_id": {"bob"},
		"action":    {"submit"},
		"totp":      {"999999"},
	})
	failBody := readBody(t, failResp)
	if failResp.StatusCode != http.StatusOK || !strings.Contains(failBody, "Verification code invalid.") {
		t.Fatalf("submit failure response unexpected: %d", failResp.StatusCode)
	}

	// Unavailable target
	unavailResp := postForm(t, client, panel.server.URL+"/system/identify-user", origin, url.Values{
		"csrf":      {csrf},
		"target_id": {"charlie"},
		"action":    {"start"},
	})
	unavailBody := readBody(t, unavailResp)
	if unavailResp.StatusCode != http.StatusOK || !strings.Contains(unavailBody, "Identity verification unavailable.") {
		t.Fatalf("unavailable response unexpected: %d", unavailResp.StatusCode)
	}

	// Validation error on bad TOTP
	badCodeResp := postForm(t, client, panel.server.URL+"/system/identify-user", origin, url.Values{
		"csrf":      {csrf},
		"target_id": {"bob"},
		"action":    {"submit"},
		"totp":      {"abc"},
	})
	_ = readBody(t, badCodeResp)
	if badCodeResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad totp status = %d, want 400", badCodeResp.StatusCode)
	}

	// Bad CSRF rejected
	badCSRF := postForm(t, client, panel.server.URL+"/system/identify-user", origin, url.Values{
		"csrf":      {"wrong"},
		"target_id": {"bob"},
		"action":    {"start"},
	})
	_ = readBody(t, badCSRF)
	if badCSRF.StatusCode != http.StatusForbidden {
		t.Fatalf("bad csrf status = %d, want 403", badCSRF.StatusCode)
	}

	// Verify audit log contains person.identify_user with outcomes and NEVER leaks TOTP codes (padded or unpadded).
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	var outcomes []string
	for _, line := range lines {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal audit event %q: %v", line, err)
		}
		if ev.Action == "person.identify_user" {
			outcomes = append(outcomes, ev.Metadata["outcome"])
		}
		fields := []string{ev.Action, ev.TargetType, ev.TargetID, ev.Result, ev.APICategory}
		for k, v := range ev.Metadata {
			fields = append(fields, k, v)
		}
		for _, field := range fields {
			for _, secret := range []string{"123456", "999999", "004219", "4219"} {
				if strings.Contains(field, secret) {
					t.Fatalf("audit event field %q leaked TOTP code %q (event=%+v)", field, secret, ev)
				}
			}
		}
	}
	wantOutcomes := []string{
		"ProvideCode",
		"WaitForCode",
		"Success",
		"CodeFailure",
		"IdentityVerificationUnavailable",
	}
	if len(outcomes) != len(wantOutcomes) {
		t.Fatalf("person.identify_user outcomes = %v, want %v", outcomes, wantOutcomes)
	}
	for i := range wantOutcomes {
		if outcomes[i] != wantOutcomes[i] {
			t.Fatalf("outcome[%d] = %q, want %q (all=%v)", i, outcomes[i], wantOutcomes[i], outcomes)
		}
	}
}
