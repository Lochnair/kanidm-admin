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

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
)

func TestPersonEditEmailsLegalNameRenameAndValidity(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/person/ksvee" {
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":               {"u-ksvee"},
				"name":               {"ksvee"},
				"displayname":        {"K Svee"},
				"account_valid_from": {"2026-01-01T00:00:00Z"},
			}})
			return
		}
		io.WriteString(w, "null")
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")

	// Update displayname, legalname, emails, and rename.
	form := url.Values{
		"csrf":        {item.CSRF},
		"name":        {"ksvee2"},
		"displayname": {"K Svee"},
		"legalname":   {"K Svee Legal"},
		"emails":      {"primary@example.test\nalias@example.test"},
	}
	resp := postForm(t, client, p.server.URL+"/people/ksvee/edit", p.cfg.Origin(), form)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/ksvee2?flash=Person+updated" {
		t.Fatalf("person edit response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Reject invalid email address.
	badForm := url.Values{"csrf": {item.CSRF}, "displayname": {"K Svee"}, "emails": {"not-an-email"}}
	resp = postForm(t, client, p.server.URL+"/people/ksvee/edit", p.cfg.Origin(), badForm)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid email status %d", resp.StatusCode)
	}

	// Validity requires recent auth.
	resp = postForm(t, client, p.server.URL+"/people/ksvee/validity", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"lock"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("expected reauth redirect for validity, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Lock immediately (epoch) and save validity.
	p.store.MarkRecentAuth(item.ID)
	resp = postForm(t, client, p.server.URL+"/people/ksvee/validity", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "action": {"lock"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/ksvee?flash=Account+locked+immediately" {
		t.Fatalf("lock response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp = postForm(t, client, p.server.URL+"/people/ksvee/validity", p.cfg.Origin(), url.Values{
		"csrf":       {item.CSRF},
		"action":     {"save"},
		"valid_from": {""},
		"expire_at":  {"2027-06-01T00:00:00Z"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/people/ksvee?flash=Account+validity+updated" {
		t.Fatalf("save validity response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	mu.Lock()
	joined := strings.Join(calls, "\n")
	mu.Unlock()
	for _, want := range []string{
		`PATCH /v1/person/ksvee {"attrs":{"displayname":["K Svee"],"legalname":["K Svee Legal"],"mail":["primary@example.test","alias@example.test"],"name":["ksvee2"]}}`,
		`PUT /v1/person/ksvee/_attr/account_expire ["1970-01-01T00:00:00Z"]`,
		`DELETE /v1/person/ksvee/_attr/account_valid_from []`,
		`PUT /v1/person/ksvee/_attr/account_expire ["2027-06-01T00:00:00Z"]`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestGroupEditAndDelete(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/group/devs" {
			json.NewEncoder(w).Encode(map[string]any{"attrs": map[string][]string{
				"uuid":        {"g-devs"},
				"name":        {"devs"},
				"description": {"Old"},
			}})
			return
		}
		io.WriteString(w, "null")
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()
	client := browser(t)
	item, _ := attachSession(t, p, client, "alice", "alice-uat")

	resp := postForm(t, client, p.server.URL+"/groups/devs/edit", p.cfg.Origin(), url.Values{
		"csrf":        {item.CSRF},
		"name":        {"engineering"},
		"description": {"Engineering team"},
		"emails":      {"eng@example.test"},
		"managed_by":  {"admins"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups/engineering?flash=Group+updated" {
		t.Fatalf("group edit response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Group delete requires recent auth and typed confirmation.
	resp = postForm(t, client, p.server.URL+"/groups/engineering/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"engineering"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/reauth?") {
		t.Fatalf("expected reauth redirect for group delete, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	p.store.MarkRecentAuth(item.ID)
	resp = postForm(t, client, p.server.URL+"/groups/engineering/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"wrong"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong confirmation status %d", resp.StatusCode)
	}
	resp = postForm(t, client, p.server.URL+"/groups/engineering/delete", p.cfg.Origin(), url.Values{"csrf": {item.CSRF}, "confirmation": {"engineering"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/groups?flash=Group+deleted" {
		t.Fatalf("group delete response %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	mu.Lock()
	joined := strings.Join(calls, "\n")
	mu.Unlock()
	descIdx := strings.Index(joined, `PUT /v1/group/devs/_attr/description ["Engineering team"]`)
	mailIdx := strings.Index(joined, `PUT /v1/group/devs/_attr/mail ["eng@example.test"]`)
	mgrIdx := strings.Index(joined, `PUT /v1/group/devs/_attr/entry_managed_by ["admins"]`)
	renameIdx := strings.Index(joined, `PUT /v1/group/devs/_attr/name ["engineering"]`)
	deleteIdx := strings.Index(joined, `DELETE /v1/group/engineering []`)
	if descIdx < 0 || mailIdx < 0 || mgrIdx < 0 || renameIdx < 0 || deleteIdx < 0 {
		t.Fatalf("missing expected group requests:\n%s", joined)
	}
	if !(descIdx < renameIdx && mailIdx < renameIdx && mgrIdx < renameIdx) {
		t.Fatalf("group rename must happen after other attribute updates:\n%s", joined)
	}
}
