package kanidm

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestExplicitPayloadsTokensAndNoRawRoutes(t *testing.T) {
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(body))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "null")
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	ctx := t.Context()
	if err := client.CreatePerson(ctx, "alice-uat", domain.CreatePersonInput{Name: "newperson", DisplayName: "New Person"}); err != nil {
		t.Fatal(err)
	}
	if err := client.UpdatePerson(ctx, "alice-uat", "newperson", domain.UpdatePersonInput{DisplayName: "Updated"}); err != nil {
		t.Fatal(err)
	}
	if err := client.AddGroupMember(ctx, "alice-uat", "admins", "newperson"); err != nil {
		t.Fatal(err)
	}
	if err := client.CreateGroup(ctx, "alice-uat", domain.CreateGroupInput{Name: "newgroup"}); err != nil {
		t.Fatal(err)
	}
	if err := client.RemoveGroupMember(ctx, "alice-uat", "admins", "newperson"); err != nil {
		t.Fatal(err)
	}
	legal := "New Person Legal"
	emails := []string{"primary@example.test", "alias@example.test"}
	if err := client.UpdatePerson(ctx, "alice-uat", "newperson", domain.UpdatePersonInput{
		Name:        "renamedperson",
		DisplayName: "Renamed Person",
		LegalName:   &legal,
		Emails:      &emails,
	}); err != nil {
		t.Fatal(err)
	}
	emptyLegal := ""
	emptyEmails := []string{}
	if err := client.UpdatePerson(ctx, "alice-uat", "renamedperson", domain.UpdatePersonInput{
		LegalName: &emptyLegal,
		Emails:    &emptyEmails,
	}); err != nil {
		t.Fatal(err)
	}
	if err := client.SetPersonValidFrom(ctx, "alice-uat", "renamedperson", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearPersonValidFrom(ctx, "alice-uat", "renamedperson"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetPersonExpireAt(ctx, "alice-uat", "renamedperson", "1970-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearPersonExpireAt(ctx, "alice-uat", "renamedperson"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetGroupDescription(ctx, "alice-uat", "newgroup", "Team"); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearGroupDescription(ctx, "alice-uat", "newgroup"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetGroupEmails(ctx, "alice-uat", "newgroup", []string{"team@example.test"}); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearGroupEmails(ctx, "alice-uat", "newgroup"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetGroupManagedBy(ctx, "alice-uat", "newgroup", "admins"); err != nil {
		t.Fatal(err)
	}
	if err := client.RenameGroup(ctx, "alice-uat", "newgroup", "teamgroup"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteGroup(ctx, "alice-uat", "teamgroup"); err != nil {
		t.Fatal(err)
	}
	if err := client.ReviveRecycleBinEntry(ctx, "alice-uat", "teamgroup"); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(requests, "\n")
	if strings.Contains(joined, "/v1/raw/") {
		t.Fatal("raw endpoint called")
	}
	for _, want := range []string{
		`POST /v1/person Bearer alice-uat {"attrs":{"displayname":["New Person"],"name":["newperson"]}}`,
		`PATCH /v1/person/newperson Bearer alice-uat {"attrs":{"displayname":["Renamed Person"],"legalname":["New Person Legal"],"mail":["primary@example.test","alias@example.test"],"name":["renamedperson"]}}`,
		`PATCH /v1/person/renamedperson Bearer alice-uat {"attrs":{"legalname":[],"mail":[]}}`,
		`PUT /v1/person/renamedperson/_attr/account_valid_from Bearer alice-uat ["2026-01-01T00:00:00Z"]`,
		`DELETE /v1/person/renamedperson/_attr/account_valid_from Bearer alice-uat []`,
		`PUT /v1/person/renamedperson/_attr/account_expire Bearer alice-uat ["1970-01-01T00:00:00Z"]`,
		`DELETE /v1/person/renamedperson/_attr/account_expire Bearer alice-uat []`,
		`DELETE /v1/group/admins/_attr/member Bearer alice-uat`,
		`POST /v1/group Bearer alice-uat {"attrs":{"name":["newgroup"]}}`,
		`PUT /v1/group/newgroup/_attr/description Bearer alice-uat ["Team"]`,
		`DELETE /v1/group/newgroup/_attr/description Bearer alice-uat []`,
		`PUT /v1/group/newgroup/_attr/mail Bearer alice-uat ["team@example.test"]`,
		`DELETE /v1/group/newgroup/_attr/mail Bearer alice-uat []`,
		`PUT /v1/group/newgroup/_attr/entry_managed_by Bearer alice-uat ["admins"]`,
		`PUT /v1/group/newgroup/_attr/name Bearer alice-uat ["teamgroup"]`,
		`DELETE /v1/group/teamgroup Bearer alice-uat []`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
	if last := requests[len(requests)-1]; last != "POST /v1/recycle_bin/teamgroup/_revive Bearer alice-uat " {
		t.Fatalf("revive request %q, want empty body", last)
	}
}

func TestPermissionDeniedIsCategorizedAndCapturesErrorCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `"accessdenied"`)
	}))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	_, err := client.ListPeople(t.Context(), "uat")
	if !IsCategory(err, PermissionDenied) {
		t.Fatalf("unexpected error: %v", err)
	}
	if apiErr, ok := err.(*APIError); !ok || apiErr.Code != "accessdenied" {
		t.Fatalf("expected error code accessdenied, got %#v", err)
	}
}
