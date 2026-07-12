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
	joined := strings.Join(requests, "\n")
	if strings.Contains(joined, "/v1/raw/") {
		t.Fatal("raw endpoint called")
	}
	if !strings.Contains(joined, `POST /v1/person Bearer alice-uat {"attrs":{"displayname":["New Person"],"name":["newperson"]}}`) {
		t.Fatalf("unexpected create payload:\n%s", joined)
	}
	if !strings.Contains(joined, "DELETE /v1/group/admins/_attr/member Bearer alice-uat") {
		t.Fatalf("wrong membership operation:\n%s", joined)
	}
	if !strings.Contains(joined, `POST /v1/group Bearer alice-uat {"attrs":{"name":["newgroup"]}}`) {
		t.Fatalf("unexpected group create payload:\n%s", joined)
	}
}

func TestPermissionDeniedIsCategorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) }))
	defer srv.Close()
	client, _ := New(srv.URL, "", false)
	_, err := client.ListPeople(t.Context(), "uat")
	if !IsCategory(err, PermissionDenied) {
		t.Fatalf("unexpected error: %v", err)
	}
}
