package kanidm

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestOAuth2ClientPayloads(t *testing.T) {
	client, capture := newRequestCapture(t)
	ctx := context.Background()
	input := domain.CreateOAuth2ClientInput{Name: "app", DisplayName: "App", LandingURL: "https://app.example/"}
	if err := client.CreatePublicOAuth2Client(ctx, "alice-uat", input); err != nil {
		t.Fatal(err)
	}
	if err := client.CreateConfidentialOAuth2Client(ctx, "alice-uat", input); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2ScopeMap(ctx, "alice-uat", "app", "group", []string{"openid", "custom"}); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2SupplementalScopeMap(ctx, "alice-uat", "app", "group", []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2ClaimJoin(ctx, "alice-uat", "app", "roles", "array"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2ClaimMap(ctx, "alice-uat", "app", "roles", "group", []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearOAuth2RefreshTokenExpiry(ctx, "alice-uat", "app"); err != nil {
		t.Fatal(err)
	}
	if err := client.ResetOAuth2BasicSecret(ctx, "alice-uat", "app"); err != nil {
		t.Fatal(err)
	}
	joined := capture.joined()
	requireCaptured(t, joined,
		"POST /v1/oauth2/_public",
		"POST /v1/oauth2/_basic",
		"POST /v1/oauth2/app/_scopemap/group",
		"POST /v1/oauth2/app/_sup_scopemap/group",
		"POST /v1/oauth2/app/_claimmap/roles/group",
		`DELETE /v1/oauth2/app/_attr/oauth2_refresh_token_expiry Bearer alice-uat []`,
		`PATCH /v1/oauth2/app Bearer alice-uat {"attrs":{"oauth2_rs_basic_secret":[]}}`,
	)
	if !strings.Contains(joined, `"oauth2_strict_redirect_uri":["true"]`) {
		t.Fatalf("payload mismatch:\n%s", joined)
	}
}

func TestUpdateOAuth2ClientSendsOnlyPopulatedAttributes(t *testing.T) {
	client, capture := newRequestCapture(t)
	input := domain.UpdateOAuth2ClientInput{DisplayName: "Changed"}
	if err := client.UpdateOAuth2Client(context.Background(), "alice-uat", "public-app", input); err != nil {
		t.Fatal(err)
	}

	capture.mu.Lock()
	calls := append([]capturedRequest(nil), capture.calls...)
	capture.mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("captured %d requests, want 1", len(calls))
	}
	if calls[0].Method != "PATCH" || calls[0].Path != "/v1/oauth2/public-app" {
		t.Fatalf("request %s %s", calls[0].Method, calls[0].Path)
	}
	var body domain.Entry
	if err := json.Unmarshal([]byte(calls[0].Body), &body); err != nil {
		t.Fatal(err)
	}
	want := domain.Entry{Attrs: map[string][]string{"displayname": {"Changed"}}}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("body %#v, want %#v", body, want)
	}
}

func TestUpdateOAuth2ClientRejectsEmptyUpdateWithoutRequest(t *testing.T) {
	client, capture := newRequestCapture(t)
	if err := client.UpdateOAuth2Client(context.Background(), "alice-uat", "app", domain.UpdateOAuth2ClientInput{}); err == nil {
		t.Fatal("empty update succeeded")
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.calls) != 0 {
		t.Fatalf("empty update sent %d requests", len(capture.calls))
	}
}
