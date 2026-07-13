package kanidm

import (
	"context"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"strings"
	"testing"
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
	joined := capture.joined()
	requireCaptured(t, joined, "POST /v1/oauth2/_public", "POST /v1/oauth2/_basic", "POST /v1/oauth2/app/_scopemap/group", "POST /v1/oauth2/app/_sup_scopemap/group", "POST /v1/oauth2/app/_claimmap/roles/group")
	if !strings.Contains(joined, `"oauth2_strict_redirect_uri":["true"]`) {
		t.Fatalf("payload mismatch:\n%s", joined)
	}
}
