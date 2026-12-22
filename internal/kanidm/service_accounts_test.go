package kanidm

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestServiceAccountPayloads(t *testing.T) {
	client, capture := newRequestCapture(t)
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := client.CreateServiceAccount(context.Background(), "bob-uat", domain.CreateServiceAccountInput{Name: "svc", DisplayName: "Service", ManagedBy: "admins"}); err != nil {
		t.Fatal(err)
	}
	secret, err := client.CreateServiceAccountToken(context.Background(), "bob-uat", "svc", domain.CreateServiceAccountTokenInput{Label: "backup", Expiry: &exp})
	if err != nil || secret != "one-time-token" {
		t.Fatalf("token: %q %v", secret, err)
	}
	emails := []string{"svc@example.test"}
	if err := client.UpdateServiceAccount(context.Background(), "bob-uat", "svc", domain.UpdateServiceAccountInput{Name: "svc-renamed", DisplayName: "Renamed", ManagedBy: "ops", Emails: &emails}); err != nil {
		t.Fatal(err)
	}
	if err := client.SetServiceAccountValidFrom(context.Background(), "bob-uat", "svc-renamed", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearServiceAccountExpireAt(context.Background(), "bob-uat", "svc-renamed"); err != nil {
		t.Fatal(err)
	}
	joined := capture.joined()
	requireCaptured(t, joined,
		"POST /v1/service_account Bearer bob-uat",
		fmt.Sprintf(`"expiry":%d`, exp.Unix()),
		`PATCH /v1/service_account/svc Bearer bob-uat {"attrs":{"displayname":["Renamed"],"entry_managed_by":["ops"],"mail":["svc@example.test"],"name":["svc-renamed"]}}`,
		`PUT /v1/service_account/svc-renamed/_attr/account_valid_from Bearer bob-uat ["2026-01-01T00:00:00Z"]`,
		`DELETE /v1/service_account/svc-renamed/_attr/account_expire Bearer bob-uat []`,
	)
	if !strings.Contains(joined, `"entry_managed_by":["admins"]`) || !strings.Contains(joined, `"read_write":false`) {
		t.Fatalf("payload mismatch:\n%s", joined)
	}
}
