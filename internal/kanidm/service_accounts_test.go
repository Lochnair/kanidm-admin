package kanidm

import (
	"context"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"strings"
	"testing"
	"time"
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
	joined := capture.joined()
	requireCaptured(t, joined, "POST /v1/service_account Bearer bob-uat")
	if !strings.Contains(joined, `"entry_managed_by":["admins"]`) || !strings.Contains(joined, `"read_write":false`) {
		t.Fatalf("payload mismatch:\n%s", joined)
	}
}
