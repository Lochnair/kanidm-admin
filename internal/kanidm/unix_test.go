package kanidm

import (
	"context"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"strings"
	"testing"
)

func TestUnixExtensionEndpoints(t *testing.T) {
	client, capture := newRequestCapture(t)
	if err := client.ExtendGroupUnix(context.Background(), "alice-uat", "users", domain.GroupUnixExtend{}); err != nil {
		t.Fatal(err)
	}
	if err := client.ResetServiceAccountUnixGID(context.Background(), "alice-uat", "svc"); err != nil {
		t.Fatal(err)
	}
	requireCaptured(t, capture.joined(),
		"POST /v1/group/users/_unix",
		"DELETE /v1/service_account/svc/_attr/gidnumber Bearer alice-uat []",
	)
}
func TestForbiddenEndpointsAreUnused(t *testing.T) {
	client, capture := newRequestCapture(t)
	_ = client.ExtendGroupUnix(context.Background(), "alice-uat", "users", domain.GroupUnixExtend{})
	joined := capture.joined()
	for _, forbidden := range []string{"/v1/raw/", "/v1/schema/", "/v1/system/", "/v1/domain/", "/v1/sync_account/", "/scim/v1/", "/_credential/_generate", "/_unix/_credential"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("forbidden endpoint %s", forbidden)
		}
	}
}
