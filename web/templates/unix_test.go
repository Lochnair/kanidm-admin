package templates

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestUnixAccountCardRenders(t *testing.T) {
	assertComponentRenders(t, UnixAccountCard("person", "alice", domain.UnixAccountAttributes{}, "csrf"))
	gid := uint32(10001)
	var out bytes.Buffer
	if err := UnixAccountCard("service_account", "svc", domain.UnixAccountAttributes{Enabled: true, GIDNumber: &gid}, "csrf").Render(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `action="/service-accounts/svc/unix/reset-gid"`) {
		t.Fatalf("missing service account GID reset form:\n%s", out.String())
	}
}
