package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"testing"
)

func TestUnixAccountCardRenders(t *testing.T) {
	assertComponentRenders(t, UnixAccountCard("person", "alice", domain.UnixAccountAttributes{}, "csrf"))
}
