package httpapp

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
	"testing"
	"time"
)

func TestRecentAuthenticationIsPerSession(t *testing.T) {
	store := session.New(time.Hour, time.Hour, time.Minute)
	alice, _ := store.NewSession("a", "a", "a", "a")
	bob, _ := store.NewSession("b", "b", "b", "b")
	store.MarkRecentAuth(alice.ID)
	if !store.IsRecentAuth(alice.ID, recentAuthWindow) || store.IsRecentAuth(bob.ID, recentAuthWindow) {
		t.Fatal("recent-auth state crossed sessions")
	}
}
