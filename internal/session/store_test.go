package session

import (
	"testing"
	"time"
)

func TestIsolationExpiryAndDeletion(t *testing.T) {
	now := time.Now()
	s := New(time.Minute, time.Hour, time.Minute)
	s.now = func() time.Time { return now }
	alice, _ := s.NewSession("alice-token", "alice-uuid", "alice", "Alice")
	bob, _ := s.NewSession("bob-token", "bob-uuid", "bob", "Bob")
	if alice.ID == bob.ID || alice.CSRF == bob.CSRF {
		t.Fatal("session entropy collision")
	}
	if got, _ := s.Get(alice.ID); got.Token != "alice-token" {
		t.Fatal("Alice token mismatch")
	}
	if got, _ := s.Get(bob.ID); got.Token != "bob-token" {
		t.Fatal("Bob token mismatch")
	}
	s.Delete(alice.ID)
	if _, ok := s.Get(alice.ID); ok {
		t.Fatal("Alice session survived deletion")
	}
	if _, ok := s.Get(bob.ID); !ok {
		t.Fatal("deleting Alice affected Bob")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := s.Get(bob.ID); ok {
		t.Fatal("idle session did not expire")
	}
}

func TestDeleteHookIsScopedToDeletedAndExpiredSessions(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New(time.Minute, time.Hour, time.Minute)
	s.now = func() time.Time { return now }
	var deleted []string
	s.SetDeleteHook(func(item Session) { deleted = append(deleted, item.Principal) })
	alice, _ := s.NewSession("alice-token", "alice-uuid", "alice", "Alice")
	bob, _ := s.NewSession("bob-token", "bob-uuid", "bob", "Bob")
	s.Delete(alice.ID)
	if len(deleted) != 1 || deleted[0] != "alice" {
		t.Fatalf("unexpected explicit delete hooks: %#v", deleted)
	}
	now = now.Add(2 * time.Minute)
	if _, ok := s.Get(bob.ID); ok {
		t.Fatal("Bob did not expire")
	}
	if len(deleted) != 2 || deleted[1] != "bob" {
		t.Fatalf("unexpected expiry hooks: %#v", deleted)
	}
}
