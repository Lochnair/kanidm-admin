package credentialupdate

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestStoreIsolationAndLifecycle(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(10*time.Minute, 30*time.Minute)
	s.now = func() time.Time { return now }
	alice, err := s.Create(CreateInput{OwnerSessionID: "alice", TargetID: "person-a", SessionToken: domain.CUSessionToken{Token: "cu-a"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(alice.ID) < 43 {
		t.Fatal("flow ID has less than 256 bits of encoded entropy")
	}
	if _, err = s.Get("bob", alice.ID); !errors.Is(err, ErrWrongOwner) {
		t.Fatalf("cross-session get: %v", err)
	}
	if _, err = s.Create(CreateInput{OwnerSessionID: "alice", TargetID: "person-a"}); !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("duplicate flow: %v", err)
	}
	bob, err := s.Create(CreateInput{OwnerSessionID: "bob", TargetID: "person-b", SessionToken: domain.CUSessionToken{Token: "cu-b"}})
	if err != nil {
		t.Fatal(err)
	}
	status := domain.CUStatus{CanCommit: true}
	if _, err = s.SetStatus("alice", alice.ID, status, "password", false); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get("alice", alice.ID)
	if !got.Dirty || !got.Status.CanCommit {
		t.Fatal("dirty status not retained")
	}
	now = now.Add(11 * time.Minute)
	expired := s.Cleanup()
	if len(expired) != 2 {
		t.Fatalf("expired %d flows", len(expired))
	}
	if s.Len() != 0 {
		t.Fatal("expired flows retained")
	}
	_ = bob
}

func TestStoreConcurrentAccess(t *testing.T) {
	s := NewStore(time.Hour, time.Hour)
	flow, err := s.Create(CreateInput{OwnerSessionID: "alice", TargetID: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_, _ = s.Get("alice", flow.ID)
				_, _ = s.SetStatus("alice", flow.ID, domain.CUStatus{CanCommit: j%2 == 0}, "password", false)
				_ = s.Len()
			}
		}()
	}
	wg.Wait()
	if _, err := s.Get("alice", flow.ID); err != nil {
		t.Fatal(err)
	}
}

func TestStoreDeleteOwnedDoesNotCrossSessions(t *testing.T) {
	s := NewStore(time.Hour, time.Hour)
	a, _ := s.Create(CreateInput{OwnerSessionID: "alice", TargetID: "a"})
	b, _ := s.Create(CreateInput{OwnerSessionID: "bob", TargetID: "b"})
	if got := s.DeleteOwned("alice"); len(got) != 1 || got[0].ID != a.ID {
		t.Fatalf("deleted wrong flows: %#v", got)
	}
	if _, err := s.Get("bob", b.ID); err != nil {
		t.Fatalf("Bob flow affected: %v", err)
	}
}

func TestExpiredFlowCanBeTakenForRemoteCancellation(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(time.Minute, time.Hour)
	s.now = func() time.Time { return now }
	flow, _ := s.Create(CreateInput{OwnerSessionID: "alice", TargetID: "alice", SessionToken: domain.CUSessionToken{Token: "remote-token"}})
	now = now.Add(2 * time.Minute)
	if _, err := s.Get("alice", flow.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("get: %v", err)
	}
	expired, err := s.TakeExpired("alice", flow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if expired.SessionToken.Token != "remote-token" {
		t.Fatal("token unavailable for cancellation")
	}
	if s.Len() != 0 {
		t.Fatal("expired flow retained")
	}
}

func TestStoreAbsoluteExpiryIgnoresRecentActivity(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewStore(10*time.Minute, 30*time.Minute)
	s.now = func() time.Time { return now }
	flow, err := s.Create(CreateInput{OwnerSessionID: "alice", TargetID: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		now = now.Add(9 * time.Minute)
		if _, err := s.Get("alice", flow.ID); err != nil {
			t.Fatalf("flow expired before absolute deadline: %v", err)
		}
	}
	now = now.Add(4 * time.Minute)
	if _, err := s.Get("alice", flow.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("absolute expiry: %v", err)
	}
}
