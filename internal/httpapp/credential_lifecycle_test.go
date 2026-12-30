package httpapp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/audit"
	"github.com/Lochnair/kanidm-admin/v2/internal/credentialupdate"
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func createTestFlow(t *testing.T, p testPanel, ownerSessionID, targetID, token string) {
	t.Helper()
	_, err := p.app.flows.Create(credentialupdate.CreateInput{
		OwnerSessionID:    ownerSessionID,
		OperatorUUID:      "op-uuid",
		OperatorPrincipal: "admin@example.test",
		TargetID:          targetID,
		SessionToken:      domain.CUSessionToken{Token: token},
	})
	if err != nil {
		t.Fatalf("create flow: %v", err)
	}
}

func TestSessionDeleteCancelsActiveFlowAsync(t *testing.T) {
	started := make(chan string, 1)
	release := make(chan struct{})
	finished := make(chan struct{}, 1)

	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/credential/_cancel" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		started <- body.Token
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "null")
		finished <- struct{}{}
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()

	sess, err := p.store.NewSession("uat-1", "u-1", "alice", "Alice")
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	createTestFlow(t, p, sess.ID, "bob", "cu-token-bob")

	// Delete must return immediately without blocking on the remote cancel HTTP call.
	deleted := make(chan struct{})
	go func() {
		p.store.Delete(sess.ID)
		close(deleted)
	}()
	select {
	case <-deleted:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("session.Store.Delete blocked on remote credential cancel")
	}

	if p.app.flows.Len() != 0 {
		close(release)
		t.Fatalf("expected flow to be removed locally, got %d", p.app.flows.Len())
	}

	select {
	case tok := <-started:
		if tok != "cu-token-bob" {
			close(release)
			t.Fatalf("unexpected cancelled token %q", tok)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("timed out waiting for async remote cancel request")
	}

	close(release)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for remote cancel to finish")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p.app.CloseCredentialFlows(ctx)
}

func TestCloseCredentialFlowsWaitsForInFlightDeleteHook(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var completed sync.WaitGroup
	completed.Add(1)

	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/credential/_cancel" {
			http.NotFound(w, r)
			return
		}
		started <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "null")
		completed.Done()
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()

	sess, err := p.store.NewSession("uat-1", "u-1", "alice", "Alice")
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	createTestFlow(t, p, sess.ID, "bob", "cu-token-inflight")

	p.store.Delete(sess.ID)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("timed out waiting for delete-hook cancel to start")
	}

	closed := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		p.app.CloseCredentialFlows(ctx)
		close(closed)
	}()

	select {
	case <-closed:
		close(release)
		t.Fatal("CloseCredentialFlows returned before in-flight delete hook finished")
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("CloseCredentialFlows did not return after in-flight delete hook finished")
	}
	completed.Wait()
}

func TestCloseCredentialFlowsRespectsContextTimeout(t *testing.T) {
	started := make(chan struct{}, 1)
	reqCancelled := make(chan struct{}, 1)
	release := make(chan struct{})

	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/credential/_cancel" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-r.Context().Done():
			reqCancelled <- struct{}{}
		case <-release:
		}
	}))
	defer ks.Close()
	defer close(release)

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()

	sess, err := p.store.NewSession("uat-1", "u-1", "alice", "Alice")
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	createTestFlow(t, p, sess.ID, "bob", "cu-token-stuck")

	p.store.Delete(sess.ID)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for delete-hook cancel to start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	p.app.CloseCredentialFlows(ctx)
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("CloseCredentialFlows did not respect context deadline: took %v", elapsed)
	}

	select {
	case <-reqCancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight delete-hook HTTP request was not cancelled on shutdown timeout")
	}
}

func TestCloseCredentialFlowsConcurrentSessionDeletesNoRace(t *testing.T) {
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/credential/_cancel" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, "null")
			return
		}
		http.NotFound(w, r)
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()

	const workers = 16
	sessions := make([]string, workers)
	for i := range workers {
		sess, err := p.store.NewSession("uat", "u", "alice", "Alice")
		if err != nil {
			t.Fatalf("new session: %v", err)
		}
		sessions[i] = sess.ID
		createTestFlow(t, p, sess.ID, "target", "cu-token")
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, id := range sessions {
		wg.Add(1)
		go func(sessionID string) {
			defer wg.Done()
			<-start
			p.store.Delete(sessionID)
		}(id)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		p.app.CloseCredentialFlows(ctx)
	}()

	close(start)
	wg.Wait()

	if p.app.flows.Len() != 0 {
		t.Fatalf("expected all flows to be cleared, got %d remaining", p.app.flows.Len())
	}
}

func TestEnqueueSessionFlowCancelQueueSaturationNonBlocking(t *testing.T) {
	started := make(chan struct{}, maxConcurrentFlowCancels)
	release := make(chan struct{})

	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/credential/_cancel" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "null")
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()

	// Occupy all fixed workers.
	for range maxConcurrentFlowCancels {
		sess, err := p.store.NewSession("uat", "u", "alice", "Alice")
		if err != nil {
			t.Fatalf("new session: %v", err)
		}
		createTestFlow(t, p, sess.ID, "busy-target", "cu-token")
		p.store.Delete(sess.ID)
	}
	for range maxConcurrentFlowCancels {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("timed out waiting for workers to become busy")
		}
	}

	// Fill the bounded queue plus overflow; every Delete must return immediately without blocking.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range flowCancelQueueSize + 5 {
			sess, err := p.store.NewSession("uat", "u", "alice", "Alice")
			if err != nil {
				t.Errorf("new session: %v", err)
				return
			}
			createTestFlow(t, p, sess.ID, "overflow-target", "cu-token")
			p.store.Delete(sess.ID)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("Delete blocked when cancel queue was saturated")
	}

	if !strings.Contains(p.logs.String(), "credential update cancel queue full") {
		close(release)
		t.Fatalf("expected queue-full warning log, got:\n%s", p.logs.String())
	}

	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.app.CloseCredentialFlows(ctx)
}

func TestCleanupCancelUnaffectedByCloseCredentialFlows(t *testing.T) {
	cancelled := make(chan string, 1)
	ks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/credential/_cancel" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		cancelled <- body.Token
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "null")
	}))
	defer ks.Close()

	p := newPanel(t, ks.URL, audit.New("", true))
	defer p.server.Close()

	// Close delete-hook workers first (mirroring main.go calling CloseCredentialFlows before closing stopCleanup).
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p.app.CloseCredentialFlows(ctx)

	// Cleanup callback must still be able to complete its remote cancellation.
	p.app.cancelFlow(credentialupdate.Flow{
		TargetID:     "cleanup-target",
		SessionToken: domain.CUSessionToken{Token: "cu-token-cleanup"},
	})

	select {
	case tok := <-cancelled:
		if tok != "cu-token-cleanup" {
			t.Fatalf("unexpected token %q", tok)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup cancel did not complete after CloseCredentialFlows")
	}
}
