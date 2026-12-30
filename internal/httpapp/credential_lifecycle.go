package httpapp

import (
	"context"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/credentialupdate"
)

const (
	maxConcurrentFlowCancels = 8
	flowCancelQueueSize      = 256
)

func (a *App) startFlowCancelWorkers() {
	for range maxConcurrentFlowCancels {
		a.cancelWG.Add(1)
		go func() {
			defer a.cancelWG.Done()
			for flow := range a.cancelQueue {
				if a.cancelCtx.Err() != nil {
					return
				}
				a.cancelFlowWithContext(a.cancelCtx, flow)
			}
		}()
	}
}

func (a *App) cancelFlow(flow credentialupdate.Flow) {
	a.cancelFlowWithContext(context.Background(), flow)
}

func (a *App) cancelFlowWithContext(parent context.Context, flow credentialupdate.Flow) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	if err := a.client.CancelCredentialUpdate(ctx, flow.SessionToken); err != nil {
		a.logger.Warn("best-effort credential update cancellation failed", "target", flow.TargetID, "error", safeError(err))
	}
}

func (a *App) discardFlow(ctx context.Context, owner string, flow credentialupdate.Flow) {
	_ = a.client.CancelCredentialUpdate(ctx, flow.SessionToken)
	_, _ = a.flows.Delete(owner, flow.ID)
}

func (a *App) cancelFlowsForSession(sessionID string) {
	for _, flow := range a.flows.DeleteOwned(sessionID) {
		a.cancelFlow(flow)
	}
}

func (a *App) enqueueSessionFlowCancel(sessionID string) {
	a.cancelMu.Lock()
	defer a.cancelMu.Unlock()
	if a.cancelClosed {
		return
	}
	flows := a.flows.DeleteOwned(sessionID)
	for _, flow := range flows {
		select {
		case a.cancelQueue <- flow:
		default:
			a.logger.Warn("credential update cancel queue full; dropping best-effort remote cancellation", "target", flow.TargetID)
		}
	}
}

func (a *App) RunCredentialCleanup(stop <-chan struct{}) { a.flows.RunCleanup(stop, a.cancelFlow) }

func (a *App) CloseCredentialFlows(ctx context.Context) {
	a.cancelMu.Lock()
	alreadyClosed := a.cancelClosed
	if !a.cancelClosed {
		a.cancelClosed = true
		if a.cancelQueue != nil {
			close(a.cancelQueue)
		}
	}
	a.cancelMu.Unlock()

	defer func() {
		if a.cancelStop != nil {
			a.cancelStop()
		}
	}()

	flows := a.flows.DeleteAll()
	for _, flow := range flows {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = a.client.CancelCredentialUpdate(ctx, flow.SessionToken)
	}

	if alreadyClosed {
		return
	}

	done := make(chan struct{})
	go func() {
		a.cancelWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
