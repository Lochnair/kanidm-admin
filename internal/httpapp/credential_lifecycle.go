package httpapp

import (
	"context"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/credentialupdate"
)

func (a *App) cancelFlow(flow credentialupdate.Flow) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
func (a *App) RunCredentialCleanup(stop <-chan struct{}) { a.flows.RunCleanup(stop, a.cancelFlow) }
func (a *App) CloseCredentialFlows(ctx context.Context) {
	flows := a.flows.DeleteAll()
	for _, flow := range flows {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = a.client.CancelCredentialUpdate(ctx, flow.SessionToken)
	}
}
