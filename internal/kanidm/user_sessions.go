package kanidm

import (
	"context"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) ListUserSessions(ctx context.Context, uat, accountID string) ([]domain.UatStatus, error) {
	var out []domain.UatStatus
	_, err := c.do(ctx, http.MethodGet, "/v1/account/"+escape(accountID)+"/_user_auth_token", uat, nil, &out)
	return out, err
}
func (c *Client) RevokeUserSession(ctx context.Context, uat, accountID, sessionID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/account/"+escape(accountID)+"/_user_auth_token/"+escape(sessionID), uat, nil, nil)
	return err
}
func (c *Client) CurrentUAT(ctx context.Context, uat string) (domain.CurrentUAT, error) {
	var out domain.CurrentUAT
	_, err := c.do(ctx, http.MethodGet, "/v1/self/_uat", uat, nil, &out)
	return out, err
}
