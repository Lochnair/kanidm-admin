package kanidm

import (
	"context"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) ExtendPersonUnix(ctx context.Context, token, id string, input domain.AccountUnixExtend) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/person/"+escape(id)+"/_unix", token, input, nil)
	return err
}
func (c *Client) ExtendGroupUnix(ctx context.Context, token, id string, input domain.GroupUnixExtend) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/group/"+escape(id)+"/_unix", token, input, nil)
	return err
}
func (c *Client) ResetGroupUnixGID(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/gidnumber", token, []string{}, nil)
	return err
}
func (c *Client) ExtendServiceAccountUnix(ctx context.Context, token, id string, input domain.AccountUnixExtend) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/service_account/"+escape(id)+"/_unix", token, input, nil)
	return err
}
