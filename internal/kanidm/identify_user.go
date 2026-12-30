package kanidm

import (
	"context"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

// IdentifyUser calls POST /v1/person/{id}/_identify/_user with a Kanidm 1.12.4
// IdentifyUserRequest and returns the decoded IdentifyUserResponse.
func (c *Client) IdentifyUser(ctx context.Context, token, id string, req domain.IdentifyUserRequest) (*domain.IdentifyUserResponse, error) {
	var resp domain.IdentifyUserResponse
	_, err := c.do(ctx, http.MethodPost, "/v1/person/"+escape(id)+"/_identify/_user", token, req, &resp)
	if err != nil {
		return nil, err
	}
	return &resp, nil
}
