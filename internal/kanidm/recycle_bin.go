package kanidm

import (
	"context"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) ListRecycleBin(ctx context.Context, uat string) ([]domain.RecycledEntry, error) {
	// Kanidm's generated OpenAPI declares POST for /v1/recycle_bin, while the
	// runtime router, Rust client, and server lifecycle tests all use GET.
	var entries []domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/recycle_bin", uat, nil, &entries)
	out := make([]domain.RecycledEntry, len(entries))
	for i, e := range entries {
		out[i] = domain.RecycledEntryFromEntry(e)
	}
	return out, err
}
func (c *Client) GetRecycleBinEntry(ctx context.Context, uat, id string) (*domain.RecycledEntry, error) {
	var entry *domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/recycle_bin/"+escape(id), uat, nil, &entry)
	if err != nil || entry == nil {
		return nil, err
	}
	out := domain.RecycledEntryFromEntry(*entry)
	return &out, nil
}
func (c *Client) ReviveRecycleBinEntry(ctx context.Context, uat, id string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/recycle_bin/"+escape(id)+"/_revive", uat, nil, nil)
	return err
}
