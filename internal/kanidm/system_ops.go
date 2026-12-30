package kanidm

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

// --- Outbound Message Queue ---

func (c *Client) ListMessages(ctx context.Context, token string) ([]domain.OutboundMessage, error) {
	var raw map[string]any
	_, err := c.do(ctx, http.MethodGet, "/scim/v1/Message", token, nil, &raw)
	if err != nil {
		return nil, err
	}
	return domain.ParseOutboundMessages(raw), nil
}

func (c *Client) GetMessage(ctx context.Context, token, id string) (*domain.OutboundMessage, error) {
	var raw map[string]any
	_, err := c.do(ctx, http.MethodGet, "/scim/v1/Message/"+escape(id), token, nil, &raw)
	if err != nil {
		return nil, err
	}
	msg, err := domain.ParseOutboundMessage(raw)
	if err != nil {
		return nil, &APIError{Category: Unexpected, Operation: "GET /scim/v1/Message/" + id, SafeMessage: "Kanidm returned an unexpected message payload"}
	}
	return &msg, nil
}

// MarkMessageSent marks a queued message as sent.
// Note: Kanidm 1.12.4 OpenAPI erroneously lists DELETE, but the server & CLI use POST.
func (c *Client) MarkMessageSent(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodPost, "/scim/v1/Message/"+escape(id)+"/_sent", token, json.RawMessage("null"), nil)
	return err
}

// ResendMessage marks a queued message for retransmission.
// Note: Kanidm 1.12.4 OpenAPI erroneously lists DELETE, but the server & CLI use POST.
func (c *Client) ResendMessage(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodPost, "/scim/v1/Message/"+escape(id)+"/_resend", token, json.RawMessage("null"), nil)
	return err
}

// SendTestMessage queues a test outbound message for the specified person.
// Note: Kanidm 1.12.4 CLI uses singular "/_message/_send_test" (OpenAPI lists plural "/_messages/_send_test").
func (c *Client) SendTestMessage(ctx context.Context, token, personID string) error {
	_, err := c.do(ctx, http.MethodGet, "/scim/v1/Person/"+escape(personID)+"/_message/_send_test", token, nil, nil)
	return err
}

// --- Client Applications ---
// Note: ListScimApplications lives in person_extras.go and is reused directly.

func (c *Client) GetScimApplication(ctx context.Context, token, id string) (*domain.ScimApplication, error) {
	var raw map[string]any
	_, err := c.do(ctx, http.MethodGet, "/scim/v1/Application/"+escape(id), token, nil, &raw)
	if err != nil {
		return nil, err
	}
	app, err := domain.ParseScimApplication(raw)
	if err != nil {
		return nil, &APIError{Category: Unexpected, Operation: "GET /scim/v1/Application/" + id, SafeMessage: "Kanidm returned an unexpected application payload"}
	}
	return &app, nil
}

func (c *Client) CreateScimApplication(ctx context.Context, token string, input domain.CreateApplicationInput) (*domain.ScimApplication, error) {
	payload := map[string]any{
		"name":         input.Name,
		"displayname":  input.DisplayName,
		"linked_group": map[string]string{"value": input.LinkedGroup},
	}
	var raw map[string]any
	_, err := c.do(ctx, http.MethodPost, "/scim/v1/Application", token, payload, &raw)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return &domain.ScimApplication{
			Name:        input.Name,
			DisplayName: input.DisplayName,
			LinkedGroup: input.LinkedGroup,
		}, nil
	}
	app, err := domain.ParseScimApplication(raw)
	if err != nil {
		return &domain.ScimApplication{
			Name:        input.Name,
			DisplayName: input.DisplayName,
			LinkedGroup: input.LinkedGroup,
		}, nil
	}
	return &app, nil
}

func (c *Client) DeleteScimApplication(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/scim/v1/Application/"+escape(id), token, nil, nil)
	return err
}

// --- External IDM Sync Accounts ---

func (c *Client) ListSyncAccounts(ctx context.Context, token string) ([]domain.SyncAccount, error) {
	var entries []domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/sync_account", token, nil, &entries)
	if err != nil {
		return nil, err
	}
	out := make([]domain.SyncAccount, 0, len(entries))
	for _, entry := range entries {
		acct, err := domain.SyncAccountFromEntry(entry)
		if err != nil {
			continue
		}
		out = append(out, acct)
	}
	domain.SortSyncAccounts(out)
	return out, nil
}

func (c *Client) GetSyncAccount(ctx context.Context, token, id string) (*domain.SyncAccount, error) {
	var entry *domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/sync_account/"+escape(id), token, nil, &entry)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, &APIError{Category: NotFound, Status: http.StatusNotFound, Operation: "GET /v1/sync_account/" + id, SafeMessage: "Sync account not found"}
	}
	acct, err := domain.SyncAccountFromEntry(*entry)
	if err != nil {
		return nil, &APIError{Category: Unexpected, Operation: "GET /v1/sync_account/" + id, SafeMessage: "Kanidm returned an unexpected sync account payload"}
	}
	return &acct, nil
}

func (c *Client) CreateSyncAccount(ctx context.Context, token, name, description string) error {
	attrs := map[string][]string{
		"name": {name},
	}
	if strings.TrimSpace(description) != "" {
		attrs["description"] = []string{strings.TrimSpace(description)}
	}
	_, err := c.do(ctx, http.MethodPost, "/v1/sync_account", token, domain.Entry{Attrs: attrs}, nil)
	return err
}

// GenerateSyncAccountToken creates a one-time bearer token for the sync account.
// Note: Kanidm 1.12.4 expects a JSON-encoded string label (Content-Type: application/json).
func (c *Client) GenerateSyncAccountToken(ctx context.Context, token, id, label string) (string, error) {
	var secret string
	_, err := c.do(ctx, http.MethodPost, "/v1/sync_account/"+escape(id)+"/_sync_token", token, label, &secret)
	if err != nil {
		return "", err
	}
	return secret, nil
}

func (c *Client) DestroySyncAccountToken(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/sync_account/"+escape(id)+"/_sync_token", token, nil, nil)
	return err
}

func (c *Client) GetSyncAccountCredentialPortal(ctx context.Context, token, id string) (string, error) {
	var values []string
	_, err := c.do(ctx, http.MethodGet, "/v1/sync_account/"+escape(id)+"/_attr/sync_credential_portal", token, nil, &values)
	if err != nil {
		return "", err
	}
	if len(values) == 0 {
		return "", nil
	}
	return strings.TrimSpace(values[0]), nil
}

// SetSyncAccountCredentialPortal sets or clears (when portalURL == "") the external credential portal URL.
// Note: Kanidm 1.12.4 OpenAPI erroneously lists POST, but the server & CLI use PUT.
func (c *Client) SetSyncAccountCredentialPortal(ctx context.Context, token, id, portalURL string) error {
	values := []string{}
	if strings.TrimSpace(portalURL) != "" {
		values = []string{strings.TrimSpace(portalURL)}
	}
	_, err := c.do(ctx, http.MethodPut, "/v1/sync_account/"+escape(id)+"/_attr/sync_credential_portal", token, values, nil)
	return err
}

func (c *Client) GetSyncAccountYieldAttributes(ctx context.Context, token, id string) ([]string, error) {
	var values []string
	_, err := c.do(ctx, http.MethodGet, "/v1/sync_account/"+escape(id)+"/_attr/sync_yield_authority", token, nil, &values)
	if err != nil {
		return nil, err
	}
	return values, nil
}

// SetSyncAccountYieldAttributes replaces the list of attributes yielded to Kanidm authority.
// Note: Kanidm 1.12.4 OpenAPI erroneously lists POST, but the server & CLI use PUT.
func (c *Client) SetSyncAccountYieldAttributes(ctx context.Context, token, id string, attrs []string) error {
	if attrs == nil {
		attrs = []string{}
	}
	_, err := c.do(ctx, http.MethodPut, "/v1/sync_account/"+escape(id)+"/_attr/sync_yield_authority", token, attrs, nil)
	return err
}

func (c *Client) ForceRefreshSyncAccount(ctx context.Context, token, id string) error {
	body := domain.Entry{
		Attrs: map[string][]string{
			"sync_cookie": {},
		},
	}
	_, err := c.do(ctx, http.MethodPatch, "/v1/sync_account/"+escape(id), token, body, nil)
	return err
}

func (c *Client) FinaliseSyncAccount(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodGet, "/v1/sync_account/"+escape(id)+"/_finalise", token, nil, nil)
	return err
}

func (c *Client) TerminateSyncAccount(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodGet, "/v1/sync_account/"+escape(id)+"/_terminate", token, nil, nil)
	return err
}
