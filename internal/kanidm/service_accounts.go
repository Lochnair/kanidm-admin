package kanidm

import (
	"context"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) ListServiceAccounts(ctx context.Context, token string) ([]domain.ServiceAccount, error) {
	var entries []domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/service_account", token, nil, &entries)
	if err != nil {
		return nil, err
	}
	out := make([]domain.ServiceAccount, 0, len(entries))
	for _, entry := range entries {
		item, err := domain.ServiceAccountFromEntry(entry)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}
func (c *Client) GetServiceAccount(ctx context.Context, token, id string) (*domain.ServiceAccount, error) {
	var entry *domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/service_account/"+escape(id), token, nil, &entry)
	if err != nil || entry == nil {
		return nil, err
	}
	item, err := domain.ServiceAccountFromEntry(*entry)
	return &item, err
}
func (c *Client) CreateServiceAccount(ctx context.Context, token string, input domain.CreateServiceAccountInput) error {
	body := domain.Entry{Attrs: map[string][]string{"name": {input.Name}, "displayname": {input.DisplayName}, "entry_managed_by": {input.ManagedBy}}}
	_, err := c.do(ctx, http.MethodPost, "/v1/service_account", token, body, nil)
	return err
}
func (c *Client) UpdateServiceAccount(ctx context.Context, token, id string, input domain.UpdateServiceAccountInput) error {
	attrs := map[string][]string{}
	if input.Name != "" {
		attrs["name"] = []string{input.Name}
	}
	if input.DisplayName != "" {
		attrs["displayname"] = []string{input.DisplayName}
	}
	if input.ManagedBy != "" {
		attrs["entry_managed_by"] = []string{input.ManagedBy}
	}
	if input.Emails != nil {
		if len(*input.Emails) == 0 {
			attrs["mail"] = []string{}
		} else {
			attrs["mail"] = append([]string(nil), (*input.Emails)...)
		}
	}
	_, err := c.do(ctx, http.MethodPatch, "/v1/service_account/"+escape(id), token, domain.Entry{Attrs: attrs}, nil)
	return err
}
func (c *Client) SetServiceAccountValidFrom(ctx context.Context, token, id, rfc3339 string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/service_account/"+escape(id)+"/_attr/account_valid_from", token, []string{rfc3339}, nil)
	return err
}
func (c *Client) ClearServiceAccountValidFrom(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/service_account/"+escape(id)+"/_attr/account_valid_from", token, []string{}, nil)
	return err
}
func (c *Client) SetServiceAccountExpireAt(ctx context.Context, token, id, rfc3339 string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/service_account/"+escape(id)+"/_attr/account_expire", token, []string{rfc3339}, nil)
	return err
}
func (c *Client) ClearServiceAccountExpireAt(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/service_account/"+escape(id)+"/_attr/account_expire", token, []string{}, nil)
	return err
}
func (c *Client) DeleteServiceAccount(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/service_account/"+escape(id), token, nil, nil)
	return err
}
func (c *Client) ListServiceAccountTokens(ctx context.Context, token, id string) ([]domain.ServiceAccountToken, error) {
	var result []domain.ServiceAccountToken
	_, err := c.do(ctx, http.MethodGet, "/v1/service_account/"+escape(id)+"/_api_token", token, nil, &result)
	return result, err
}
func (c *Client) CreateServiceAccountToken(ctx context.Context, token, id string, input domain.CreateServiceAccountTokenInput) (string, error) {
	var secret string
	_, err := c.do(ctx, http.MethodPost, "/v1/service_account/"+escape(id)+"/_api_token", token, input, &secret)
	return secret, err
}
func (c *Client) DeleteServiceAccountToken(ctx context.Context, token, id, tokenID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/service_account/"+escape(id)+"/_api_token/"+escape(tokenID), token, nil, nil)
	return err
}
func (c *Client) GetServiceAccountCredentialStatus(ctx context.Context, token, id string) (domain.CredentialStatus, error) {
	var out domain.CredentialStatus
	_, err := c.do(ctx, http.MethodGet, "/v1/service_account/"+escape(id)+"/_credential/_status", token, nil, &out)
	return out, err
}
func (c *Client) GenerateServiceAccountPassword(ctx context.Context, token, id string) (string, error) {
	var secret *string
	_, err := c.do(ctx, http.MethodGet, "/v1/service_account/"+escape(id)+"/_credential/_generate", token, nil, &secret)
	if err != nil {
		return "", err
	}
	if secret == nil || *secret == "" {
		return "", &APIError{
			Category:    Unexpected,
			Status:      http.StatusOK,
			Operation:   "GET /v1/service_account/{id}/_credential/_generate",
			SafeMessage: "Kanidm did not return a generated password",
		}
	}
	return *secret, nil
}
