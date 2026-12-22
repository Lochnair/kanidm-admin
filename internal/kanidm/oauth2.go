package kanidm

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) ListOAuth2Clients(ctx context.Context, token string) ([]domain.OAuth2Client, error) {
	var entries []domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/oauth2", token, nil, &entries)
	if err != nil {
		return nil, err
	}
	out := make([]domain.OAuth2Client, 0, len(entries))
	for _, entry := range entries {
		item, err := domain.OAuth2ClientFromEntry(entry)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (c *Client) GetOAuth2Client(ctx context.Context, token, name string) (*domain.OAuth2Client, error) {
	var entry *domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/oauth2/"+escape(name), token, nil, &entry)
	if err != nil || entry == nil {
		return nil, err
	}
	item, err := domain.OAuth2ClientFromEntry(*entry)
	return &item, err
}

func oauthCreateEntry(input domain.CreateOAuth2ClientInput) domain.Entry {
	return domain.Entry{Attrs: map[string][]string{
		"name": {input.Name}, "displayname": {input.DisplayName},
		"oauth2_rs_origin_landing": {input.LandingURL}, "oauth2_strict_redirect_uri": {"true"},
	}}
}

func (c *Client) CreatePublicOAuth2Client(ctx context.Context, token string, input domain.CreateOAuth2ClientInput) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/oauth2/_public", token, oauthCreateEntry(input), nil)
	return err
}

func (c *Client) CreateConfidentialOAuth2Client(ctx context.Context, token string, input domain.CreateOAuth2ClientInput) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/oauth2/_basic", token, oauthCreateEntry(input), nil)
	return err
}

func (c *Client) UpdateOAuth2Client(ctx context.Context, token, name string, input domain.UpdateOAuth2ClientInput) error {
	attrs := map[string][]string{}
	if input.Name != "" {
		attrs["name"] = []string{input.Name}
	}
	if input.DisplayName != "" {
		attrs["displayname"] = []string{input.DisplayName}
	}
	if input.LandingURL != "" {
		attrs["oauth2_rs_origin_landing"] = []string{input.LandingURL}
	}
	if input.StrictRedirect != nil {
		attrs["oauth2_strict_redirect_uri"] = []string{strconv.FormatBool(*input.StrictRedirect)}
	}
	if input.AllowLocalhost != nil {
		attrs["oauth2_allow_localhost_redirect"] = []string{strconv.FormatBool(*input.AllowLocalhost)}
	}
	if input.ConsentPrompt != nil {
		attrs["oauth2_consent_prompt_enable"] = []string{strconv.FormatBool(*input.ConsentPrompt)}
	}
	if input.PreferShortUsername != nil {
		attrs["oauth2_prefer_short_username"] = []string{strconv.FormatBool(*input.PreferShortUsername)}
	}
	if input.RefreshTokenExpiry != nil {
		attrs["oauth2_refresh_token_expiry"] = []string{strconv.FormatUint(uint64(*input.RefreshTokenExpiry), 10)}
	}
	if len(attrs) == 0 {
		return errors.New("empty OAuth2 update")
	}
	_, err := c.do(ctx, http.MethodPatch, "/v1/oauth2/"+escape(name), token, domain.Entry{Attrs: attrs}, nil)
	return err
}

func (c *Client) ClearOAuth2RefreshTokenExpiry(ctx context.Context, token, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/oauth2/"+escape(name)+"/_attr/oauth2_refresh_token_expiry", token, []string{}, nil)
	return err
}

func (c *Client) ResetOAuth2BasicSecret(ctx context.Context, token, name string) error {
	_, err := c.do(ctx, http.MethodPatch, "/v1/oauth2/"+escape(name), token, domain.Entry{Attrs: map[string][]string{"oauth2_rs_basic_secret": {}}}, nil)
	return err
}

func (c *Client) AddOAuth2Origin(ctx context.Context, token, name, origin string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/oauth2/"+escape(name)+"/_attr/oauth2_rs_origin", token, []string{origin}, nil)
	return err
}

func (c *Client) DeleteOAuth2Origin(ctx context.Context, token, name, origin string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/oauth2/"+escape(name)+"/_attr/oauth2_rs_origin", token, []string{origin}, nil)
	return err
}

func (c *Client) DeleteOAuth2Client(ctx context.Context, token, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/oauth2/"+escape(name), token, nil, nil)
	return err
}

func (c *Client) GetOAuth2BasicSecret(ctx context.Context, token, name string) (string, error) {
	var secret *string
	_, err := c.do(ctx, http.MethodGet, "/v1/oauth2/"+escape(name)+"/_basic_secret", token, nil, &secret)
	if err != nil {
		return "", err
	}
	if secret == nil {
		return "", &APIError{Category: NotFound, Status: http.StatusNotFound, Operation: "GET OAuth2 basic secret", SafeMessage: "No confidential client secret is configured"}
	}
	return *secret, nil
}

func (c *Client) SetOAuth2ScopeMap(ctx context.Context, token, name, group string, scopes []string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/oauth2/"+escape(name)+"/_scopemap/"+escape(group), token, scopes, nil)
	return err
}
func (c *Client) DeleteOAuth2ScopeMap(ctx context.Context, token, name, group string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/oauth2/"+escape(name)+"/_scopemap/"+escape(group), token, nil, nil)
	return err
}
func (c *Client) SetOAuth2SupplementalScopeMap(ctx context.Context, token, name, group string, scopes []string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/oauth2/"+escape(name)+"/_sup_scopemap/"+escape(group), token, scopes, nil)
	return err
}
func (c *Client) DeleteOAuth2SupplementalScopeMap(ctx context.Context, token, name, group string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/oauth2/"+escape(name)+"/_sup_scopemap/"+escape(group), token, nil, nil)
	return err
}
func (c *Client) SetOAuth2ClaimJoin(ctx context.Context, token, name, claim, strategy string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/oauth2/"+escape(name)+"/_claimmap/"+escape(claim), token, strategy, nil)
	return err
}
func (c *Client) SetOAuth2ClaimMap(ctx context.Context, token, name, claim, group string, values []string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/oauth2/"+escape(name)+"/_claimmap/"+escape(claim)+"/"+escape(group), token, values, nil)
	return err
}
func (c *Client) DeleteOAuth2ClaimMap(ctx context.Context, token, name, claim, group string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/oauth2/"+escape(name)+"/_claimmap/"+escape(claim)+"/"+escape(group), token, nil, nil)
	return err
}
