package kanidm

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) GetDomain(ctx context.Context, token string) (*domain.DomainInfo, error) {
	var raw json.RawMessage
	_, err := c.do(ctx, http.MethodGet, "/v1/domain", token, nil, &raw)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var entry domain.Entry
	if trimmed[0] == '[' {
		var entries []domain.Entry
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return nil, &APIError{Category: Unexpected, Status: http.StatusOK, Operation: "GET /v1/domain", SafeMessage: "Kanidm returned an unexpected response"}
		}
		if len(entries) == 0 {
			return nil, nil
		}
		entry = entries[0]
	} else {
		if err := json.Unmarshal(trimmed, &entry); err != nil {
			return nil, &APIError{Category: Unexpected, Status: http.StatusOK, Operation: "GET /v1/domain", SafeMessage: "Kanidm returned an unexpected response"}
		}
	}
	info, err := domain.DomainInfoFromEntry(entry)
	if err != nil {
		return nil, err
	}
	return &info, nil
}

func (c *Client) SetDomainDisplayName(ctx context.Context, token, displayName string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/domain/_attr/domain_display_name", token, []string{displayName}, nil)
	return err
}

func (c *Client) SetDomainLDAPBaseDN(ctx context.Context, token, baseDN string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/domain/_attr/domain_ldap_basedn", token, []string{baseDN}, nil)
	return err
}

func (c *Client) SetDomainLDAPMaxQueryableAttrs(ctx context.Context, token string, maxAttrs uint32) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/domain/_attr/ldap_max_queryable_attrs", token, []string{strconv.FormatUint(uint64(maxAttrs), 10)}, nil)
	return err
}

func (c *Client) SetDomainLDAPAllowUnixPWBind(ctx context.Context, token string, allow bool) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/domain/_attr/ldap_allow_unix_pw_bind", token, []string{strconv.FormatBool(allow)}, nil)
	return err
}

func (c *Client) SetDomainAllowAccountRecovery(ctx context.Context, token string, allow bool) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/domain/_attr/domain_allow_account_recovery", token, []string{strconv.FormatBool(allow)}, nil)
	return err
}

func (c *Client) SetDomainAllowEasterEggs(ctx context.Context, token string, allow bool) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/domain/_attr/domain_allow_easter_eggs", token, []string{strconv.FormatBool(allow)}, nil)
	return err
}

func (c *Client) RevokeDomainKey(ctx context.Context, token, keyID string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/domain/_attr/key_action_revoke", token, []string{keyID}, nil)
	return err
}

func (c *Client) SetDomainImage(ctx context.Context, token, filename, contentType string, data []byte) error {
	return c.postMultipartImage(ctx, token, "/v1/domain/_image", filename, contentType, data)
}

func (c *Client) DeleteDomainImage(ctx context.Context, token string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/domain/_image", token, nil, nil)
	return err
}

func (c *Client) GetPasswordBadlist(ctx context.Context, token string) ([]string, error) {
	var entries []string
	_, err := c.do(ctx, http.MethodGet, "/v1/system/_attr/badlist_password", token, nil, &entries)
	if err != nil {
		return nil, err
	}
	sort.Strings(entries)
	return entries, nil
}

func (c *Client) AppendPasswordBadlist(ctx context.Context, token string, entries []string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/system/_attr/badlist_password", token, entries, nil)
	return err
}

func (c *Client) GetDeniedNames(ctx context.Context, token string) ([]string, error) {
	var names []string
	_, err := c.do(ctx, http.MethodGet, "/v1/system/_attr/denied_name", token, nil, &names)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

func (c *Client) AppendDeniedNames(ctx context.Context, token string, names []string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/system/_attr/denied_name", token, names, nil)
	return err
}

func (c *Client) RemoveDeniedNames(ctx context.Context, token string, names []string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/system/_attr/denied_name", token, names, nil)
	return err
}

type scimFeatureListResponse struct {
	Resources []map[string]any `json:"resources"`
}

func (c *Client) ListFeatures(ctx context.Context, token string) ([]domain.ServerFeature, error) {
	var resp scimFeatureListResponse
	_, err := c.do(ctx, http.MethodGet, "/scim/v1/Feature", token, nil, &resp)
	if err != nil {
		return nil, err
	}
	out := make([]domain.ServerFeature, 0, len(resp.Resources))
	for _, res := range resp.Resources {
		feat := domain.ServerFeature{
			ID:          scimStringField(res, "id"),
			Name:        scimStringField(res, "name", "externalId"),
			Description: scimStringField(res, "description"),
			Enabled:     scimBoolField(res, "enabled"),
		}
		if feat.ID == "" && feat.Name == "" {
			continue
		}
		out = append(out, feat)
	}
	domain.SortServerFeatures(out)
	return out, nil
}

// SetFeatureEnabled toggles a server feature flag.
// Note: POST /scim/v1/Feature/{id}/_enable is verified against live kanidm 1.12.4
// CLI wire traffic despite being omitted from docs/kanidm-openapi-1.12.4.json.
func (c *Client) SetFeatureEnabled(ctx context.Context, token, featureID string, enabled bool) error {
	_, err := c.do(ctx, http.MethodPost, "/scim/v1/Feature/"+escape(featureID)+"/_enable", token, enabled, nil)
	return err
}

func scimStringField(m map[string]any, keys ...string) string {
	for _, key := range keys {
		val, ok := m[key]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	return ""
}

func scimBoolField(m map[string]any, keys ...string) bool {
	for _, key := range keys {
		val, ok := m[key]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case bool:
			return v
		case string:
			if parsed, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
				return parsed
			}
		}
	}
	return false
}
