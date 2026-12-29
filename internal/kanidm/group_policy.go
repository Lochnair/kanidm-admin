package kanidm

import (
	"context"
	"net/http"
	"strconv"
)

func (c *Client) EnableGroupAccountPolicy(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/group/"+escape(id)+"/_attr/class", token, []string{"account_policy"}, nil)
	return err
}

func (c *Client) SetGroupCredentialTypeMinimum(ctx context.Context, token, id, value string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/credential_type_minimum", token, []string{value}, nil)
	return err
}

func (c *Client) ResetGroupCredentialTypeMinimum(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/credential_type_minimum", token, []string{}, nil)
	return err
}

func (c *Client) SetGroupPasswordMinimumLength(ctx context.Context, token, id string, length uint32) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/auth_password_minimum_length", token, []string{strconv.FormatUint(uint64(length), 10)}, nil)
	return err
}

func (c *Client) ResetGroupPasswordMinimumLength(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/auth_password_minimum_length", token, []string{}, nil)
	return err
}

func (c *Client) SetGroupAuthExpiry(ctx context.Context, token, id string, seconds uint32) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/authsession_expiry", token, []string{strconv.FormatUint(uint64(seconds), 10)}, nil)
	return err
}

func (c *Client) ResetGroupAuthExpiry(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/authsession_expiry", token, []string{}, nil)
	return err
}

func (c *Client) SetGroupPrivilegeExpiry(ctx context.Context, token, id string, seconds uint32) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/privilege_expiry", token, []string{strconv.FormatUint(uint64(seconds), 10)}, nil)
	return err
}

func (c *Client) ResetGroupPrivilegeExpiry(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/privilege_expiry", token, []string{}, nil)
	return err
}

func (c *Client) SetGroupWebAuthnAttestationCAList(ctx context.Context, token, id, caListJSON string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/webauthn_attestation_ca_list", token, []string{caListJSON}, nil)
	return err
}

func (c *Client) ResetGroupWebAuthnAttestationCAList(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/webauthn_attestation_ca_list", token, []string{}, nil)
	return err
}

func (c *Client) SetGroupLimitSearchMaxResults(ctx context.Context, token, id string, max uint32) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/limit_search_max_results", token, []string{strconv.FormatUint(uint64(max), 10)}, nil)
	return err
}

func (c *Client) ResetGroupLimitSearchMaxResults(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/limit_search_max_results", token, []string{}, nil)
	return err
}

func (c *Client) SetGroupLimitSearchMaxFilterTest(ctx context.Context, token, id string, max uint32) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/limit_search_max_filter_test", token, []string{strconv.FormatUint(uint64(max), 10)}, nil)
	return err
}

func (c *Client) ResetGroupLimitSearchMaxFilterTest(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/limit_search_max_filter_test", token, []string{}, nil)
	return err
}

func (c *Client) SetGroupAllowPrimaryCredFallback(ctx context.Context, token, id string, allow bool) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/allow_primary_cred_fallback", token, []string{strconv.FormatBool(allow)}, nil)
	return err
}

func (c *Client) ResetGroupAllowPrimaryCredFallback(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/allow_primary_cred_fallback", token, []string{}, nil)
	return err
}
