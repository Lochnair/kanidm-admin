package kanidm

import (
	"context"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) ResetPersonSoftlock(ctx context.Context, token, id, rfc3339 string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/person/"+escape(id)+"/_attr/account_softlock_expire", token, []string{rfc3339}, nil)
	return err
}

func (c *Client) GetPersonRadiusSecret(ctx context.Context, token, id string) (string, error) {
	var secret *string
	_, err := c.do(ctx, http.MethodGet, "/v1/person/"+escape(id)+"/_radius", token, nil, &secret)
	if err != nil {
		return "", err
	}
	if secret == nil || *secret == "" {
		return "", &APIError{
			Category:    NotFound,
			Status:      http.StatusNotFound,
			Operation:   "GET /v1/person/{id}/_radius",
			SafeMessage: "No RADIUS secret is configured for this person",
		}
	}
	return *secret, nil
}

func (c *Client) GeneratePersonRadiusSecret(ctx context.Context, token, id string) (string, error) {
	var secret *string
	_, err := c.do(ctx, http.MethodPost, "/v1/person/"+escape(id)+"/_radius", token, nil, &secret)
	if err != nil {
		return "", err
	}
	if secret == nil {
		return "", nil
	}
	return *secret, nil
}

func (c *Client) DeletePersonRadiusSecret(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/person/"+escape(id)+"/_radius", token, nil, nil)
	return err
}

func (c *Client) GetPersonCertificates(ctx context.Context, token, id string) ([]domain.ClientCertificateStatus, error) {
	var entries []domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/person/"+escape(id)+"/_certificate", token, nil, &entries)
	if err != nil {
		return nil, err
	}
	return domain.ClientCertificatesFromEntries(entries), nil
}

func (c *Client) CreatePersonCertificate(ctx context.Context, token, id, certPEM string) error {
	entry := domain.Entry{
		Attrs: map[string][]string{
			"certificate": {certPEM},
		},
	}
	_, err := c.do(ctx, http.MethodPost, "/v1/person/"+escape(id)+"/_certificate", token, entry, nil)
	return err
}

func (c *Client) ListPersonApplicationPasswords(ctx context.Context, token, id string) ([]domain.ApplicationPassword, error) {
	var raw map[string]any
	_, err := c.do(ctx, http.MethodGet, "/scim/v1/Person/"+escape(id), token, nil, &raw)
	if err != nil {
		return nil, err
	}
	return domain.ParseScimPersonApplicationPasswords(raw), nil
}

func (c *Client) ListScimApplications(ctx context.Context, token string) ([]domain.ScimApplication, error) {
	var raw map[string]any
	_, err := c.do(ctx, http.MethodGet, "/scim/v1/Application", token, nil, &raw)
	if err != nil {
		return nil, err
	}
	return domain.ParseScimApplications(raw), nil
}

func (c *Client) CreatePersonApplicationPassword(ctx context.Context, token, id string, input domain.ApplicationPasswordCreateInput) (domain.ApplicationPassword, error) {
	var created domain.ApplicationPassword
	_, err := c.do(ctx, http.MethodPost, "/scim/v1/Person/"+escape(id)+"/Application/_create_password", token, input, &created)
	if err != nil {
		return domain.ApplicationPassword{}, err
	}
	if created.Secret == "" {
		return domain.ApplicationPassword{}, &APIError{
			Category:    Unexpected,
			Status:      http.StatusOK,
			Operation:   "POST /scim/v1/Person/{id}/Application/_create_password",
			SafeMessage: "Kanidm did not return an application password secret",
		}
	}
	return created, nil
}

func (c *Client) DeletePersonApplicationPassword(ctx context.Context, token, id, passwordUUID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/scim/v1/Person/"+escape(id)+"/Application/"+escape(passwordUUID), token, nil, nil)
	return err
}
