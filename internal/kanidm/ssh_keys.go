package kanidm

import (
	"context"
	"net/http"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func (c *Client) listSSHKeys(ctx context.Context, token, prefix, id string, tagged []domain.SSHKey) ([]domain.SSHKey, error) {
	var values []string
	_, err := c.do(ctx, http.MethodGet, prefix+escape(id)+"/_ssh_pubkeys", token, nil, &values)
	if err != nil {
		return nil, err
	}
	byKey := make(map[string]domain.SSHKey, len(tagged))
	for _, key := range tagged {
		byKey[key.PublicKey] = key
	}
	out := make([]domain.SSHKey, 0, len(values))
	for _, value := range values {
		if key, ok := byKey[value]; ok {
			out = append(out, key)
			continue
		}
		key, err := domain.ParseSSHKey("tag unavailable", value)
		if err != nil {
			return nil, err
		}
		key.Removable = false
		out = append(out, key)
	}
	return out, nil
}
func (c *Client) ListPersonSSHKeys(ctx context.Context, token, id string) ([]domain.SSHKey, error) {
	person, err := c.GetPerson(ctx, token, id)
	if err != nil {
		return nil, err
	}
	tagged, _ := domain.SSHKeysFromTaggedValues(person.Attrs["sshpublickey"])
	if len(tagged) == 0 {
		tagged, _ = domain.SSHKeysFromTaggedValues(person.Attrs["ssh_publickey"])
	}
	return c.listSSHKeys(ctx, token, "/v1/person/", id, tagged)
}
func (c *Client) ListServiceAccountSSHKeys(ctx context.Context, token, id string) ([]domain.SSHKey, error) {
	account, err := c.GetServiceAccount(ctx, token, id)
	if err != nil {
		return nil, err
	}
	return c.listSSHKeys(ctx, token, "/v1/service_account/", id, account.SSHKeys)
}
func (c *Client) AddPersonSSHKey(ctx context.Context, token, id, tag, key string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/person/"+escape(id)+"/_ssh_pubkeys", token, [2]string{tag, key}, nil)
	return err
}
func (c *Client) DeletePersonSSHKey(ctx context.Context, token, id, tag string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/person/"+escape(id)+"/_ssh_pubkeys/"+escape(tag), token, nil, nil)
	return err
}
func (c *Client) AddServiceAccountSSHKey(ctx context.Context, token, id, tag, key string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/service_account/"+escape(id)+"/_ssh_pubkeys", token, [2]string{tag, key}, nil)
	return err
}
func (c *Client) DeleteServiceAccountSSHKey(ctx context.Context, token, id, tag string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/service_account/"+escape(id)+"/_ssh_pubkeys/"+escape(tag), token, nil, nil)
	return err
}
