package kanidm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

const authSessionHeader = "X-KANIDM-AUTH-SESSION-ID"

type Category string

const (
	Unavailable      Category = "unavailable"
	Unauthorized     Category = "unauthorized"
	PermissionDenied Category = "permission_denied"
	Validation       Category = "validation"
	Conflict         Category = "conflict"
	NotFound         Category = "not_found"
	Unexpected       Category = "unexpected"
)

type APIError struct {
	Category                     Category
	Status                       int
	Operation, SafeMessage, Code string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("kanidm %s: %s (status %d, code %s)", e.Operation, e.Category, e.Status, e.Code)
	}
	return fmt.Sprintf("kanidm %s: %s (status %d)", e.Operation, e.Category, e.Status)
}
func IsCategory(err error, category Category) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Category == category
}

type Client struct {
	base *url.URL
	http *http.Client
}

func New(rawURL, caFile string, insecureSkipVerify bool) (*Client, error) {
	base, err := url.Parse(strings.TrimRight(rawURL, "/"))
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 50
	transport.MaxIdleConnsPerHost = 20
	transport.IdleConnTimeout = 90 * time.Second
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecureSkipVerify} // #nosec G402 -- explicit development option.
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no usable certificates")
		}
		tlsConfig.RootCAs = roots
	}
	transport.TLSClientConfig = tlsConfig
	return &Client{base: base, http: &http.Client{Transport: transport, Timeout: 15 * time.Second}}, nil
}

func (c *Client) endpoint(path string) string {
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	return u.String()
}

func (c *Client) do(ctx context.Context, method, path, token string, body any, out any) (*http.Response, error) {
	var reader io.Reader
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(encoded)
		defer func() {
			for i := range encoded {
				encoded[i] = 0
			}
		}()
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &APIError{Category: Unavailable, Operation: method + " " + path, SafeMessage: "Kanidm is unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp, classifyWithCode(method+" "+path, resp.StatusCode, parseErrorCode(raw))
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil && !errors.Is(err, io.EOF) {
			return resp, &APIError{Category: Unexpected, Status: resp.StatusCode, Operation: method + " " + path, SafeMessage: "Kanidm returned an unexpected response"}
		}
	}
	return resp, nil
}

func classifyWithCode(op string, status int, code string) *APIError {
	apiErr := classify(op, status).(*APIError)
	apiErr.Code = code
	return apiErr
}

func parseErrorCode(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var plain string
	if json.Unmarshal(trimmed, &plain) == nil {
		return sanitizeErrorCode(plain)
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(trimmed, &obj) == nil && len(obj) == 1 {
		for key, val := range obj {
			if strings.EqualFold(key, "OperationError") {
				if inner := parseErrorCode(val); inner != "" {
					return inner
				}
			}
			return sanitizeErrorCode(key)
		}
	}
	return ""
}

func sanitizeErrorCode(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return ""
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return ""
	}
	return strings.ToLower(value)
}

func classify(op string, status int) error {
	category := Unexpected
	message := "Kanidm returned an unexpected response"
	switch status {
	case 400, 422:
		category, message = Validation, "Kanidm rejected the request"
	case 401:
		category, message = Unauthorized, "Authentication failed or expired"
	case 403:
		category, message = PermissionDenied, "Kanidm denied permission"
	case 404:
		category, message = NotFound, "The requested object was not found"
	case 409:
		category, message = Conflict, "The object conflicts with an existing entry"
	case 502, 503, 504:
		category, message = Unavailable, "Kanidm is unavailable"
	}
	return &APIError{Category: category, Status: status, Operation: op, SafeMessage: message}
}

type AuthRequest struct {
	Step any `json:"step"`
}
type AuthResponse struct {
	SessionID string    `json:"sessionid"`
	State     AuthState `json:"state"`
}
type AuthState struct {
	Choose   []string          `json:"choose,omitempty"`
	Continue []json.RawMessage `json:"continue,omitempty"`
	Denied   *string           `json:"denied,omitempty"`
	Success  *string           `json:"success,omitempty"`
}

func (c *Client) AuthStep(ctx context.Context, flowToken string, step any) (AuthResponse, string, error) {
	body, err := json.Marshal(AuthRequest{Step: step})
	if err != nil {
		return AuthResponse{}, "", err
	}
	defer func() {
		for i := range body {
			body[i] = 0
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint("/v1/auth"), bytes.NewReader(body))
	if err != nil {
		return AuthResponse{}, "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if flowToken != "" {
		req.Header.Set(authSessionHeader, flowToken)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return AuthResponse{}, "", &APIError{Category: Unavailable, Operation: "POST /v1/auth", SafeMessage: "Kanidm is unavailable"}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return AuthResponse{}, "", classifyWithCode("POST /v1/auth", resp.StatusCode, parseErrorCode(raw))
	}
	var result AuthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return result, "", &APIError{Category: Unexpected, Status: resp.StatusCode, Operation: "POST /v1/auth", SafeMessage: "Kanidm returned an unexpected authentication response"}
	}
	return result, resp.Header.Get(authSessionHeader), nil
}

func (c *Client) Status(ctx context.Context) (bool, error) {
	var ok bool
	_, err := c.do(ctx, http.MethodGet, "/status", "", nil, &ok)
	return ok, err
}
func (c *Client) ValidateToken(ctx context.Context, token string) error {
	_, err := c.do(ctx, http.MethodGet, "/v1/auth/valid", token, nil, nil)
	return err
}
func (c *Client) Self(ctx context.Context, token string) (domain.Identity, error) {
	var response struct {
		YouAre domain.Entry `json:"youare"`
	}
	_, err := c.do(ctx, http.MethodGet, "/v1/self", token, nil, &response)
	return domain.IdentityFromEntry(response.YouAre), err
}
func (c *Client) Logout(ctx context.Context, token string) error {
	_, err := c.do(ctx, http.MethodGet, "/v1/logout", token, nil, nil)
	return err
}

func escape(id string) string        { return url.PathEscape(id) }
func formatUint(value uint64) string { return strconv.FormatUint(value, 10) }
func (c *Client) ListPeople(ctx context.Context, token string) ([]domain.Person, error) {
	var entries []domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/person", token, nil, &entries)
	out := make([]domain.Person, len(entries))
	for i, e := range entries {
		out[i] = domain.PersonFromEntry(e)
	}
	return out, err
}
func (c *Client) GetPerson(ctx context.Context, token, id string) (*domain.Person, error) {
	var entry *domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/person/"+escape(id), token, nil, &entry)
	if err != nil || entry == nil {
		return nil, err
	}
	p := domain.PersonFromEntry(*entry)
	return &p, nil
}
func (c *Client) CreatePerson(ctx context.Context, token string, input domain.CreatePersonInput) error {
	body := domain.Entry{Attrs: map[string][]string{"name": {input.Name}, "displayname": {input.DisplayName}}}
	_, err := c.do(ctx, http.MethodPost, "/v1/person", token, body, nil)
	return err
}
func (c *Client) UpdatePerson(ctx context.Context, token, id string, input domain.UpdatePersonInput) error {
	attrs := map[string][]string{}
	if input.Name != "" {
		attrs["name"] = []string{input.Name}
	}
	if input.DisplayName != "" {
		attrs["displayname"] = []string{input.DisplayName}
	}
	if input.LegalName != nil {
		if *input.LegalName == "" {
			attrs["legalname"] = []string{}
		} else {
			attrs["legalname"] = []string{*input.LegalName}
		}
	}
	if input.Emails != nil {
		if len(*input.Emails) == 0 {
			attrs["mail"] = []string{}
		} else {
			attrs["mail"] = append([]string(nil), (*input.Emails)...)
		}
	}
	if len(attrs) == 0 {
		return errors.New("empty person update")
	}
	_, err := c.do(ctx, http.MethodPatch, "/v1/person/"+escape(id), token, domain.Entry{Attrs: attrs}, nil)
	return err
}
func (c *Client) SetPersonValidFrom(ctx context.Context, token, id, rfc3339 string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/person/"+escape(id)+"/_attr/account_valid_from", token, []string{rfc3339}, nil)
	return err
}
func (c *Client) ClearPersonValidFrom(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/person/"+escape(id)+"/_attr/account_valid_from", token, []string{}, nil)
	return err
}
func (c *Client) SetPersonExpireAt(ctx context.Context, token, id, rfc3339 string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/person/"+escape(id)+"/_attr/account_expire", token, []string{rfc3339}, nil)
	return err
}
func (c *Client) ClearPersonExpireAt(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/person/"+escape(id)+"/_attr/account_expire", token, []string{}, nil)
	return err
}
func (c *Client) DeletePerson(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/person/"+escape(id), token, []string{}, nil)
	return err
}

func (c *Client) ListGroups(ctx context.Context, token string) ([]domain.Group, error) {
	var entries []domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/group", token, nil, &entries)
	out := make([]domain.Group, len(entries))
	for i, e := range entries {
		out[i] = domain.GroupFromEntry(e)
	}
	return out, err
}
func (c *Client) GetGroup(ctx context.Context, token, id string) (*domain.Group, error) {
	var entry *domain.Entry
	_, err := c.do(ctx, http.MethodGet, "/v1/group/"+escape(id), token, nil, &entry)
	if err != nil || entry == nil {
		return nil, err
	}
	g := domain.GroupFromEntry(*entry)
	return &g, nil
}
func (c *Client) CreateGroup(ctx context.Context, token string, input domain.CreateGroupInput) error {
	body := domain.Entry{Attrs: map[string][]string{"name": {input.Name}}}
	_, err := c.do(ctx, http.MethodPost, "/v1/group", token, body, nil)
	return err
}
func (c *Client) RenameGroup(ctx context.Context, token, id, newName string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/name", token, []string{newName}, nil)
	return err
}
func (c *Client) SetGroupDescription(ctx context.Context, token, id, description string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/description", token, []string{description}, nil)
	return err
}
func (c *Client) ClearGroupDescription(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/description", token, []string{}, nil)
	return err
}
func (c *Client) SetGroupEmails(ctx context.Context, token, id string, emails []string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/mail", token, emails, nil)
	return err
}
func (c *Client) ClearGroupEmails(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id)+"/_attr/mail", token, []string{}, nil)
	return err
}
func (c *Client) SetGroupManagedBy(ctx context.Context, token, id, managedBy string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(id)+"/_attr/entry_managed_by", token, []string{managedBy}, nil)
	return err
}
func (c *Client) DeleteGroup(ctx context.Context, token, id string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(id), token, []string{}, nil)
	return err
}
func (c *Client) AddGroupMember(ctx context.Context, token, groupID, memberID string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/group/"+escape(groupID)+"/_attr/member", token, []string{memberID}, nil)
	return err
}
func (c *Client) RemoveGroupMember(ctx context.Context, token, groupID, memberID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(groupID)+"/_attr/member", token, []string{memberID}, nil)
	return err
}
func (c *Client) SetGroupMembers(ctx context.Context, token, groupID string, members []string) error {
	_, err := c.do(ctx, http.MethodPut, "/v1/group/"+escape(groupID)+"/_attr/member", token, members, nil)
	return err
}
func (c *Client) PurgeGroupMembers(ctx context.Context, token, groupID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v1/group/"+escape(groupID)+"/_attr/member", token, []string{}, nil)
	return err
}
