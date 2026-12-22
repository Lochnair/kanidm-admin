package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"
)

type ServiceAccount struct {
	ID, Name, DisplayName, SPN, Description, ManagedBy string
	PrimaryEmail, ValidFrom, ExpireAt                  string
	Emails, Groups                                     []string
	Unix                                               UnixAccountAttributes
	SSHKeys                                            []SSHKey
	Attrs                                              map[string][]string
}

type CreateServiceAccountInput struct{ Name, DisplayName, ManagedBy string }
type UpdateServiceAccountInput struct {
	Name        string
	DisplayName string
	ManagedBy   string
	Emails      *[]string
}

type ServiceAccountToken struct {
	AccountID string
	ID        string
	Label     string
	Purpose   string
	IssuedAt  time.Time
	Expiry    *time.Time
}

func parseKanidmTimestamp(raw json.RawMessage) (time.Time, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return time.Time{}, errors.New("missing timestamp")
	}
	var unix int64
	if err := json.Unmarshal(trimmed, &unix); err == nil {
		return time.Unix(unix, 0).UTC(), nil
	}
	var text string
	if err := json.Unmarshal(trimmed, &text); err == nil {
		if parsed, err := time.Parse(time.RFC3339, text); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("invalid Kanidm timestamp")
}

func (t *ServiceAccountToken) UnmarshalJSON(data []byte) error {
	var raw struct {
		AccountID string          `json:"account_id"`
		ID        string          `json:"token_id"`
		Label     string          `json:"label"`
		Purpose   string          `json:"purpose"`
		IssuedAt  json.RawMessage `json:"issued_at"`
		Expiry    json.RawMessage `json:"expiry"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	issuedAt, err := parseKanidmTimestamp(raw.IssuedAt)
	if err != nil {
		return err
	}
	var expiry *time.Time
	if trimmed := bytes.TrimSpace(raw.Expiry); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		parsed, err := parseKanidmTimestamp(trimmed)
		if err != nil {
			return err
		}
		expiry = &parsed
	}
	*t = ServiceAccountToken{
		AccountID: raw.AccountID,
		ID:        raw.ID,
		Label:     raw.Label,
		Purpose:   raw.Purpose,
		IssuedAt:  issuedAt,
		Expiry:    expiry,
	}
	return nil
}

type CreateServiceAccountTokenInput struct {
	Label     string
	Expiry    *time.Time
	ReadWrite bool
	Compact   bool
}

// MarshalJSON encodes ApiTokenGenerate using Kanidm's wire format where expiry is a
// Unix timestamp in seconds (i64) or null.
func (in CreateServiceAccountTokenInput) MarshalJSON() ([]byte, error) {
	var expiry *int64
	if in.Expiry != nil {
		unix := in.Expiry.UTC().Unix()
		expiry = &unix
	}
	return json.Marshal(struct {
		Label     string `json:"label"`
		Expiry    *int64 `json:"expiry"`
		ReadWrite bool   `json:"read_write"`
		Compact   bool   `json:"compact"`
	}{
		Label:     in.Label,
		Expiry:    expiry,
		ReadWrite: in.ReadWrite,
		Compact:   in.Compact,
	})
}

func ServiceAccountFromEntry(e Entry) (ServiceAccount, error) {
	var out ServiceAccount
	var err error
	for _, field := range []struct {
		dest  *string
		names []string
	}{
		{&out.ID, []string{"uuid"}}, {&out.Name, []string{"name"}}, {&out.DisplayName, []string{"displayname"}},
		{&out.SPN, []string{"spn"}}, {&out.Description, []string{"description"}}, {&out.ManagedBy, []string{"entrymanagedby", "entry_managed_by"}},
		{&out.ValidFrom, []string{"account_valid_from", "accountvalidfrom"}}, {&out.ExpireAt, []string{"account_expire", "accountexpire"}},
	} {
		*field.dest, err = single(e.Attrs, field.names...)
		if err != nil {
			return out, err
		}
	}
	out.Emails = append([]string(nil), attr(e.Attrs, "mail")...)
	if len(out.Emails) > 0 {
		out.PrimaryEmail = out.Emails[0]
	}
	out.Groups = append([]string(nil), attr(e.Attrs, "memberof")...)
	out.Unix, err = UnixAccountFromAttrs(e.Attrs)
	if err != nil {
		return out, err
	}
	out.SSHKeys, _ = SSHKeysFromTaggedValues(attr(e.Attrs, "sshpublickey", "ssh_publickey"))
	out.Attrs = cloneAttrs(e.Attrs)
	return out, nil
}

func FilterServiceAccounts(items []ServiceAccount, query, sortBy string) []ServiceAccount {
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]ServiceAccount, 0, len(items))
	for _, item := range items {
		if q == "" || strings.Contains(strings.ToLower(item.Name+" "+item.DisplayName+" "+item.Description+" "+item.PrimaryEmail), q) {
			out = append(out, item)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if sortBy == "displayname" {
			return strings.ToLower(out[i].DisplayName) < strings.ToLower(out[j].DisplayName)
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}
