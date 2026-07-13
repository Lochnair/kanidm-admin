package domain

import (
	"sort"
	"strings"
	"time"
)

type ServiceAccount struct {
	ID, Name, DisplayName, SPN, Description, ManagedBy string
	Groups                                             []string
	Unix                                               UnixAccountAttributes
	SSHKeys                                            []SSHKey
	Attrs                                              map[string][]string
}

type CreateServiceAccountInput struct{ Name, DisplayName, ManagedBy string }
type UpdateServiceAccountInput struct{ DisplayName, ManagedBy string }

type ServiceAccountToken struct {
	AccountID string     `json:"account_id"`
	ID        string     `json:"token_id"`
	Label     string     `json:"label"`
	Purpose   string     `json:"purpose"`
	IssuedAt  time.Time  `json:"issued_at"`
	Expiry    *time.Time `json:"expiry"`
}

type CreateServiceAccountTokenInput struct {
	Label     string     `json:"label"`
	Expiry    *time.Time `json:"expiry"`
	ReadWrite bool       `json:"read_write"`
	Compact   bool       `json:"compact"`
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
	} {
		*field.dest, err = single(e.Attrs, field.names...)
		if err != nil {
			return out, err
		}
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
		if q == "" || strings.Contains(strings.ToLower(item.Name+" "+item.DisplayName+" "+item.Description), q) {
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
