package templates

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"github.com/Lochnair/kanidm-admin/v2/internal/session"
)

type LayoutData struct {
	Title, Active, Flash, Error, Version string
	Session                              *session.Session
}
type LoginData struct {
	LayoutData
	Step, PreAuthID, CSRF, Username, Challenge string
	Mechanisms                                 []string
}
type DashboardData struct {
	LayoutData
	KanidmURL               string
	Healthy                 bool
	PeopleCount, GroupCount int
	SessionExpiry           time.Time
}
type PeopleData struct {
	LayoutData
	People      []domain.Person
	Query, Sort string
}
type PersonData struct {
	LayoutData
	Person                  domain.Person
	SSHKeys                 []domain.SSHKey
	Unix                    domain.UnixAccountAttributes
	Certificates            []domain.ClientCertificateStatus
	CertificatesUnavailable bool
	AppPasswords            []domain.ApplicationPassword
	AppPasswordsUnavailable bool
	Applications            []domain.ScimApplication
	ConfirmDelete           bool
}
type GroupsData struct {
	LayoutData
	Groups      []domain.Group
	Query, Sort string
}
type GroupData struct {
	LayoutData
	Group         domain.Group
	Candidates    []domain.Person
	Groups        []domain.Group
	Unix          domain.UnixGroupAttributes
	AccountPolicy domain.GroupAccountPolicy
}

type OAuth2ClientsData struct {
	LayoutData
	Clients     []domain.OAuth2Client
	Query, Sort string
}
type OAuth2ClientData struct {
	LayoutData
	Client domain.OAuth2Client
	Groups []domain.Group
}
type ServiceAccountsData struct {
	LayoutData
	Accounts    []domain.ServiceAccount
	Query, Sort string
}
type ServiceAccountData struct {
	LayoutData
	Account                     domain.ServiceAccount
	Tokens                      []domain.ServiceAccountToken
	Groups                      []domain.Group
	CredentialStatus            domain.CredentialStatus
	CredentialStatusUnavailable bool
}
type ReauthData struct {
	LayoutData
	ReturnTo string
}
type SecretData struct {
	LayoutData
	Kind, Secret, BackURL, Warning string
	OneTime                        bool
}

func rawAttrs(attrs map[string][]string) string {
	data, _ := json.MarshalIndent(attrs, "", "  ")
	return string(data)
}
func display(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
func memberCount(values []string) string { return fmt.Sprintf("%d", len(values)) }
func sortedAttrKeys(attrs map[string][]string) []string {
	keys := make([]string, 0, len(attrs))
	for key := range attrs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
func groupMatchesIdentifier(group domain.Group, identifier string) bool {
	if identifier == "" {
		return false
	}
	if identifier == group.Name || (group.ID != "" && identifier == group.ID) {
		return true
	}
	return group.Name != "" && strings.HasPrefix(identifier, group.Name+"@")
}
func hasMatchingGroup(groups []domain.Group, identifier string) bool {
	for _, group := range groups {
		if groupMatchesIdentifier(group, identifier) {
			return true
		}
	}
	return false
}
