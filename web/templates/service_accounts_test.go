package templates

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestServiceAccountTemplatesRender(t *testing.T) {
	layout := testLayout()
	assertComponentRenders(t, ServiceAccounts(ServiceAccountsData{LayoutData: layout, Accounts: []domain.ServiceAccount{{Name: "svc", DisplayName: "Service"}}}))
	assertComponentRenders(t, ServiceAccountDetail(ServiceAccountData{LayoutData: layout, Account: domain.ServiceAccount{Name: "svc", DisplayName: "Service"}, Groups: []domain.Group{{Name: "admins"}}}))
	assertComponentRenders(t, ServiceAccountSessions(ServiceAccountSessionsData{LayoutData: layout, Account: domain.ServiceAccount{Name: "svc", DisplayName: "Service", SPN: "svc@example.test"}}))
}

func TestServiceAccountDetailPreselectsManagedBy(t *testing.T) {
	layout := testLayout()
	groups := []domain.Group{
		{ID: "uuid-first", Name: "alpha"},
		{ID: "uuid-ops", Name: "ops"},
	}
	for _, tc := range []struct {
		name      string
		managedBy string
		want      string
	}{
		{name: "by name", managedBy: "ops", want: `<option value="ops" selected>ops</option>`},
		{name: "by spn", managedBy: "ops@example.test", want: `<option value="ops" selected>ops</option>`},
		{name: "by uuid", managedBy: "uuid-ops", want: `<option value="ops" selected>ops</option>`},
		{name: "unlisted fallback", managedBy: "external_mgr", want: `<option value="external_mgr" selected>external_mgr</option>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := ServiceAccountDetail(ServiceAccountData{
				LayoutData: layout,
				Account:    domain.ServiceAccount{Name: "svc", DisplayName: "Service", ManagedBy: tc.managedBy, Emails: []string{"svc@example.test"}},
				Groups:     groups,
			}).Render(context.Background(), &out)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("missing %q in:\n%s", tc.want, out.String())
			}
		})
	}
}
