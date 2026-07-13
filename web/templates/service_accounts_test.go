package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"testing"
)

func TestServiceAccountTemplatesRender(t *testing.T) {
	layout := testLayout()
	assertComponentRenders(t, ServiceAccounts(ServiceAccountsData{LayoutData: layout, Accounts: []domain.ServiceAccount{{Name: "svc", DisplayName: "Service"}}}))
	assertComponentRenders(t, ServiceAccountDetail(ServiceAccountData{LayoutData: layout, Account: domain.ServiceAccount{Name: "svc", DisplayName: "Service"}, Groups: []domain.Group{{Name: "admins"}}}))
}
