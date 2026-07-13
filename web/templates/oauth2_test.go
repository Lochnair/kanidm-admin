package templates

import (
	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
	"testing"
)

func TestOAuth2TemplatesRender(t *testing.T) {
	layout := testLayout()
	assertComponentRenders(t, OAuth2Clients(OAuth2ClientsData{LayoutData: layout, Clients: []domain.OAuth2Client{{Name: "app", DisplayName: "App"}}}))
	assertComponentRenders(t, OAuth2ClientDetail(OAuth2ClientData{LayoutData: layout, Client: domain.OAuth2Client{Name: "app", DisplayName: "App", ClientType: "confidential", Attrs: map[string][]string{}}, Groups: []domain.Group{{Name: "users"}}}))
}
