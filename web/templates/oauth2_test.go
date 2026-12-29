package templates

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestOAuth2TemplatesRender(t *testing.T) {
	layout := testLayout()
	assertComponentRenders(t, OAuth2Clients(OAuth2ClientsData{LayoutData: layout, Clients: []domain.OAuth2Client{{Name: "app", DisplayName: "App"}}}))
	assertComponentRenders(t, OAuth2ClientDetail(OAuth2ClientData{LayoutData: layout, Client: domain.OAuth2Client{Name: "app", DisplayName: "App", ClientType: "confidential", Attrs: map[string][]string{}}, Groups: []domain.Group{{Name: "users"}}}))
}

func TestOAuth2ConsentPromptIsRenderedOnlyForConfidentialClients(t *testing.T) {
	for _, test := range []struct {
		clientType string
		want       bool
	}{
		{clientType: "public", want: false},
		{clientType: "confidential", want: true},
	} {
		t.Run(test.clientType, func(t *testing.T) {
			client := domain.OAuth2Client{Name: "app", DisplayName: "App", ClientType: test.clientType, Attrs: map[string][]string{}}
			var output bytes.Buffer
			if err := OAuth2ClientDetail(OAuth2ClientData{LayoutData: testLayout(), Client: client}).Render(context.Background(), &output); err != nil {
				t.Fatal(err)
			}
			got := strings.Contains(output.String(), `name="consent_prompt"`)
			if got != test.want {
				t.Fatalf("consent-prompt control rendered=%t, want %t", got, test.want)
			}
			if test.want && !strings.Contains(output.String(), `name="consent_prompt" checked`) {
				t.Fatalf("confidential consent-prompt should default checked when nil: %s", output.String())
			}
			gotReset := strings.Contains(output.String(), `/oauth2/app/secret/reset`)
			if gotReset != test.want {
				t.Fatalf("secret reset rendered=%t, want %t", gotReset, test.want)
			}
		})
	}
}

func TestOAuth2PKCEDisableHiddenForPublicClients(t *testing.T) {
	for _, test := range []struct {
		clientType  string
		wantDisable bool
	}{
		{clientType: "public", wantDisable: false},
		{clientType: "confidential", wantDisable: true},
	} {
		t.Run(test.clientType, func(t *testing.T) {
			client := domain.OAuth2Client{Name: "app", DisplayName: "App", ClientType: test.clientType, Attrs: map[string][]string{}}
			var output bytes.Buffer
			if err := OAuth2ClientDetail(OAuth2ClientData{LayoutData: testLayout(), Client: client}).Render(context.Background(), &output); err != nil {
				t.Fatal(err)
			}
			html := output.String()
			gotDisable := strings.Contains(html, `/oauth2/app/pkce`)
			if gotDisable != test.wantDisable {
				t.Fatalf("pkce disable form rendered=%t, want %t", gotDisable, test.wantDisable)
			}
			if !test.wantDisable && !strings.Contains(html, "requires PKCE for public OAuth2 clients") {
				t.Fatalf("public client missing required PKCE explanation")
			}
		})
	}
}
