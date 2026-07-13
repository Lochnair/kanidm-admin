package templates

import "testing"

func TestSecretRenders(t *testing.T) {
	assertComponentRenders(t, Secret(SecretData{LayoutData: testLayout(), Kind: "API token", Secret: "secret", BackURL: "/", OneTime: true}))
}
