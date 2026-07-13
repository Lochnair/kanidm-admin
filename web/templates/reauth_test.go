package templates

import "testing"

func TestReauthRenders(t *testing.T) {
	assertComponentRenders(t, Reauth(ReauthData{LayoutData: testLayout(), ReturnTo: "/oauth2"}))
}
