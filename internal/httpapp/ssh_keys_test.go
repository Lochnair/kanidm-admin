package httpapp

import "testing"

func TestSSHKeyMutationsRequireCSRF(t *testing.T) {
	assertMutationsRequireCSRF(t, "/people/alice/ssh-keys")
}
