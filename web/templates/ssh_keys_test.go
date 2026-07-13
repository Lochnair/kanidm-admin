package templates

import "testing"

func TestSSHKeysCardRenders(t *testing.T) {
	assertComponentRenders(t, SSHKeysCard("person", "alice", nil, "csrf"))
}
