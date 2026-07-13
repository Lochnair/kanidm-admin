package kanidm

import (
	"context"
	"testing"
)

func TestSSHKeyEndpoints(t *testing.T) {
	client, capture := newRequestCapture(t)
	if err := client.AddPersonSSHKey(context.Background(), "alice-uat", "alice", "tag", "ssh-ed25519 AAAA"); err != nil {
		t.Fatal(err)
	}
	requireCaptured(t, capture.joined(), "POST /v1/person/alice/_ssh_pubkeys")
}
