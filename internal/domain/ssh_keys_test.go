package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func testPublicKey(algorithm string) string {
	blob := make([]byte, 4+len(algorithm)+8)
	binary.BigEndian.PutUint32(blob, uint32(len(algorithm)))
	copy(blob[4:], algorithm)
	copy(blob[4+len(algorithm):], "testdata")
	return algorithm + " " + base64.StdEncoding.EncodeToString(blob) + " test@example"
}

func TestParseSSHKeyAlgorithmsAndFingerprint(t *testing.T) {
	for _, algorithm := range []string{"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"} {
		raw := testPublicKey(algorithm)
		key, err := ParseSSHKey("primary", raw)
		if err != nil {
			t.Fatalf("%s: %v", algorithm, err)
		}
		blob, _ := base64.StdEncoding.DecodeString(strings.Fields(raw)[1])
		digest := sha256.Sum256(blob)
		want := "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
		if key.Fingerprint != want || key.Algorithm != algorithm || key.Comment != "test@example" {
			t.Fatalf("unexpected key: %#v", key)
		}
	}
}

func TestSSHKeyRejectsPrivateAndMalformedInput(t *testing.T) {
	for _, raw := range []string{"-----BEGIN OPENSSH PRIVATE KEY-----", "ssh-ed25519 !!!", testPublicKey("ssh-rsa") + "\ncommand"} {
		if _, err := ParseSSHKey("key", raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	if _, err := ParseSSHKey("", testPublicKey("ssh-ed25519")); err == nil {
		t.Fatal("accepted empty tag")
	}
}
