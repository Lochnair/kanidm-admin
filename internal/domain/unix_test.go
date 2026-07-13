package domain

import "testing"

func TestParseGID(t *testing.T) {
	for _, raw := range []string{"-1", "4294967296", "0"} {
		if _, err := ParseGID(raw); err == nil {
			t.Fatalf("accepted GID %s", raw)
		}
	}
	if gid, err := ParseGID("4294967295"); err != nil || gid == nil || *gid != 4294967295 {
		t.Fatalf("uint32 max: %v %v", gid, err)
	}
}

func TestValidateShell(t *testing.T) {
	for _, shell := range []string{"bin/sh", "/bin/../evil", "/bin/sh\ncommand"} {
		if ValidateShell(shell) == nil {
			t.Fatalf("accepted shell %q", shell)
		}
	}
}
