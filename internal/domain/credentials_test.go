package domain

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCredentialProtocolRepresentations(t *testing.T) {
	var status CredentialStatus
	if err := json.Unmarshal([]byte(`{"creds":[{"uuid":"00000000-0000-0000-0000-000000000001","type_":{"PasswordMfa":[["phone"],["legacy-key"],6]}},{"uuid":"00000000-0000-0000-0000-000000000002","type_":{"Passkey":["laptop"]}},{"uuid":"00000000-0000-0000-0000-000000000003","type_":"GeneratedPassword"}]}`), &status); err != nil {
		t.Fatal(err)
	}
	if got := status.Credentials[0].Type; got.Kind != "PasswordMfa" || got.BackupCodeCount != 6 || got.TOTPLabels[0] != "phone" || got.SecurityKeyLabels[0] != "legacy-key" {
		t.Fatalf("unexpected MFA detail: %#v", got)
	}
	if got := status.Credentials[2]; got.UUID != "00000000-0000-0000-0000-000000000003" || got.Type.Kind != "GeneratedPassword" {
		t.Fatalf("unexpected generated password detail: %#v", got)
	}
	var reg CURegState
	if err := json.Unmarshal([]byte(`{"TotpCheck":{"accountname":"Alice Example","issuer":"Example ID","secret":[1,2,3],"algo":"sha256","step":30,"digits":6}}`), &reg); err != nil {
		t.Fatal(err)
	}
	uri, err := reg.TOTP.URI()
	if err != nil {
		t.Fatal(err)
	}
	if uri != "otpauth://totp/Example%20ID:Alice%20Example?secret=AEBAG&issuer=Example%20ID&algorithm=SHA256&digits=6&period=30" {
		t.Fatalf("unexpected URI %s", uri)
	}
	var feedback []PasswordFeedback
	if err := json.Unmarshal([]byte(`[{"tooshort":10},{"toolong":128},"badlisted"]`), &feedback); err != nil {
		t.Fatal(err)
	}
	if len(feedback) != 3 || feedback[0].Friendly() != "Use at least 10 characters." || feedback[1].Friendly() != "Use at most 128 characters." || feedback[2].Friendly() != "This password is on a block list." {
		t.Fatalf("unexpected feedback: %#v", feedback)
	}
}

func TestWebAuthnOriginCompatibility(t *testing.T) {
	tests := []struct {
		name, scheme, host, rp string
		want                   bool
	}{{"exact", "https", "idm.example.test", "idm.example.test", true}, {"subdomain", "https", "admin.idm.example.test", "idm.example.test", true}, {"unrelated", "https", "admin.example.net", "idm.example.test", false}, {"suffix attack", "https", "evilidm.example.test", "idm.example.test", false}, {"http", "http", "idm.example.test", "idm.example.test", false}, {"localhost", "http", "localhost", "localhost", true}, {"localhost unrelated", "http", "localhost", "idm.example.test", false}, {"IP", "https", "127.0.0.1", "127.0.0.1", false}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := WebAuthnOriginCompatible(tt.scheme, tt.host, tt.rp); got != tt.want {
				t.Fatalf("got %v want %v", got, tt.want)
			}
		})
	}
}
func TestCredentialLabelValidation(t *testing.T) {
	for _, value := range []string{"", "x\nvalue", strings.Repeat("x", 129)} {
		if ValidateCredentialLabel(value) == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	if err := ValidateCredentialLabel("work laptop"); err != nil {
		t.Fatal(err)
	}
}
