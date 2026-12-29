package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestGroupAccountPolicyFromAttrs(t *testing.T) {
	p, err := GroupAccountPolicyFromAttrs(map[string][]string{
		"class": {"object", "group"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.Enabled {
		t.Fatalf("expected disabled policy")
	}

	if len(p.WebAuthnAttestationCAList) != 0 {
		t.Fatalf("expected empty WebAuthnAttestationCAList, got %v", p.WebAuthnAttestationCAList)
	}

	p, err = GroupAccountPolicyFromAttrs(map[string][]string{
		"class":                        {"object", "group", "account_policy"},
		"credential_type_minimum":      {"passkey"},
		"auth_password_minimum_length": {"16"},
		"authsession_expiry":           {"3600"},
		"privilege_expiry":             {"900"},
		"webauthn_attestation_ca_list": {"YubiKey 5 Series", "SoloKey 2"},
		"limit_search_max_results":     {"250"},
		"limit_search_max_filter_test": {"500"},
		"allow_primary_cred_fallback":  {"true"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !p.Enabled {
		t.Fatalf("expected enabled policy")
	}
	if p.CredentialTypeMinimum != "passkey" {
		t.Fatalf("CredentialTypeMinimum = %q", p.CredentialTypeMinimum)
	}
	if p.PasswordMinimumLength == nil || *p.PasswordMinimumLength != 16 {
		t.Fatalf("PasswordMinimumLength = %v", p.PasswordMinimumLength)
	}
	if p.AuthExpiry == nil || *p.AuthExpiry != 3600 {
		t.Fatalf("AuthExpiry = %v", p.AuthExpiry)
	}
	if p.PrivilegeExpiry == nil || *p.PrivilegeExpiry != 900 {
		t.Fatalf("PrivilegeExpiry = %v", p.PrivilegeExpiry)
	}
	if len(p.WebAuthnAttestationCAList) != 2 || p.WebAuthnAttestationCAList[0] != "YubiKey 5 Series" || p.WebAuthnAttestationCAList[1] != "SoloKey 2" {
		t.Fatalf("WebAuthnAttestationCAList = %v", p.WebAuthnAttestationCAList)
	}
	if p.LimitSearchMaxResults == nil || *p.LimitSearchMaxResults != 250 {
		t.Fatalf("LimitSearchMaxResults = %v", p.LimitSearchMaxResults)
	}
	if p.LimitSearchMaxFilterTest == nil || *p.LimitSearchMaxFilterTest != 500 {
		t.Fatalf("LimitSearchMaxFilterTest = %v", p.LimitSearchMaxFilterTest)
	}
	if p.AllowPrimaryCredFallback == nil || !*p.AllowPrimaryCredFallback {
		t.Fatalf("AllowPrimaryCredFallback = %v", p.AllowPrimaryCredFallback)
	}

	// Single WebAuthn attestation CA description entry also parses cleanly.
	p1, err := GroupAccountPolicyFromAttrs(map[string][]string{
		"class":                        {"account_policy"},
		"webauthn_attestation_ca_list": {"YubiKey 5 Series"},
	})
	if err != nil {
		t.Fatalf("unexpected error for single CA entry: %v", err)
	}
	if len(p1.WebAuthnAttestationCAList) != 1 || p1.WebAuthnAttestationCAList[0] != "YubiKey 5 Series" {
		t.Fatalf("single WebAuthnAttestationCAList = %v", p1.WebAuthnAttestationCAList)
	}

	_, err = GroupAccountPolicyFromAttrs(map[string][]string{
		"class":              {"account_policy"},
		"authsession_expiry": {"not-a-number"},
	})
	if !errors.Is(err, ErrMalformedEntry) {
		t.Fatalf("expected ErrMalformedEntry, got %v", err)
	}

	_, err = GroupAccountPolicyFromAttrs(map[string][]string{
		"class":                       {"account_policy"},
		"allow_primary_cred_fallback": {"maybe"},
	})
	if !errors.Is(err, ErrMalformedEntry) {
		t.Fatalf("expected ErrMalformedEntry for bad bool, got %v", err)
	}
}

func TestValidateCredentialTypeMinimum(t *testing.T) {
	for _, valid := range []string{"any", "mfa", "passkey", "attested_passkey", " mfa "} {
		got, err := ValidateCredentialTypeMinimum(valid)
		if err != nil || got != strings.TrimSpace(valid) {
			t.Fatalf("ValidateCredentialTypeMinimum(%q) = %q, %v", valid, got, err)
		}
	}
	for _, invalid := range []string{"", "password", "MFA", "totp"} {
		if _, err := ValidateCredentialTypeMinimum(invalid); err == nil {
			t.Fatalf("expected error for %q", invalid)
		}
	}
}

func TestParseOptionalUint32(t *testing.T) {
	v, err := ParseOptionalUint32("  ", "Expiry")
	if err != nil || v != nil {
		t.Fatalf("expected nil for empty input, got %v, %v", v, err)
	}
	v, err = ParseOptionalUint32("0", "Expiry")
	if err != nil || v == nil || *v != 0 {
		t.Fatalf("expected 0, got %v, %v", v, err)
	}
	v, err = ParseOptionalUint32("3600", "Expiry")
	if err != nil || v == nil || *v != 3600 {
		t.Fatalf("expected 3600, got %v, %v", v, err)
	}
	for _, bad := range []string{"-1", "abc", "4294967296"} {
		if _, err := ParseOptionalUint32(bad, "Expiry"); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestValidateWebAuthnAttestationCAList(t *testing.T) {
	got, err := ValidateWebAuthnAttestationCAList(`  {"cas": {}}  `)
	if err != nil || got != `{"cas": {}}` {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"", "[]", "null", "{invalid", `"string"`} {
		if _, err := ValidateWebAuthnAttestationCAList(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestParseGroupMembers(t *testing.T) {
	got, err := ParseGroupMembers("alice, bob\r\nalice\n carol , ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"alice", "bob", "carol"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if _, err := ParseGroupMembers(" \n , "); err == nil {
		t.Fatalf("expected error for empty members")
	}
	if _, err := ParseGroupMembers("alice smith"); err == nil {
		t.Fatalf("expected error for whitespace inside member identifier")
	}
}
