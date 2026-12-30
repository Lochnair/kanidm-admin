package domain

import (
	"strings"
	"testing"
)

func TestDomainInfoFromEntry(t *testing.T) {
	entry := Entry{
		Attrs: map[string][]string{
			"uuid":                          {"00000000-0000-0000-0000-000000000001"},
			"domain_uuid":                   {"11111111-1111-1111-1111-111111111111"},
			"domain_name":                   {"idm.example.com"},
			"domain_display_name":           {"Example Identity"},
			"version":                       {"10"},
			"domain_ldap_basedn":            {"dc=idm,dc=example,dc=com"},
			"ldap_max_queryable_attrs":      {"16"},
			"ldap_allow_unix_pw_bind":       {"false"},
			"domain_allow_account_recovery": {"true"},
			"domain_allow_easter_eggs":      {"false"},
			"domain_development_taint":      {"false"},
			"key_internal_data": {
				"key-b: valid Es256 2026-01-01T00:00:00Z",
				"key-a: valid Es256 2025-01-01T00:00:00Z",
			},
			"image": {"logo.png"},
		},
	}

	info, err := DomainInfoFromEntry(entry)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.ID != "00000000-0000-0000-0000-000000000001" {
		t.Fatalf("ID = %q", info.ID)
	}
	if info.DomainUUID != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("DomainUUID = %q", info.DomainUUID)
	}
	if info.Name != "idm.example.com" || info.DisplayName != "Example Identity" {
		t.Fatalf("unexpected name/display: %+v", info)
	}
	if info.Level == nil || *info.Level != 10 {
		t.Fatalf("Level = %v", info.Level)
	}
	if info.LDAPBaseDN != "dc=idm,dc=example,dc=com" {
		t.Fatalf("LDAPBaseDN = %q", info.LDAPBaseDN)
	}
	if info.LDAPMaxQueryableAttrs == nil || *info.LDAPMaxQueryableAttrs != 16 {
		t.Fatalf("LDAPMaxQueryableAttrs = %v", info.LDAPMaxQueryableAttrs)
	}
	if info.LDAPAllowUnixPWBind == nil || *info.LDAPAllowUnixPWBind {
		t.Fatalf("LDAPAllowUnixPWBind = %v", info.LDAPAllowUnixPWBind)
	}
	if info.AllowAccountRecovery == nil || !*info.AllowAccountRecovery {
		t.Fatalf("AllowAccountRecovery = %v", info.AllowAccountRecovery)
	}
	if info.AllowEasterEggs == nil || *info.AllowEasterEggs {
		t.Fatalf("AllowEasterEggs = %v", info.AllowEasterEggs)
	}
	if info.DevelopmentTaint == nil || *info.DevelopmentTaint {
		t.Fatalf("DevelopmentTaint = %v", info.DevelopmentTaint)
	}
	if !info.HasImage {
		t.Fatalf("expected HasImage=true")
	}
	if len(info.SigningKeys) != 2 || info.SigningKeys[0].ID != "key-a" || info.SigningKeys[1].ID != "key-b" {
		t.Fatalf("unexpected SigningKeys: %+v", info.SigningKeys)
	}
}

func TestValidateDomainSettings(t *testing.T) {
	if got, err := ValidateDomainDisplayName("  Example Corp  "); err != nil || got != "Example Corp" {
		t.Fatalf("ValidateDomainDisplayName = %q, %v", got, err)
	}
	if _, err := ValidateDomainDisplayName("   "); err == nil {
		t.Fatal("expected error for blank display name")
	}
	if _, err := ValidateDomainDisplayName("bad\nname"); err == nil {
		t.Fatal("expected error for control char in display name")
	}
	// Multi-byte UTF-8 runes: 256 runes (>256 bytes) must pass; 257 runes must fail.
	if _, err := ValidateDomainDisplayName(strings.Repeat("é", 256)); err != nil {
		t.Fatalf("expected 256 multi-byte runes to pass display name validation, got %v", err)
	}
	if _, err := ValidateDomainDisplayName(strings.Repeat("é", 257)); err == nil {
		t.Fatal("expected 257 multi-byte runes to fail display name validation")
	}

	if got, err := ValidateLDAPBaseDN("DC=Example, dc=com, ou=People"); err != nil || got != "dc=Example,dc=com,ou=People" {
		t.Fatalf("ValidateLDAPBaseDN = %q, %v", got, err)
	}
	for _, bad := range []string{"", "cn=admin,dc=example", "dc=bad value", "dc=", "justtext"} {
		if _, err := ValidateLDAPBaseDN(bad); err == nil {
			t.Fatalf("expected error for LDAP base DN %q", bad)
		}
	}

	if got, err := ValidateLDAPMaxQueryableAttrs("32"); err != nil || got != 32 {
		t.Fatalf("ValidateLDAPMaxQueryableAttrs = %d, %v", got, err)
	}
	for _, bad := range []string{"", "0", "-1", "abc"} {
		if _, err := ValidateLDAPMaxQueryableAttrs(bad); err == nil {
			t.Fatalf("expected error for max attrs %q", bad)
		}
	}

	if v, err := ParseBoolSetting("TRUE"); err != nil || !v {
		t.Fatalf("ParseBoolSetting(TRUE) = %v, %v", v, err)
	}
	if v, err := ParseBoolSetting("false"); err != nil || v {
		t.Fatalf("ParseBoolSetting(false) = %v, %v", v, err)
	}
	if _, err := ParseBoolSetting("yes"); err == nil {
		t.Fatal("expected error for non-bool")
	}
}

func TestParsePasswordBadlistAndDeniedNames(t *testing.T) {
	pw, err := ParsePasswordBadlist("pass1\r\n\npass2\npass1\n  \n")
	if err != nil {
		t.Fatalf("ParsePasswordBadlist error: %v", err)
	}
	if len(pw) != 2 || pw[0] != "pass1" || pw[1] != "pass2" {
		t.Fatalf("unexpected badlist: %+v", pw)
	}
	if _, err := ParsePasswordBadlist("\n  \r\n"); err == nil {
		t.Fatal("expected error for empty badlist")
	}
	if _, err := ParsePasswordBadlist(strings.Repeat("a", MaxPasswordBadlistEntryBytes+1)); err == nil {
		t.Fatal("expected error for oversized badlist entry")
	}

	names, err := ParseDeniedNames("  root \nAdmin\nadmin\n\npostmaster\r\n")
	if err != nil {
		t.Fatalf("ParseDeniedNames error: %v", err)
	}
	if len(names) != 3 || names[0] != "root" || names[1] != "Admin" || names[2] != "postmaster" {
		t.Fatalf("unexpected denied names: %+v", names)
	}
	if _, err := ParseDeniedNames("   "); err == nil {
		t.Fatal("expected error for empty denied names")
	}
	if _, err := ParseDeniedNames(strings.Repeat("é", MaxDeniedNameBytes)); err != nil {
		t.Fatalf("expected %d multi-byte runes to pass denied name validation, got %v", MaxDeniedNameBytes, err)
	}
	if _, err := ParseDeniedNames(strings.Repeat("é", MaxDeniedNameBytes+1)); err == nil {
		t.Fatalf("expected %d multi-byte runes to fail denied name validation", MaxDeniedNameBytes+1)
	}
}

func TestValidateFeatureIDAndSort(t *testing.T) {
	if got, err := ValidateFeatureID("  example_feature-1.0 "); err != nil || got != "example_feature-1.0" {
		t.Fatalf("ValidateFeatureID = %q, %v", got, err)
	}
	for _, bad := range []string{"", "../etc", "bad/slash", "has space"} {
		if _, err := ValidateFeatureID(bad); err == nil {
			t.Fatalf("expected error for feature ID %q", bad)
		}
	}

	feats := []ServerFeature{
		{ID: "2", Name: "zebra"},
		{ID: "1", Name: "alpha"},
	}
	SortServerFeatures(feats)
	if feats[0].Name != "alpha" || feats[1].Name != "zebra" {
		t.Fatalf("unexpected sort order: %+v", feats)
	}
}
