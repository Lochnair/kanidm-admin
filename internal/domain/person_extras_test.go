package domain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testSelfSignedCert(t *testing.T) (pemStr string, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "alice@example.test"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(pemBytes), der
}

func TestParseClientCertificatePEM(t *testing.T) {
	validPEM, _ := testSelfSignedCert(t)
	normalized, fp, err := ParseClientCertificatePEM("  " + validPEM + "\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(normalized, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("unexpected normalized PEM: %q", normalized)
	}
	if len(fp) != 64 {
		t.Fatalf("expected 64-char sha256 hex fingerprint, got %q", fp)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"private key", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"},
		{"not pem", "not-a-cert"},
		{"wrong block type", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"},
		{"trailing data", validPEM + "\nextra"},
		{"invalid der", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParseClientCertificatePEM(tc.raw); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestClientCertificateFromEntry(t *testing.T) {
	if s := ClientCertificateFromEntry(nil); s.Configured {
		t.Fatal("nil entry should not be configured")
	}
	validPEM, der := testSelfSignedCert(t)
	status := ClientCertificateFromEntry(&Entry{Attrs: map[string][]string{
		"uuid":        {"cert-uuid-1"},
		"certificate": {validPEM},
	}})
	if !status.Configured || status.UUID != "cert-uuid-1" || !strings.Contains(status.Subject, "alice@example.test") || len(status.FingerprintSHA256) != 64 {
		t.Fatalf("unexpected status from PEM: %+v", status)
	}

	derStatus := ClientCertificateFromEntry(&Entry{Attrs: map[string][]string{
		"uuid":        {"cert-uuid-2"},
		"certificate": {base64.StdEncoding.EncodeToString(der)},
	}})
	if !derStatus.Configured || derStatus.FingerprintSHA256 != status.FingerprintSHA256 {
		t.Fatalf("unexpected status from base64 DER: %+v", derStatus)
	}

	if got := ClientCertificatesFromEntries(nil); len(got) != 0 {
		t.Fatalf("expected empty slice for nil entries, got %+v", got)
	}
	list := ClientCertificatesFromEntries([]Entry{
		{Attrs: map[string][]string{"uuid": {"cert-uuid-1"}, "certificate": {validPEM}}},
		{Attrs: map[string][]string{"uuid": {"cert-uuid-2"}, "certificate": {base64.StdEncoding.EncodeToString(der)}}},
	})
	if len(list) != 2 || list[0].UUID != "cert-uuid-1" || list[1].UUID != "cert-uuid-2" {
		t.Fatalf("unexpected ClientCertificatesFromEntries result: %+v", list)
	}
}

func TestValidateApplicationPasswordLabel(t *testing.T) {
	got, err := ValidateApplicationPasswordLabel("  IMAP laptop  ")
	if err != nil || got != "IMAP laptop" {
		t.Fatalf("got %q, err %v", got, err)
	}
	if _, err := ValidateApplicationPasswordLabel("   "); err == nil {
		t.Fatal("expected error for empty label")
	}
	if _, err := ValidateApplicationPasswordLabel(strings.Repeat("a", 129)); err == nil {
		t.Fatal("expected error for >128 chars")
	}
	multiByteOK := strings.Repeat("é", 65) // 130 UTF-8 bytes, 65 runes
	if got, err := ValidateApplicationPasswordLabel(multiByteOK); err != nil || got != multiByteOK {
		t.Fatalf("expected 65 multi-byte runes to pass, got %q, err %v", got, err)
	}
	if _, err := ValidateApplicationPasswordLabel(strings.Repeat("é", 129)); err == nil {
		t.Fatal("expected error for 129 multi-byte runes")
	}
	if _, err := ValidateApplicationPasswordLabel("bad\nlabel"); err == nil {
		t.Fatal("expected error for control char")
	}
}

func TestParseScimPersonApplicationPasswordsAndApps(t *testing.T) {
	raw := map[string]any{
		"id": "person-uuid",
		"application_password": []any{
			map[string]any{"uuid": "p-2", "label": "Zed", "applicationUuid": "app-2"},
			map[string]any{"uuid": "p-1", "label": "Alpha", "application_uuid": "app-1"},
		},
	}
	pwds := ParseScimPersonApplicationPasswords(raw)
	if len(pwds) != 2 || pwds[0].Label != "Alpha" || pwds[0].ApplicationUUID != "app-1" || pwds[1].Label != "Zed" {
		t.Fatalf("unexpected parsed application passwords: %+v", pwds)
	}

	appsRaw := map[string]any{
		"resources": []any{
			map[string]any{"id": "app-2", "name": "mail", "displayname": "Mail Server"},
			map[string]any{"id": "app-1", "name": "caldav"},
		},
	}
	apps := ParseScimApplications(appsRaw)
	if len(apps) != 2 || apps[0].DisplayName != "Mail Server" || apps[1].DisplayName != "caldav" {
		t.Fatalf("unexpected parsed SCIM applications: %+v", apps)
	}
}
