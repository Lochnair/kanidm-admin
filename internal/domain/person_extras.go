package domain

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxCertificateBytes = 64 * 1024

type ClientCertificateStatus struct {
	Configured        bool
	UUID              string
	Subject           string
	Issuer            string
	NotBefore         string
	NotAfter          string
	FingerprintSHA256 string
	CertificatePEM    string
	Attrs             map[string][]string
}

type ApplicationPassword struct {
	UUID            string `json:"uuid"`
	Label           string `json:"label"`
	ApplicationUUID string `json:"applicationUuid,omitempty"`
	Secret          string `json:"secret,omitempty"`
}

type ApplicationPasswordCreateInput struct {
	ApplicationUUID string `json:"applicationUuid"`
	Label           string `json:"label"`
}

type ScimApplication struct {
	ID          string
	Name        string
	DisplayName string
	LinkedGroup string
	Raw         map[string]any
}

func (a ScimApplication) TargetID() string {
	if strings.TrimSpace(a.Name) != "" {
		return strings.TrimSpace(a.Name)
	}
	return strings.TrimSpace(a.ID)
}

// ParseClientCertificatePEM validates a PEM-encoded X.509 certificate,
// rejecting private keys, malformed PEM, and trailing data.
func ParseClientCertificatePEM(raw string) (normalizedPEM string, fingerprintSHA256 string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("certificate PEM is required")
	}
	if len(trimmed) > maxCertificateBytes {
		return "", "", errors.New("certificate PEM is too large")
	}
	if strings.Contains(strings.ToUpper(trimmed), "PRIVATE KEY") {
		return "", "", errors.New("private keys must not be uploaded")
	}
	block, rest := pem.Decode([]byte(trimmed))
	if block == nil {
		return "", "", errors.New("certificate must be valid PEM")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return "", "", errors.New("provide a single PEM certificate")
	}
	if block.Type != "CERTIFICATE" {
		return "", "", errors.New("PEM block must be a CERTIFICATE")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", errors.New("invalid X.509 certificate")
	}
	sum := sha256.Sum256(cert.Raw)
	normalized := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})))
	return normalized, hex.EncodeToString(sum[:]), nil
}

func ClientCertificatesFromEntries(entries []Entry) []ClientCertificateStatus {
	if len(entries) == 0 {
		return nil
	}
	out := make([]ClientCertificateStatus, 0, len(entries))
	for i := range entries {
		status := ClientCertificateFromEntry(&entries[i])
		if status.Configured {
			out = append(out, status)
		}
	}
	return out
}

func ClientCertificateFromEntry(entry *Entry) ClientCertificateStatus {
	if entry == nil || len(entry.Attrs) == 0 {
		return ClientCertificateStatus{}
	}
	status := ClientCertificateStatus{
		Configured: true,
		UUID:       firstOf(entry.Attrs, "uuid"),
		Attrs:      cloneAttrs(entry.Attrs),
	}
	rawCert := strings.TrimSpace(firstOf(entry.Attrs, "certificate"))
	if rawCert == "" {
		return status
	}
	if cert, pemText := decodeCertificateValue(rawCert); cert != nil {
		status.Subject = cert.Subject.String()
		status.Issuer = cert.Issuer.String()
		status.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
		status.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		sum := sha256.Sum256(cert.Raw)
		status.FingerprintSHA256 = hex.EncodeToString(sum[:])
		status.CertificatePEM = pemText
	}
	return status
}

func decodeCertificateValue(raw string) (*x509.Certificate, string) {
	if block, _ := pem.Decode([]byte(raw)); block != nil && block.Type == "CERTIFICATE" {
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			return cert, strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: cert.Raw,
			})))
		}
	}
	compact := strings.Join(strings.Fields(raw), "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		der, err := enc.DecodeString(compact)
		if err != nil {
			continue
		}
		if cert, err := x509.ParseCertificate(der); err == nil {
			return cert, strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: cert.Raw,
			})))
		}
	}
	return nil, ""
}

func ValidateApplicationPasswordLabel(raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if label == "" {
		return "", errors.New("label is required")
	}
	if utf8.RuneCountInString(label) > 128 {
		return "", errors.New("label must be at most 128 characters")
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return "", errors.New("label must not contain control characters")
		}
	}
	return label, nil
}

func ParseScimPersonApplicationPasswords(raw map[string]any) []ApplicationPassword {
	if len(raw) == 0 {
		return nil
	}
	var values []any
	for _, key := range []string{"application_password", "applicationPassword", "application_passwords", "applicationPasswords"} {
		v, ok := raw[key]
		if !ok || v == nil {
			continue
		}
		switch typed := v.(type) {
		case []any:
			values = typed
		case map[string]any:
			values = []any{typed}
		}
		if len(values) > 0 {
			break
		}
	}
	if len(values) == 0 {
		return nil
	}
	out := make([]ApplicationPassword, 0, len(values))
	for _, item := range values {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		pwd := ApplicationPassword{
			UUID:            scimString(m, "uuid", "id"),
			Label:           scimString(m, "label", "name"),
			ApplicationUUID: scimString(m, "applicationUuid", "application_uuid", "application", "appUuid"),
		}
		if pwd.UUID == "" && pwd.Label == "" {
			continue
		}
		out = append(out, pwd)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label != out[j].Label {
			return out[i].Label < out[j].Label
		}
		return out[i].UUID < out[j].UUID
	})
	return out
}

func ParseScimApplication(m map[string]any) (ScimApplication, error) {
	if len(m) == 0 {
		return ScimApplication{}, errors.New("empty application response")
	}
	app := ScimApplication{
		ID:          scimString(m, "id", "uuid"),
		Name:        scimString(m, "name", "userName"),
		DisplayName: scimString(m, "displayname", "displayName"),
		LinkedGroup: scimRefValue(m, "linked_group", "linkedGroup"),
		Raw:         m,
	}
	if app.ID == "" && app.Name == "" {
		return ScimApplication{}, errors.New("application response missing id and name")
	}
	if app.DisplayName == "" {
		app.DisplayName = app.Name
	}
	return app, nil
}

func ParseScimApplications(raw map[string]any) []ScimApplication {
	if len(raw) == 0 {
		return nil
	}
	var resources []any
	for _, key := range []string{"resources", "Resources"} {
		if list, ok := raw[key].([]any); ok {
			resources = list
			break
		}
	}
	if len(resources) == 0 {
		return nil
	}
	out := make([]ScimApplication, 0, len(resources))
	for _, item := range resources {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		app, err := ParseScimApplication(m)
		if err != nil || app.ID == "" {
			continue
		}
		out = append(out, app)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DisplayName != out[j].DisplayName {
			return out[i].DisplayName < out[j].DisplayName
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func scimRefValue(m map[string]any, keys ...string) string {
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case string:
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				return trimmed
			}
		case map[string]any:
			if s := scimString(val, "display", "value", "ref", "$ref", "uuid", "id"); s != "" {
				return s
			}
		case []any:
			for _, elem := range val {
				if s, ok := elem.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
				if sub, ok := elem.(map[string]any); ok {
					if s := scimString(sub, "display", "value", "ref", "$ref", "uuid", "id"); s != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}

func scimString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch s := v.(type) {
		case string:
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		case []any:
			for _, elem := range s {
				if str, ok := elem.(string); ok {
					if trimmed := strings.TrimSpace(str); trimmed != "" {
						return trimmed
					}
				}
			}
		}
	}
	return ""
}
