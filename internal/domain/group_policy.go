package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const maxWebAuthnAttestationCAListBytes = 256 * 1024

var ValidCredentialTypeMinimums = []string{"any", "mfa", "passkey", "attested_passkey"}

type GroupAccountPolicy struct {
	Enabled                    bool
	CredentialTypeMinimum      string
	PasswordMinimumLength      *uint32
	AuthExpiry                 *uint32
	PrivilegeExpiry            *uint32
	WebAuthnAttestationCAList  []string
	LimitSearchMaxResults      *uint32
	LimitSearchMaxFilterTest   *uint32
	AllowPrimaryCredFallback   *bool
}

func GroupAccountPolicyFromAttrs(attrs map[string][]string) (GroupAccountPolicy, error) {
	var out GroupAccountPolicy
	var err error
	out.Enabled = slices.Contains(attrs["class"], "account_policy")
	if out.CredentialTypeMinimum, err = single(attrs, "credential_type_minimum"); err != nil {
		return out, err
	}
	if out.PasswordMinimumLength, err = uint32Attr(attrs, "auth_password_minimum_length"); err != nil {
		return out, err
	}
	if out.AuthExpiry, err = uint32Attr(attrs, "authsession_expiry"); err != nil {
		return out, err
	}
	if out.PrivilegeExpiry, err = uint32Attr(attrs, "privilege_expiry"); err != nil {
		return out, err
	}
	if vals := attrs["webauthn_attestation_ca_list"]; len(vals) > 0 {
		out.WebAuthnAttestationCAList = slices.Clone(vals)
	}
	if out.LimitSearchMaxResults, err = uint32Attr(attrs, "limit_search_max_results"); err != nil {
		return out, err
	}
	if out.LimitSearchMaxFilterTest, err = uint32Attr(attrs, "limit_search_max_filter_test"); err != nil {
		return out, err
	}
	if out.AllowPrimaryCredFallback, err = boolAttr(attrs, "allow_primary_cred_fallback"); err != nil {
		return out, err
	}
	return out, nil
}

func ValidateCredentialTypeMinimum(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !slices.Contains(ValidCredentialTypeMinimums, value) {
		return "", errors.New("credential type minimum must be one of: any, mfa, passkey, attested_passkey")
	}
	return value, nil
}

func ParseUint32(raw, label string) (uint32, error) {
	trimmed := strings.TrimSpace(raw)
	value, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%s must be a non-negative 32-bit integer", label)
	}
	return uint32(value), nil
}

func ParseOptionalUint32(raw, label string) (*uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	value, err := ParseUint32(trimmed, label)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

func ValidateWebAuthnAttestationCAList(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("WebAuthn attestation CA list JSON is required")
	}
	if len(trimmed) > maxWebAuthnAttestationCAListBytes {
		return "", errors.New("WebAuthn attestation CA list JSON exceeds maximum size")
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return "", errors.New("WebAuthn attestation CA list must be a valid JSON object")
	}
	return trimmed, nil
}

func ParseGroupMembers(raw string) ([]string, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ','
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		member := strings.TrimSpace(part)
		if member == "" {
			continue
		}
		if strings.ContainsAny(member, " \t\x00") {
			return nil, errors.New("member identifiers must not contain whitespace")
		}
		if _, exists := seen[member]; exists {
			continue
		}
		seen[member] = struct{}{}
		out = append(out, member)
	}
	if len(out) == 0 {
		return nil, errors.New("provide at least one member identifier, or use Purge members to remove all members")
	}
	return out, nil
}
