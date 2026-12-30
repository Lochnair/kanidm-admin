package domain

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxPasswordBadlistUploadItems caps a single badlist batch so worst-case
	// entries (1,000 × 512 B) stay safely under the 1 MiB HTTP form body limit.
	MaxPasswordBadlistUploadItems = 1000
	MaxPasswordBadlistEntryBytes  = 512
	MaxDeniedNamesBatchItems      = 1000
	MaxDeniedNameBytes            = 256
)

type DomainInfo struct {
	ID                    string
	Name                  string
	DisplayName           string
	DomainUUID            string
	Level                 *uint32
	LDAPBaseDN            string
	LDAPMaxQueryableAttrs *uint32
	LDAPAllowUnixPWBind   *bool
	AllowAccountRecovery  *bool
	AllowEasterEggs       *bool
	DevelopmentTaint      *bool
	SigningKeys           []OAuth2CryptoKey
	HasImage              bool
	Attrs                 map[string][]string
}

type ServerFeature struct {
	ID          string
	Name        string
	Description string
	Enabled     bool
}

func (f ServerFeature) TargetID() string {
	if strings.TrimSpace(f.Name) != "" {
		return strings.TrimSpace(f.Name)
	}
	return strings.TrimSpace(f.ID)
}

func DomainInfoFromEntry(e Entry) (DomainInfo, error) {
	var out DomainInfo
	var err error
	if out.ID, err = single(e.Attrs, "uuid"); err != nil {
		return out, err
	}
	if out.DomainUUID, err = single(e.Attrs, "domain_uuid", "domainuuid"); err != nil {
		return out, err
	}
	if out.DomainUUID == "" {
		out.DomainUUID = out.ID
	}
	if out.Name, err = single(e.Attrs, "domain_name", "domainname", "name"); err != nil {
		return out, err
	}
	if out.DisplayName, err = single(e.Attrs, "domain_display_name", "domaindisplayname", "displayname"); err != nil {
		return out, err
	}
	if out.Level, err = uint32Attr(e.Attrs, "version", "domain_level", "domainlevel"); err != nil {
		return out, err
	}
	if out.LDAPBaseDN, err = single(e.Attrs, "domain_ldap_basedn", "domainldapbasedn"); err != nil {
		return out, err
	}
	if out.LDAPMaxQueryableAttrs, err = uint32Attr(e.Attrs, "ldap_max_queryable_attrs", "ldapmaxqueryableattrs"); err != nil {
		return out, err
	}
	if out.LDAPAllowUnixPWBind, err = boolAttr(e.Attrs, "ldap_allow_unix_pw_bind", "ldapallowunixpwbind"); err != nil {
		return out, err
	}
	if out.AllowAccountRecovery, err = boolAttr(e.Attrs, "domain_allow_account_recovery", "domainallowaccountrecovery"); err != nil {
		return out, err
	}
	if out.AllowEasterEggs, err = boolAttr(e.Attrs, "domain_allow_easter_eggs", "domainalloweastereggs"); err != nil {
		return out, err
	}
	if out.DevelopmentTaint, err = boolAttr(e.Attrs, "domain_development_taint", "domaindevelopmenttaint"); err != nil {
		return out, err
	}
	out.SigningKeys = parseOAuth2CryptoKeys(attr(e.Attrs, "key_internal_data", "keyinternaldata"))
	out.HasImage = len(attr(e.Attrs, "image")) > 0
	out.Attrs = cloneAttrs(e.Attrs)
	return out, nil
}

func ValidateDomainDisplayName(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("display name is required")
	}
	if utf8.RuneCountInString(value) > 256 {
		return "", errors.New("display name must be 256 characters or fewer")
	}
	if hasControlChar(value) {
		return "", errors.New("display name must not contain control characters")
	}
	return value, nil
}

var (
	ldapDNValuePattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	featureIDPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

func ValidateLDAPBaseDN(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("LDAP base DN is required")
	}
	if len(value) > 256 {
		return "", errors.New("LDAP base DN must be 256 characters or fewer")
	}
	parts := strings.Split(value, ",")
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return "", errors.New("LDAP base DN must be comma-separated dc=, o=, or ou= components (e.g. dc=example,dc=com)")
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		if k != "dc" && k != "o" && k != "ou" {
			return "", errors.New("LDAP base DN components must use dc, o, or ou")
		}
		if !ldapDNValuePattern.MatchString(v) {
			return "", errors.New("LDAP base DN component values must contain only alphanumerics or hyphens")
		}
		normalized = append(normalized, k+"="+v)
	}
	return strings.Join(normalized, ","), nil
}

func ValidateLDAPMaxQueryableAttrs(raw string) (uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, errors.New("maximum queryable LDAP attributes is required")
	}
	parsed, err := strconv.ParseUint(trimmed, 10, 32)
	if err != nil || parsed == 0 {
		return 0, errors.New("maximum queryable LDAP attributes must be a positive integer")
	}
	return uint32(parsed), nil
}

func ParseBoolSetting(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, errors.New("value must be true or false")
	}
}

func ParsePasswordBadlist(raw string) ([]string, error) {
	lines := strings.Split(raw, "\n")
	seen := make(map[string]struct{}, len(lines))
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		entry := strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(entry) == "" {
			continue
		}
		if len(entry) > MaxPasswordBadlistEntryBytes {
			return nil, fmt.Errorf("password badlist entries must be %d bytes or fewer", MaxPasswordBadlistEntryBytes)
		}
		if hasControlChar(entry) {
			return nil, errors.New("password badlist entries must not contain control characters")
		}
		if _, dup := seen[entry]; dup {
			continue
		}
		seen[entry] = struct{}{}
		out = append(out, entry)
		if len(out) > MaxPasswordBadlistUploadItems {
			return nil, fmt.Errorf("upload at most %d badlist entries at a time", MaxPasswordBadlistUploadItems)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("enter at least one password to add to the badlist")
	}
	return out, nil
}

func ParseDeniedNames(raw string) ([]string, error) {
	lines := strings.Split(raw, "\n")
	seen := make(map[string]struct{}, len(lines))
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		if utf8.RuneCountInString(name) > MaxDeniedNameBytes {
			return nil, fmt.Errorf("denied names must be %d characters or fewer", MaxDeniedNameBytes)
		}
		if hasControlChar(name) {
			return nil, errors.New("denied names must not contain control characters")
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, name)
		if len(out) > MaxDeniedNamesBatchItems {
			return nil, fmt.Errorf("submit at most %d denied names at a time", MaxDeniedNamesBatchItems)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("enter at least one denied name")
	}
	return out, nil
}

func ValidateFeatureID(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !featureIDPattern.MatchString(value) {
		return "", errors.New("invalid feature identifier")
	}
	return value, nil
}

func SortServerFeatures(features []ServerFeature) {
	sort.SliceStable(features, func(i, j int) bool {
		li := strings.ToLower(features[i].TargetID())
		lj := strings.ToLower(features[j].TargetID())
		if li != lj {
			return li < lj
		}
		return features[i].ID < features[j].ID
	})
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
