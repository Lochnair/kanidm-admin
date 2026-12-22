package domain

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode"
)

type CredentialStatus struct {
	Credentials []CredentialDetail `json:"creds"`
}

type CredentialDetail struct {
	UUID string               `json:"uuid"`
	Type CredentialDetailType `json:"type_"`
}

type CredentialDetailType struct {
	Kind              string
	PasskeyLabels     []string
	TOTPLabels        []string
	SecurityKeyLabels []string
	BackupCodeCount   int
}

func (t *CredentialDetailType) UnmarshalJSON(data []byte) error {
	*t = CredentialDetailType{}
	var unit string
	if err := json.Unmarshal(data, &unit); err == nil {
		switch unit {
		case "Password", "GeneratedPassword":
			t.Kind = unit
			return nil
		default:
			return fmt.Errorf("unsupported credential detail type %q", unit)
		}
	}
	var tagged map[string]json.RawMessage
	if err := json.Unmarshal(data, &tagged); err != nil || len(tagged) != 1 {
		return errors.New("invalid credential detail type")
	}
	for kind, raw := range tagged {
		t.Kind = kind
		switch kind {
		case "Passkey":
			return json.Unmarshal(raw, &t.PasskeyLabels)
		case "PasswordMfa":
			var fields []json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 3 {
				return errors.New("invalid PasswordMfa credential detail")
			}
			if err := json.Unmarshal(fields[0], &t.TOTPLabels); err != nil {
				return err
			}
			if err := json.Unmarshal(fields[1], &t.SecurityKeyLabels); err != nil {
				return err
			}
			return json.Unmarshal(fields[2], &t.BackupCodeCount)
		default:
			return fmt.Errorf("unsupported credential detail type %q", kind)
		}
	}
	return errors.New("invalid credential detail type")
}

type CUSessionToken struct {
	Token string `json:"token"`
}
type CUIntentToken struct {
	Token      string `json:"token"`
	ExpiryTime int64  `json:"expiry_time"`
}
type CUIntentSend struct {
	TTL   *uint64 `json:"ttl"`
	Email *string `json:"email"`
}

type CUCredState string

const (
	CUCredModifiable CUCredState = "Modifiable"
	CUCredDeleteOnly CUCredState = "DeleteOnly"
	CUCredAccessDeny CUCredState = "AccessDeny"
	CUCredPolicyDeny CUCredState = "PolicyDeny"
)

type CURegWarning string
type PasskeyDetail struct {
	UUID string `json:"uuid"`
	Tag  string `json:"tag"`
}
type TotpSecret struct {
	AccountName string `json:"accountname"`
	Issuer      string `json:"issuer"`
	Secret      []byte `json:"secret"`
	Algorithm   string `json:"algo"`
	Step        uint64 `json:"step"`
	Digits      uint8  `json:"digits"`
}

func (s TotpSecret) URI() (string, error) {
	if s.AccountName == "" || s.Issuer == "" || len(s.Secret) == 0 || s.Step == 0 || s.Digits == 0 {
		return "", errors.New("incomplete TOTP secret")
	}
	algorithm := map[string]string{"sha1": "SHA1", "sha256": "SHA256", "sha512": "SHA512"}[strings.ToLower(s.Algorithm)]
	if algorithm == "" {
		return "", errors.New("unsupported TOTP algorithm")
	}
	issuer := strings.ReplaceAll(url.QueryEscape(s.Issuer), "+", "%20")
	account := strings.ReplaceAll(url.QueryEscape(s.AccountName), "+", "%20")
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(s.Secret)
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=%s&digits=%d&period=%d", issuer, account, secret, issuer, algorithm, s.Digits, s.Step), nil
}

type CURegState struct {
	Kind        string
	TOTP        *TotpSecret
	Name        string
	BackupCodes []string
	Challenge   json.RawMessage
}

func (s *CURegState) UnmarshalJSON(data []byte) error {
	*s = CURegState{}
	var unit string
	if err := json.Unmarshal(data, &unit); err == nil {
		switch unit {
		case "None", "TotpTryAgain", "TotpInvalidSha1":
			s.Kind = unit
			return nil
		default:
			return fmt.Errorf("unsupported credential registration state %q", unit)
		}
	}
	var tagged map[string]json.RawMessage
	if err := json.Unmarshal(data, &tagged); err != nil || len(tagged) != 1 {
		return errors.New("invalid credential registration state")
	}
	for kind, raw := range tagged {
		s.Kind = kind
		switch kind {
		case "TotpCheck":
			var secret TotpSecret
			if err := json.Unmarshal(raw, &secret); err != nil {
				return err
			}
			s.TOTP = &secret
		case "TotpNameTryAgain":
			if err := json.Unmarshal(raw, &s.Name); err != nil {
				return err
			}
		case "BackupCodes":
			if err := json.Unmarshal(raw, &s.BackupCodes); err != nil {
				return err
			}
		case "Passkey", "AttestedPasskey":
			s.Challenge = append(json.RawMessage(nil), raw...)
		default:
			return fmt.Errorf("unsupported credential registration state %q", kind)
		}
		return nil
	}
	return errors.New("invalid credential registration state")
}

type CUStatus struct {
	SPN                   string            `json:"spn"`
	DisplayName           string            `json:"displayname"`
	MFARegState           CURegState        `json:"mfaregstate"`
	CanCommit             bool              `json:"can_commit"`
	Warnings              []CURegWarning    `json:"warnings"`
	Dirty                 bool              `json:"dirty"`
	Primary               *CredentialDetail `json:"primary"`
	PrimaryState          CUCredState       `json:"primary_state"`
	Passkeys              []PasskeyDetail   `json:"passkeys"`
	PasskeysState         CUCredState       `json:"passkeys_state"`
	AttestedPasskeys      []PasskeyDetail   `json:"attested_passkeys"`
	AttestedPasskeysState CUCredState       `json:"attested_passkeys_state"`
}

func (s *CUStatus) ClearOneTimeSecrets() {
	if s == nil {
		return
	}
	if s.MFARegState.TOTP != nil {
		for i := range s.MFARegState.TOTP.Secret {
			s.MFARegState.TOTP.Secret[i] = 0
		}
	}
	for i := range s.MFARegState.BackupCodes {
		s.MFARegState.BackupCodes[i] = ""
	}
	s.MFARegState.TOTP = nil
	s.MFARegState.BackupCodes = nil
	if s.MFARegState.Kind == "BackupCodes" {
		s.MFARegState.Kind = "None"
	}
}

func (s *CUStatus) ClearRegistrationSecrets() {
	if s == nil {
		return
	}
	s.ClearOneTimeSecrets()
	for i := range s.MFARegState.Challenge {
		s.MFARegState.Challenge[i] = 0
	}
	s.MFARegState.Challenge = nil
}

type RegisterPublicKeyCredential struct {
	ID         string                           `json:"id"`
	RawID      string                           `json:"rawId"`
	Response   AuthenticatorAttestationResponse `json:"response"`
	Type       string                           `json:"type"`
	Extensions json.RawMessage                  `json:"extensions"`
}

type PasswordFeedback struct {
	Kind    string
	Minimum uint32
	Maximum uint32
}

func (f *PasswordFeedback) UnmarshalJSON(data []byte) error {
	*f = PasswordFeedback{}
	if err := json.Unmarshal(data, &f.Kind); err == nil {
		return nil
	}
	var tagged map[string]uint32
	if err := json.Unmarshal(data, &tagged); err != nil || len(tagged) != 1 {
		return errors.New("invalid password feedback")
	}
	if minimum, ok := tagged["tooshort"]; ok {
		f.Kind = "tooshort"
		f.Minimum = minimum
		return nil
	}
	if maximum, ok := tagged["toolong"]; ok {
		f.Kind = "toolong"
		f.Maximum = maximum
		return nil
	}
	return errors.New("invalid password feedback")
}
func (f PasswordFeedback) Friendly() string {
	if f.Kind == "tooshort" {
		return fmt.Sprintf("Use at least %d characters.", f.Minimum)
	}
	if f.Kind == "toolong" {
		return fmt.Sprintf("Use at most %d characters.", f.Maximum)
	}
	messages := map[string]string{
		"badlisted": "This password is on a block list.", "dontreusepasswords": "Do not reuse a previous password.",
		"useafewwordsavoidcommonphrases": "Use a few words and avoid common phrases.", "addanotherwordortwo": "Add another word or two.",
		"thisisacommonpassword": "This is a commonly used password.", "thisisatop10password": "This is one of the ten most common passwords.",
		"thisisatop100password": "This is one of the hundred most common passwords.", "avoidsequences": "Avoid character sequences.",
		"avoidrepeatedwordsandcharacters": "Avoid repeated words and characters.", "predictablesubstitutionsdonthelpverymuch": "Predictable substitutions do not improve password strength.",
	}
	if value := messages[f.Kind]; value != "" {
		return value
	}
	return "Kanidm rejected the password quality."
}

type AuthenticatorAttestationResponse struct {
	AttestationObject string   `json:"attestationObject"`
	ClientDataJSON    string   `json:"clientDataJSON"`
	Transports        []string `json:"transports,omitempty"`
}

func (c *RegisterPublicKeyCredential) Validate() error {
	if len(c.ID) == 0 || len(c.ID) > 4096 || len(c.RawID) == 0 || len(c.RawID) > 4096 || c.Type != "public-key" {
		return errors.New("invalid WebAuthn credential identity")
	}
	if len(c.Response.AttestationObject) == 0 || len(c.Response.AttestationObject) > 256*1024 || len(c.Response.ClientDataJSON) == 0 || len(c.Response.ClientDataJSON) > 64*1024 {
		return errors.New("invalid WebAuthn response")
	}
	if len(c.Extensions) == 0 {
		c.Extensions = json.RawMessage(`{}`)
	}
	if len(c.Extensions) > 64*1024 || !json.Valid(c.Extensions) {
		return errors.New("invalid WebAuthn extensions")
	}
	return nil
}

func ValidateCredentialLabel(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return errors.New("label must contain 1 to 128 characters")
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return errors.New("label contains control characters")
		}
	}
	return nil
}

func WebAuthnOriginCompatible(scheme, panelHost, rpID string) bool {
	host := strings.ToLower(strings.TrimSuffix(panelHost, "."))
	rp := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rpID), "."))
	if host == "" || rp == "" || net.ParseIP(rp) != nil || net.ParseIP(host) != nil {
		return false
	}
	secure := scheme == "https" || (scheme == "http" && host == "localhost")
	if !secure {
		return false
	}
	return host == rp || strings.HasSuffix(host, "."+rp)
}

func ChallengeRPID(raw json.RawMessage) (string, error) {
	var challenge struct {
		PublicKey struct {
			RP struct {
				ID string `json:"id"`
			} `json:"rp"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(raw, &challenge); err == nil && challenge.PublicKey.RP.ID != "" {
		return challenge.PublicKey.RP.ID, nil
	}
	var direct struct {
		RP struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	if err := json.Unmarshal(raw, &direct); err != nil || direct.RP.ID == "" {
		return "", errors.New("WebAuthn challenge has no RP ID")
	}
	return direct.RP.ID, nil
}

func EqualJSON(a, b []byte) bool { return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b)) }
