package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type IdentifyUserAction string

const (
	IdentifyUserActionStart   IdentifyUserAction = "start"
	IdentifyUserActionDisplay IdentifyUserAction = "display"
	IdentifyUserActionSubmit  IdentifyUserAction = "submit"
)

func ParseIdentifyUserAction(raw string) (IdentifyUserAction, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(IdentifyUserActionStart):
		return IdentifyUserActionStart, nil
	case string(IdentifyUserActionDisplay):
		return IdentifyUserActionDisplay, nil
	case string(IdentifyUserActionSubmit):
		return IdentifyUserActionSubmit, nil
	default:
		return "", fmt.Errorf("unsupported identify user action %q", raw)
	}
}

// IdentifyUserRequest mirrors Kanidm 1.12.4 IdentifyUserRequest OpenAPI schema:
// "Start" | "DisplayCode" | {"SubmitCode": {"other_totp": <uint32>}}.
type IdentifyUserRequest struct {
	Action    IdentifyUserAction
	OtherTOTP uint32
}

func (r IdentifyUserRequest) MarshalJSON() ([]byte, error) {
	switch r.Action {
	case IdentifyUserActionStart:
		return json.Marshal("Start")
	case IdentifyUserActionDisplay:
		return json.Marshal("DisplayCode")
	case IdentifyUserActionSubmit:
		return json.Marshal(struct {
			SubmitCode struct {
				OtherTOTP uint32 `json:"other_totp"`
			} `json:"SubmitCode"`
		}{
			SubmitCode: struct {
				OtherTOTP uint32 `json:"other_totp"`
			}{
				OtherTOTP: r.OtherTOTP,
			},
		})
	default:
		return nil, fmt.Errorf("invalid identify user action %q", r.Action)
	}
}

type IdentifyUserResponseKind string

const (
	IdentifyResponseUnavailable IdentifyUserResponseKind = "IdentityVerificationUnavailable"
	IdentifyResponseAvailable   IdentifyUserResponseKind = "IdentityVerificationAvailable"
	IdentifyResponseProvideCode IdentifyUserResponseKind = "ProvideCode"
	IdentifyResponseWaitForCode IdentifyUserResponseKind = "WaitForCode"
	IdentifyResponseSuccess     IdentifyUserResponseKind = "Success"
	IdentifyResponseCodeFailure IdentifyUserResponseKind = "CodeFailure"
)

// IdentifyUserResponse mirrors Kanidm 1.12.4 IdentifyUserResponse OpenAPI schema.
type IdentifyUserResponse struct {
	Kind IdentifyUserResponseKind
	Step uint32
	TOTP uint32
}

func (r IdentifyUserResponse) FormattedTOTP() string {
	return fmt.Sprintf("%06d", r.TOTP)
}

func (r *IdentifyUserResponse) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		switch IdentifyUserResponseKind(str) {
		case IdentifyResponseUnavailable,
			IdentifyResponseAvailable,
			IdentifyResponseWaitForCode,
			IdentifyResponseSuccess,
			IdentifyResponseCodeFailure:
			r.Kind = IdentifyUserResponseKind(str)
			r.Step = 0
			r.TOTP = 0
			return nil
		default:
			return fmt.Errorf("unknown identify user response %q", str)
		}
	}

	var obj struct {
		ProvideCode *struct {
			Step uint32 `json:"step"`
			TOTP uint32 `json:"totp"`
		} `json:"ProvideCode"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return fmt.Errorf("invalid identify user response: %w", err)
	}
	if obj.ProvideCode == nil {
		return errors.New("unknown identify user response object")
	}
	r.Kind = IdentifyResponseProvideCode
	r.Step = obj.ProvideCode.Step
	r.TOTP = obj.ProvideCode.TOTP
	return nil
}

func ValidateIdentifyTarget(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("target user ID, username, or SPN is required")
	}
	if len(v) > 255 {
		return "", errors.New("target user identifier is too long")
	}
	if strings.ContainsAny(v, "/\\\r\n\t\x00") {
		return "", errors.New("target user identifier contains invalid characters")
	}
	return v, nil
}

func ParseIdentifyTOTP(raw string) (uint32, error) {
	cleaned := strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(raw))
	if cleaned == "" {
		return 0, errors.New("verification code is required")
	}
	if len(cleaned) < 6 || len(cleaned) > 8 {
		return 0, errors.New("verification code must be a 6-digit number")
	}
	for _, r := range cleaned {
		if r < '0' || r > '9' {
			return 0, errors.New("verification code must contain only digits")
		}
	}
	val, err := strconv.ParseUint(cleaned, 10, 32)
	if err != nil {
		return 0, errors.New("verification code is invalid")
	}
	return uint32(val), nil
}
