package domain

import (
	"encoding/json"
	"testing"
)

func TestIdentifyUserRequestMarshalJSON(t *testing.T) {
	cases := []struct {
		req  IdentifyUserRequest
		want string
	}{
		{IdentifyUserRequest{Action: IdentifyUserActionStart}, `"Start"`},
		{IdentifyUserRequest{Action: IdentifyUserActionDisplay}, `"DisplayCode"`},
		{IdentifyUserRequest{Action: IdentifyUserActionSubmit, OtherTOTP: 4219}, `{"SubmitCode":{"other_totp":4219}}`},
	}
	for _, tc := range cases {
		raw, err := json.Marshal(tc.req)
		if err != nil {
			t.Fatalf("Marshal(%+v) error = %v", tc.req, err)
		}
		if string(raw) != tc.want {
			t.Fatalf("Marshal(%+v) = %s, want %s", tc.req, raw, tc.want)
		}
	}
	if _, err := json.Marshal(IdentifyUserRequest{Action: "unknown"}); err == nil {
		t.Fatal("expected error for unknown action")
	}
}

func TestIdentifyUserResponseUnmarshalJSON(t *testing.T) {
	cases := []struct {
		raw      string
		wantKind IdentifyUserResponseKind
		wantStep uint32
		wantTOTP uint32
		wantFmt  string
	}{
		{`"IdentityVerificationUnavailable"`, IdentifyResponseUnavailable, 0, 0, "000000"},
		{`"IdentityVerificationAvailable"`, IdentifyResponseAvailable, 0, 0, "000000"},
		{`"WaitForCode"`, IdentifyResponseWaitForCode, 0, 0, "000000"},
		{`"Success"`, IdentifyResponseSuccess, 0, 0, "000000"},
		{`"CodeFailure"`, IdentifyResponseCodeFailure, 0, 0, "000000"},
		{`{"ProvideCode":{"step":30,"totp":4219}}`, IdentifyResponseProvideCode, 30, 4219, "004219"},
	}
	for _, tc := range cases {
		var resp IdentifyUserResponse
		if err := json.Unmarshal([]byte(tc.raw), &resp); err != nil {
			t.Fatalf("Unmarshal(%s) error = %v", tc.raw, err)
		}
		if resp.Kind != tc.wantKind || resp.Step != tc.wantStep || resp.TOTP != tc.wantTOTP {
			t.Fatalf("Unmarshal(%s) = %+v, want kind=%q step=%d totp=%d", tc.raw, resp, tc.wantKind, tc.wantStep, tc.wantTOTP)
		}
		if resp.FormattedTOTP() != tc.wantFmt {
			t.Fatalf("FormattedTOTP() = %q, want %q", resp.FormattedTOTP(), tc.wantFmt)
		}
	}

	for _, bad := range []string{`"UnknownState"`, `{"Other":{}}`, `123`} {
		var resp IdentifyUserResponse
		if err := json.Unmarshal([]byte(bad), &resp); err == nil {
			t.Fatalf("expected error for invalid response %s", bad)
		}
	}
}

func TestValidateIdentifyTargetAndTOTP(t *testing.T) {
	if got, err := ValidateIdentifyTarget("  alice@example.com  "); err != nil || got != "alice@example.com" {
		t.Fatalf("ValidateIdentifyTarget valid failed: %q, %v", got, err)
	}
	for _, bad := range []string{"", "   ", "alice/bob", "alice\nbob"} {
		if _, err := ValidateIdentifyTarget(bad); err == nil {
			t.Fatalf("ValidateIdentifyTarget(%q) expected error", bad)
		}
	}

	if got, err := ParseIdentifyTOTP("004 219"); err != nil || got != 4219 {
		t.Fatalf("ParseIdentifyTOTP valid failed: %d, %v", got, err)
	}
	for _, bad := range []string{"", "12345", "12345a", "123456789"} {
		if _, err := ParseIdentifyTOTP(bad); err == nil {
			t.Fatalf("ParseIdentifyTOTP(%q) expected error", bad)
		}
	}
}
