package kanidm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestIdentifyUserEndpoints(t *testing.T) {
	type step struct {
		wantPath string
		wantBody string
		respBody string
	}
	steps := []step{
		{
			wantPath: "/v1/person/alice@example.com/_identify/_user",
			wantBody: `"Start"`,
			respBody: `{"ProvideCode":{"step":30,"totp":4219}}`,
		},
		{
			wantPath: "/v1/person/alice@example.com/_identify/_user",
			wantBody: `"DisplayCode"`,
			respBody: `"WaitForCode"`,
		},
		{
			wantPath: "/v1/person/alice@example.com/_identify/_user",
			wantBody: `{"SubmitCode":{"other_totp":123456}}`,
			respBody: `"Success"`,
		},
	}

	idx := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer alice-uat" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		raw, _ := io.ReadAll(r.Body)
		cur := steps[idx]
		idx++
		if r.URL.Path != cur.wantPath {
			t.Errorf("path = %q, want %q", r.URL.Path, cur.wantPath)
		}
		if strings.TrimSpace(string(raw)) != cur.wantBody {
			t.Errorf("body = %s, want %s", strings.TrimSpace(string(raw)), cur.wantBody)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, cur.respBody)
	}))
	defer srv.Close()

	client, err := New(srv.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}

	resp1, err := client.IdentifyUser(context.Background(), "alice-uat", "alice@example.com", domain.IdentifyUserRequest{
		Action: domain.IdentifyUserActionStart,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp1.Kind != domain.IdentifyResponseProvideCode || resp1.Step != 30 || resp1.FormattedTOTP() != "004219" {
		t.Fatalf("unexpected resp1: %+v", resp1)
	}

	resp2, err := client.IdentifyUser(context.Background(), "alice-uat", "alice@example.com", domain.IdentifyUserRequest{
		Action: domain.IdentifyUserActionDisplay,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Kind != domain.IdentifyResponseWaitForCode {
		t.Fatalf("unexpected resp2: %+v", resp2)
	}

	resp3, err := client.IdentifyUser(context.Background(), "alice-uat", "alice@example.com", domain.IdentifyUserRequest{
		Action:    domain.IdentifyUserActionSubmit,
		OtherTOTP: 123456,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp3.Kind != domain.IdentifyResponseSuccess {
		t.Fatalf("unexpected resp3: %+v", resp3)
	}
}
