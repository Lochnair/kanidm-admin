package kanidm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Lochnair/kanidm-admin/v2/internal/domain"
)

func TestOAuth2ClientPayloads(t *testing.T) {
	client, capture := newRequestCapture(t)
	ctx := context.Background()
	input := domain.CreateOAuth2ClientInput{Name: "app", DisplayName: "App", LandingURL: "https://app.example/"}
	if err := client.CreatePublicOAuth2Client(ctx, "alice-uat", input); err != nil {
		t.Fatal(err)
	}
	if err := client.CreateConfidentialOAuth2Client(ctx, "alice-uat", input); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2ScopeMap(ctx, "alice-uat", "app", "group", []string{"openid", "custom"}); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2SupplementalScopeMap(ctx, "alice-uat", "app", "group", []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2ClaimJoin(ctx, "alice-uat", "app", "roles", "array"); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2ClaimMap(ctx, "alice-uat", "app", "roles", "group", []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	if err := client.ClearOAuth2RefreshTokenExpiry(ctx, "alice-uat", "app"); err != nil {
		t.Fatal(err)
	}
	if err := client.ResetOAuth2BasicSecret(ctx, "alice-uat", "app"); err != nil {
		t.Fatal(err)
	}
	joined := capture.joined()
	requireCaptured(t, joined,
		"POST /v1/oauth2/_public",
		"POST /v1/oauth2/_basic",
		"POST /v1/oauth2/app/_scopemap/group",
		"POST /v1/oauth2/app/_sup_scopemap/group",
		"POST /v1/oauth2/app/_claimmap/roles/group",
		`DELETE /v1/oauth2/app/_attr/oauth2_refresh_token_expiry Bearer alice-uat []`,
		`PATCH /v1/oauth2/app Bearer alice-uat {"attrs":{"oauth2_rs_basic_secret":[]}}`,
	)
	if !strings.Contains(joined, `"oauth2_strict_redirect_uri":["true"]`) {
		t.Fatalf("payload mismatch:\n%s", joined)
	}
}

func TestUpdateOAuth2ClientSendsOnlyPopulatedAttributes(t *testing.T) {
	client, capture := newRequestCapture(t)
	input := domain.UpdateOAuth2ClientInput{DisplayName: "Changed"}
	if err := client.UpdateOAuth2Client(context.Background(), "alice-uat", "public-app", input); err != nil {
		t.Fatal(err)
	}

	capture.mu.Lock()
	calls := append([]capturedRequest(nil), capture.calls...)
	capture.mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("captured %d requests, want 1", len(calls))
	}
	if calls[0].Method != "PATCH" || calls[0].Path != "/v1/oauth2/public-app" {
		t.Fatalf("request %s %s", calls[0].Method, calls[0].Path)
	}
	var body domain.Entry
	if err := json.Unmarshal([]byte(calls[0].Body), &body); err != nil {
		t.Fatal(err)
	}
	want := domain.Entry{Attrs: map[string][]string{"displayname": {"Changed"}}}
	if !reflect.DeepEqual(body, want) {
		t.Fatalf("body %#v, want %#v", body, want)
	}
}

func TestUpdateOAuth2ClientRejectsEmptyUpdateWithoutRequest(t *testing.T) {
	client, capture := newRequestCapture(t)
	if err := client.UpdateOAuth2Client(context.Background(), "alice-uat", "app", domain.UpdateOAuth2ClientInput{}); err == nil {
		t.Fatal("empty update succeeded")
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if len(capture.calls) != 0 {
		t.Fatalf("empty update sent %d requests", len(capture.calls))
	}
}

func TestOAuth2SecurityCryptoAndImagePayloads(t *testing.T) {
	client, capture := newRequestCapture(t)
	ctx := context.Background()
	if err := client.SetOAuth2AllowInsecureDisablePKCE(ctx, "alice-uat", "app", true); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2AllowInsecureDisablePKCE(ctx, "alice-uat", "app", false); err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2JWTLegacyCrypto(ctx, "alice-uat", "app", true); err != nil {
		t.Fatal(err)
	}
	if err := client.RotateOAuth2CryptoKeys(ctx, "alice-uat", "app", "2026-06-05T11:22:02Z"); err != nil {
		t.Fatal(err)
	}
	if err := client.RevokeOAuth2CryptoKey(ctx, "alice-uat", "app", "56f8e5344e08"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteOAuth2Image(ctx, "alice-uat", "app"); err != nil {
		t.Fatal(err)
	}
	joined := capture.joined()
	requireCaptured(t, joined,
		`PATCH /v1/oauth2/app Bearer alice-uat {"attrs":{"oauth2_allow_insecure_client_disable_pkce":["true"]}}`,
		`PATCH /v1/oauth2/app Bearer alice-uat {"attrs":{"oauth2_allow_insecure_client_disable_pkce":["false"]}}`,
		`PATCH /v1/oauth2/app Bearer alice-uat {"attrs":{"oauth2_jwt_legacy_crypto_enable":["true"]}}`,
		`PATCH /v1/oauth2/app Bearer alice-uat {"attrs":{"key_action_rotate":["2026-06-05T11:22:02Z"]}}`,
		`PATCH /v1/oauth2/app Bearer alice-uat {"attrs":{"key_action_revoke":["56f8e5344e08"]}}`,
		`DELETE /v1/oauth2/app/_image Bearer alice-uat`,
	)
	if err := client.RotateOAuth2CryptoKeys(ctx, "alice-uat", "app", " "); err == nil {
		t.Fatal("accepted empty rotate timestamp")
	}
	if err := client.RevokeOAuth2CryptoKey(ctx, "alice-uat", "app", ""); err == nil {
		t.Fatal("accepted empty key id")
	}
	if err := client.SetOAuth2Image(ctx, "alice-uat", "app", "logo.png", "image/png", nil); err == nil {
		t.Fatal("accepted empty image data")
	}
}

func TestSetOAuth2ImageSendsMultipartWithPartContentType(t *testing.T) {
	pngBytes := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("pngpayload")...)
	var gotMethod, gotPath, gotAuth, gotField, gotFilename, gotPartCT string
	var gotData []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "multipart/form-data" {
			t.Errorf("unexpected content-type %q: %v", r.Header.Get("Content-Type"), err)
			http.Error(w, "bad ct", http.StatusBadRequest)
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		part, err := mr.NextPart()
		if err != nil {
			t.Errorf("NextPart: %v", err)
			http.Error(w, "bad part", http.StatusBadRequest)
			return
		}
		gotField = part.FormName()
		gotFilename = part.FileName()
		gotPartCT = part.Header.Get("Content-Type")
		gotData, _ = io.ReadAll(part)
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "null")
	}))
	defer server.Close()

	client, err := New(server.URL, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetOAuth2Image(context.Background(), "alice-uat", "demo", "logo.png", "image/png", pngBytes); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotPath != "/v1/oauth2/demo/_image" || gotAuth != "Bearer alice-uat" {
		t.Fatalf("request %s %s %s", gotMethod, gotPath, gotAuth)
	}
	if gotField != "image" || gotFilename != "logo.png" || gotPartCT != "image/png" || !bytes.Equal(gotData, pngBytes) {
		t.Fatalf("part field=%q file=%q ct=%q data=%q", gotField, gotFilename, gotPartCT, gotData)
	}
}
