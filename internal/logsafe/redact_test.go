package logsafe

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestSensitiveAttributesAreRedacted(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{ReplaceAttr: ReplaceAttr}))
	logger.Info("auth", "password", "hunter2", "authorization", "Bearer secret", "totp_secret", "BASE32VALUE", "backup_codes", "code-one", "webauthn_response", "attestation", "challenge", "challenge-value", "clientDataJSON", "client-data", "rawId", "raw-id", "flow_id", "opaque-flow", "user", "alice", "session_idle_timeout", "30m")
	text := out.String()
	for _, value := range []string{"hunter2", "Bearer secret", "BASE32VALUE", "code-one", "attestation", "challenge-value", "client-data", "raw-id", "opaque-flow"} {
		if strings.Contains(text, value) {
			t.Fatalf("secret leaked: %s", text)
		}
	}
	if !strings.Contains(text, "alice") || !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("unexpected log: %s", text)
	}
	if !strings.Contains(text, `"session_idle_timeout":"30m"`) {
		t.Fatalf("non-secret configuration was redacted: %s", text)
	}
}
