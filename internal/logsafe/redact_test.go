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
	logger.Info("auth", "password", "hunter2", "authorization", "Bearer secret", "user", "alice", "session_idle_timeout", "30m")
	text := out.String()
	if strings.Contains(text, "hunter2") || strings.Contains(text, "secret") {
		t.Fatalf("secret leaked: %s", text)
	}
	if !strings.Contains(text, "alice") || !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("unexpected log: %s", text)
	}
	if !strings.Contains(text, `"session_idle_timeout":"30m"`) {
		t.Fatalf("non-secret configuration was redacted: %s", text)
	}
}
