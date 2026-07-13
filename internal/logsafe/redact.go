package logsafe

import (
	"log/slog"
	"strings"
)

var sensitive = []string{"password", "totp", "token", "authorization", "cookie", "csrf", "secret", "backup_code", "backupcode", "webauthn", "credential_payload", "challenge", "attestation", "clientdata", "rawid", "recovery_url", "uat", "flow_id"}

func RedactText(value string) string {
	lower := strings.ToLower(value)
	for _, marker := range sensitive {
		if strings.Contains(lower, marker) {
			return "[REDACTED]"
		}
	}
	return value
}

func ReplaceAttr(_ []string, attr slog.Attr) slog.Attr {
	lower := strings.ToLower(attr.Key)
	for _, marker := range sensitive {
		if strings.Contains(lower, marker) {
			return slog.String(attr.Key, "[REDACTED]")
		}
	}
	if lower == "sessionid" || lower == "session_id" || strings.HasSuffix(lower, "_session_id") {
		return slog.String(attr.Key, "[REDACTED]")
	}
	return attr
}
