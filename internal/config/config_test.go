package config

import (
	"testing"
	"time"
)

func base() Config {
	return Config{Listen: "127.0.0.1:8080", KanidmURL: "https://idm.example.test", AllowedPrincipals: []string{"admin"}, SessionIdleTimeout: time.Minute, SessionAbsoluteTimeout: time.Hour, PreAuthTimeout: time.Minute, LogLevel: "info"}
}
func TestRejectsUnsafeNonLoopback(t *testing.T) {
	c := base()
	c.Listen = "0.0.0.0:8080"
	c.ExternalURL = "http://panel.example.test"
	if c.Validate() == nil {
		t.Fatal("expected unsafe HTTP rejection")
	}
	c.InsecureHTTP = true
	if err := c.Validate(); err != nil {
		t.Fatalf("override rejected: %v", err)
	}
}
func TestRequiresAdmissionGate(t *testing.T) {
	c := base()
	c.AllowedPrincipals = nil
	if c.Validate() == nil {
		t.Fatal("expected missing admission gate rejection")
	}
}

func TestAssistedCredentialUpdatesDefaultDisabledAndExplicitEnable(t *testing.T) {
	t.Setenv("KANIDM_ADMIN_KANIDM_URL", "https://idm.example.test")
	t.Setenv("KANIDM_ADMIN_ALLOWED_PRINCIPALS", "admin")
	t.Setenv("KANIDM_ADMIN_ENABLE_ASSISTED_CREDENTIAL_UPDATES", "false")
	c, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.EnableAssistedCredentialUpdates {
		t.Fatal("assisted updates enabled by default")
	}
	t.Setenv("KANIDM_ADMIN_ENABLE_ASSISTED_CREDENTIAL_UPDATES", "true")
	c, err = Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.EnableAssistedCredentialUpdates {
		t.Fatal("explicit assisted update flag ignored")
	}
}
