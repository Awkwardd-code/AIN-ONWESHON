package config

import (
	"strings"
	"testing"
)

func TestDevelopmentGeneratesSessionKeyWhenUnset(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("SESSION_SECRET", "")
	t.Setenv("SESSION_DURATION", "168h")
	t.Setenv("EMAIL_VERIFICATION_DURATION", "5m")
	t.Setenv("PASSWORD_RESET_DURATION", "1h")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SessionSecret) < 32 {
		t.Fatal("development did not receive an ephemeral session key")
	}
}

func TestProductionRejectsMissingSessionKey(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("SESSION_SECRET", "")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "SESSION_SECRET") {
		t.Fatalf("expected a production session-key error, got %v", err)
	}
}

func TestSecurityDurationsAreFixed(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("SESSION_SECRET", "test-secret")
	t.Setenv("EMAIL_VERIFICATION_DURATION", "10m")
	if _, err := Load(); err == nil {
		t.Fatal("non-standard verification duration was accepted")
	}
}
