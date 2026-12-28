package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"time"
)

type Config struct {
	MongoURI                  string
	MongoDatabase             string
	MongoTimeout              time.Duration
	ServerPort                string
	AppEnv                    string
	AppBaseURL                string
	SessionSecret             string
	SessionDuration           time.Duration
	SessionCookieName         string
	EmailVerificationDuration time.Duration
	PasswordResetDuration     time.Duration
	SMTPHost                  string
	SMTPPort                  string
	SMTPUsername              string
	SMTPPassword              string
	SMTPFromEmail             string
	SMTPFromName              string
	GoogleClientID            string
	GoogleClientSecret        string
	GoogleRedirectURL         string
}

func Load() (Config, error) {
	appEnv := env("APP_ENV", "development")
	timeout, err := time.ParseDuration(env("MONGODB_TIMEOUT", "10s"))
	if err != nil {
		return Config{}, fmt.Errorf("invalid MONGODB_TIMEOUT: %w", err)
	}
	smtpPort, err := strconv.Atoi(env("SMTP_PORT", "587"))
	if err != nil || smtpPort < 1 || smtpPort > 65535 {
		return Config{}, fmt.Errorf("invalid SMTP_PORT")
	}
	sessionDuration, err := time.ParseDuration(env("SESSION_DURATION", "168h"))
	if err != nil {
		return Config{}, fmt.Errorf("invalid SESSION_DURATION: %w", err)
	}
	verificationDuration, err := time.ParseDuration(env("EMAIL_VERIFICATION_DURATION", "5m"))
	if err != nil || verificationDuration != 5*time.Minute {
		return Config{}, fmt.Errorf("EMAIL_VERIFICATION_DURATION must be 5m")
	}
	resetDuration, err := time.ParseDuration(env("PASSWORD_RESET_DURATION", "1h"))
	if err != nil || resetDuration != time.Hour {
		return Config{}, fmt.Errorf("PASSWORD_RESET_DURATION must be 1h")
	}
	if sessionDuration != 7*24*time.Hour {
		return Config{}, fmt.Errorf("SESSION_DURATION must be 168h")
	}
	sessionSecret := os.Getenv("SESSION_SECRET")
	if sessionSecret == "" {
		if appEnv == "production" {
			return Config{}, fmt.Errorf("SESSION_SECRET is required in production")
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return Config{}, fmt.Errorf("generate development session secret: %w", err)
		}
		sessionSecret = hex.EncodeToString(key)
	}
	if appEnv == "production" && len(sessionSecret) < 32 {
		return Config{}, fmt.Errorf("SESSION_SECRET must contain at least 32 characters in production")
	}
	if appEnv == "production" {
		baseURL := env("APP_BASE_URL", "")
		parsedBaseURL, parseErr := url.Parse(baseURL)
		redirectURL, redirectErr := url.Parse(os.Getenv("GOOGLE_REDIRECT_URL"))
		fromEmail, fromErr := mail.ParseAddress(os.Getenv("SMTP_FROM_EMAIL"))
		if os.Getenv("MONGODB_URI") == "" || os.Getenv("SMTP_HOST") == "" || os.Getenv("SMTP_USERNAME") == "" ||
			os.Getenv("SMTP_PASSWORD") == "" || fromErr != nil || fromEmail.Address != os.Getenv("SMTP_FROM_EMAIL") ||
			os.Getenv("GOOGLE_CLIENT_ID") == "" || os.Getenv("GOOGLE_CLIENT_SECRET") == "" || os.Getenv("GOOGLE_REDIRECT_URL") == "" ||
			parseErr != nil || parsedBaseURL.Scheme != "https" || parsedBaseURL.Host == "" ||
			parsedBaseURL.User != nil || parsedBaseURL.Path != "" || parsedBaseURL.RawQuery != "" || parsedBaseURL.Fragment != "" ||
			redirectErr != nil || redirectURL.Scheme != "https" || redirectURL.Host != parsedBaseURL.Host ||
			redirectURL.Path != "/auth/google/callback" || redirectURL.User != nil {
			return Config{}, fmt.Errorf("production requires HTTPS base and Google callback URLs, MongoDB, SMTP, Google OAuth, and a valid sender address")
		}
	}
	return Config{
		MongoURI: env("MONGODB_URI", "mongodb://localhost:27017"), MongoDatabase: env("MONGODB_DATABASE", "ain_onweshon"),
		MongoTimeout: timeout, ServerPort: env("SERVER_PORT", "8080"), AppEnv: appEnv,
		AppBaseURL:    env("APP_BASE_URL", "http://localhost:8080"),
		SessionSecret: sessionSecret, SessionDuration: sessionDuration, SessionCookieName: env("SESSION_COOKIE_NAME", "ain_onweshon_session"),
		EmailVerificationDuration: verificationDuration, PasswordResetDuration: resetDuration,
		SMTPHost: os.Getenv("SMTP_HOST"), SMTPPort: env("SMTP_PORT", "587"), SMTPUsername: os.Getenv("SMTP_USERNAME"),
		SMTPPassword: os.Getenv("SMTP_PASSWORD"), SMTPFromEmail: os.Getenv("SMTP_FROM_EMAIL"), SMTPFromName: env("SMTP_FROM_NAME", "আইন অন্বেশন"),
		GoogleClientID: os.Getenv("GOOGLE_CLIENT_ID"), GoogleClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
		GoogleRedirectURL: env("GOOGLE_REDIRECT_URL", env("APP_BASE_URL", "http://localhost:8080")+"/auth/google/callback"),
	}, nil
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
