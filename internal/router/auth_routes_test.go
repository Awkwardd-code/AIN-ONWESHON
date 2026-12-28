package router

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ain-onweshon/internal/config"
)

func TestAuthenticationPagesRenderAndCarryCSRFToken(t *testing.T) {
	chdirProjectRoot(t)
	handler, err := New(config.Config{
		AppEnv: "development", AppBaseURL: "http://localhost:8080", SessionSecret: "test-session-secret",
		SessionDuration: 7 * 24 * time.Hour, SessionCookieName: "test_session",
		EmailVerificationDuration: 5 * time.Minute, PasswordResetDuration: time.Hour,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/login", "/register", "/verify-email", "/forgot-password", "/reset-password?token=invalid"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("%s returned status %d: %s", path, recorder.Code, recorder.Body.String())
			continue
		}
		if !strings.Contains(recorder.Body.String(), `name="csrf_token"`) && path != "/reset-password?token=invalid" {
			t.Errorf("%s did not render a CSRF form field", path)
		}
	}
}

func chdirProjectRoot(t *testing.T) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })
}

func TestStateChangingAuthRequestRequiresCSRF(t *testing.T) {
	chdirProjectRoot(t)
	handler, err := New(config.Config{
		AppEnv: "development", SessionSecret: "test-session-secret", SessionDuration: 7 * 24 * time.Hour,
		SessionCookieName: "test_session",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("email=reader%40example.com&password=incorrect"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF returned status %d", recorder.Code)
	}
}

func TestProtectedDashboardRedirectsToLogin(t *testing.T) {
	chdirProjectRoot(t)
	handler, err := New(config.Config{
		AppEnv: "development", SessionSecret: "test-session-secret", SessionDuration: 7 * 24 * time.Hour,
		SessionCookieName: "test_session",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if recorder.Code != http.StatusSeeOther || !strings.HasPrefix(recorder.Header().Get("Location"), "/login") {
		t.Fatalf("unauthenticated dashboard request returned %d and %q", recorder.Code, recorder.Header().Get("Location"))
	}
}
