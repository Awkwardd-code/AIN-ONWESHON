package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"ain-onweshon/internal/config"
)

func TestCSRFMiddlewareProtectsStateChanges(t *testing.T) {
	cfg := config.Config{SessionSecret: "test-secret-value", AppEnv: "test"}
	protected := CSRFMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	get := httptest.NewRecorder()
	protected.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	cookies := get.Result().Cookies()
	if len(cookies) == 0 || !validCSRFToken(cfg.SessionSecret, cookies[0].Value) {
		t.Fatal("GET did not establish a signed CSRF cookie")
	}

	form := url.Values{"csrf_token": {cookies[0].Value}}
	post := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(cookies[0])
	accepted := httptest.NewRecorder()
	protected.ServeHTTP(accepted, post)
	if accepted.Code != http.StatusNoContent {
		t.Fatalf("valid CSRF token returned status %d", accepted.Code)
	}

	form.Set("csrf_token", "forged")
	forged := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	forged.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	forged.AddCookie(cookies[0])
	rejected := httptest.NewRecorder()
	protected.ServeHTTP(rejected, forged)
	if rejected.Code != http.StatusForbidden {
		t.Fatalf("forged CSRF token returned status %d", rejected.Code)
	}
}

func TestOAuthCallbackIsNotBlockedBySiteCSRF(t *testing.T) {
	cfg := config.Config{SessionSecret: "test-secret-value", AppEnv: "test"}
	protected := CSRFMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()
	protected.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/auth/google/callback?state=s", nil))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("OAuth callback returned status %d", recorder.Code)
	}
}
