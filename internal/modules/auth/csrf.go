package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"ain-onweshon/internal/config"
)

const csrfCookieName = "ain_onweshon_csrf"

type csrfContextKey struct{}

func CSRFMiddleware(cfg config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie(csrfCookieName)
			token := ""
			if err == nil && validCSRFToken(cfg.SessionSecret, cookie.Value) {
				token = cookie.Value
			}
			if token == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				token, err = newCSRFToken(cfg.SessionSecret)
				if err != nil {
					http.Error(w, "নিরাপত্তা টোকেন তৈরি করা যায়নি।", http.StatusInternalServerError)
					return
				}
				http.SetCookie(w, &http.Cookie{
					Name: csrfCookieName, Value: token, Path: "/", HttpOnly: true,
					Secure: cfg.AppEnv == "production", SameSite: http.SameSiteStrictMode,
					MaxAge: int((12 * time.Hour).Seconds()), Expires: time.Now().Add(12 * time.Hour),
				})
			}
			if stateChangingMethod(r.Method) && r.URL.Path != "/auth/google/callback" {
				r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
				if err := r.ParseForm(); err != nil {
					http.Error(w, "অনুরোধের তথ্য পড়া যায়নি।", http.StatusBadRequest)
					return
				}
				presented := r.FormValue("csrf_token")
				if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
					presented = r.Header.Get("X-CSRF-Token")
				}
				if cookie == nil || !validCSRFSubmission(cfg.SessionSecret, cookie.Value, presented) {
					http.Error(w, "নিরাপত্তা যাচাই ব্যর্থ হয়েছে। পৃষ্ঠাটি রিফ্রেশ করে আবার চেষ্টা করুন।", http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), csrfContextKey{}, token)))
		})
	}
}

func CSRFToken(r *http.Request) string {
	token, _ := r.Context().Value(csrfContextKey{}).(string)
	if token != "" {
		return token
	}
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func stateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func newCSRFToken(secret string) (string, error) {
	nonce, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(nonce))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return nonce + "." + signature, nil
}

func validCSRFToken(secret, token string) bool {
	nonce, signature, found := strings.Cut(token, ".")
	if !found || nonce == "" || signature == "" {
		return false
	}
	expectedMAC := hmac.New(sha256.New, []byte(secret))
	_, _ = expectedMAC.Write([]byte(nonce))
	expected := base64.RawURLEncoding.EncodeToString(expectedMAC.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(signature), []byte(expected)) == 1
}

func validCSRFSubmission(secret, cookie, presented string) bool {
	return presented != "" && validCSRFToken(secret, cookie) &&
		subtle.ConstantTimeCompare([]byte(cookie), []byte(presented)) == 1
}
