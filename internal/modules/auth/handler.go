package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"ain-onweshon/internal/config"
	"ain-onweshon/internal/database"
	"ain-onweshon/internal/modules/email"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

type Handler struct {
	cfg    config.Config
	repo   *Repository
	db     *database.Mongo
	email  *email.Service
	google *oauth2.Config
}

type contextKey string

const userContextKey contextKey = "authenticated_user"

func NewHandler(cfg config.Config, db *database.Mongo) *Handler {
	h := &Handler{cfg: cfg, repo: NewRepository(db), db: db, email: email.New(cfg)}
	if cfg.GoogleClientID != "" && cfg.GoogleClientSecret != "" && cfg.GoogleRedirectURL != "" {
		h.google = &oauth2.Config{
			ClientID: cfg.GoogleClientID, ClientSecret: cfg.GoogleClientSecret, RedirectURL: cfg.GoogleRedirectURL,
			Endpoint: google.Endpoint, Scopes: []string{"openid", "email", "profile"},
		}
	}
	return h
}

func (h *Handler) mongo() *mongo.Database {
	if h.db == nil {
		return nil
	}
	return h.db.DB
}

func (h *Handler) RequireAuthentication(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(h.cfg.SessionCookieName)
		if err != nil || h.mongo() == nil {
			h.unauthorized(w, r)
			return
		}
		now := time.Now()
		var session struct {
			ID           primitive.ObjectID `bson:"_id"`
			UserID       primitive.ObjectID `bson:"user_id"`
			ExpiresAt    time.Time          `bson:"expires_at"`
			RevokedAt    *time.Time         `bson:"revoked_at"`
			LastActivity time.Time          `bson:"last_activity_at"`
		}
		err = h.mongo().Collection("sessions").FindOne(r.Context(), bson.M{
			"token_hash": TokenHash(cookie.Value), "revoked_at": nil, "expires_at": bson.M{"$gt": now},
		}).Decode(&session)
		if err != nil {
			if !errors.Is(err, mongo.ErrNoDocuments) {
				slog.Error("session lookup failed", "error", err)
				http.Error(w, "সেশন যাচাই করা যাচ্ছে না।", http.StatusServiceUnavailable)
				return
			}
			h.clearSessionCookie(w)
			h.unauthorized(w, r)
			return
		}
		if session.RevokedAt != nil || !session.ExpiresAt.After(now) {
			h.clearSessionCookie(w)
			h.unauthorized(w, r)
			return
		}
		var user User
		err = h.mongo().Collection("users").FindOne(r.Context(), bson.M{
			"_id": session.UserID, "status": "active", "email_verified": true, "deleted_at": nil,
		}).Decode(&user)
		if err != nil {
			if !errors.Is(err, mongo.ErrNoDocuments) {
				slog.Error("authenticated user lookup failed", "error", err)
				http.Error(w, "অ্যাকাউন্ট যাচাই করা যাচ্ছে না।", http.StatusServiceUnavailable)
				return
			}
			h.clearSessionCookie(w)
			h.unauthorized(w, r)
			return
		}
		if session.LastActivity.IsZero() || session.LastActivity.Before(now.Add(-5*time.Minute)) {
			result, err := h.mongo().Collection("sessions").UpdateOne(r.Context(), bson.M{
				"_id": session.ID, "token_hash": TokenHash(cookie.Value), "revoked_at": nil, "expires_at": bson.M{"$gt": now},
			}, bson.M{"$set": bson.M{"last_activity_at": now}})
			if err != nil {
				http.Error(w, "সেশন হালনাগাদ করা যায়নি।", http.StatusServiceUnavailable)
				return
			}
			if result.MatchedCount == 0 {
				h.clearSessionCookie(w)
				h.clearSessionCookie(w)
				h.unauthorized(w, r)
				return
			}
		}
		ctx := context.WithValue(r.Context(), userContextKey, user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (h *Handler) unauthorized(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "অনুমোদিত প্রবেশ প্রয়োজন।"})
		return
	}
	location := "/login"
	if r.URL.Query().Get("expired") == "" && safeReturnURL(r.URL.RequestURI()) {
		location += "?return_to=" + url.QueryEscape(r.URL.RequestURI())
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func AuthenticatedUser(r *http.Request) (User, bool) {
	user, ok := r.Context().Value(userContextKey).(User)
	return user, ok
}

func (h *Handler) RedirectIfAuthenticated(w http.ResponseWriter, r *http.Request) bool {
	if user, ok := h.loadSessionUser(r); ok {
		http.Redirect(w, r, roleRedirect(user.Roles), http.StatusSeeOther)
		return true
	}
	return false
}

func (h *Handler) RequireRole(role string) func(http.Handler) http.Handler {
	return h.RequireAnyRole([]string{role})
}

func (h *Handler) RequirePermission(permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return h.RequireAuthentication(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := AuthenticatedUser(r)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "অনুমোদিত প্রবেশ প্রয়োজন।"})
				return
			}
			if hasRole(user.Roles, "super_administrator") || hasPermission(user.Permissions, permission) {
				next.ServeHTTP(w, r)
				return
			}
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "এই কাজের অনুমতি নেই।"})
		}))
	}
}

func hasRole(roles []string, role string) bool {
	for _, current := range roles {
		if current == role {
			return true
		}
	}
	return false
}

func hasPermission(permissions []string, permission string) bool {
	for _, current := range permissions {
		if current == permission {
			return true
		}
	}
	return false
}

func (h *Handler) RequireAnyRole(roles []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return h.RequireAuthentication(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := AuthenticatedUser(r)
			if !ok {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "অনুমোদিত প্রবেশ প্রয়োজন।"})
				return
			}
			for _, assigned := range user.Roles {
				if assigned == "super_administrator" {
					next.ServeHTTP(w, r)
					return
				}
				for _, required := range roles {
					if assigned == required {
						next.ServeHTTP(w, r)
						return
					}
				}
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "এই কাজের অনুমতি নেই।"})
			} else {
				http.Error(w, "এই কাজের অনুমতি নেই।", http.StatusForbidden)
			}
		}))
	}
}

func (h *Handler) setSession(w http.ResponseWriter, r *http.Request, user User) error {
	token, err := RandomToken(32)
	if err != nil {
		return err
	}
	if err := h.repo.CreateSession(r.Context(), user.ID, TokenHash(token), h.cfg.SessionDuration, r.UserAgent(), r.RemoteAddr); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: h.cfg.SessionCookieName, Value: token, Path: "/", HttpOnly: true,
		Secure: h.cfg.AppEnv == "production", SameSite: http.SameSiteLaxMode,
		MaxAge: int(h.cfg.SessionDuration.Seconds()), Expires: time.Now().Add(h.cfg.SessionDuration),
	})
	h.recordEvent(r, &user.ID, "session_created", true, nil)
	return nil
}

func (h *Handler) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: h.cfg.SessionCookieName, Value: "", Path: "/", HttpOnly: true, Secure: h.cfg.AppEnv == "production", SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0)})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(h.cfg.SessionCookieName)
	if err == nil && h.mongo() != nil {
		var session struct {
			UserID primitive.ObjectID `bson:"user_id"`
		}
		lookupErr := h.mongo().Collection("sessions").FindOne(r.Context(), bson.M{"token_hash": TokenHash(cookie.Value)}).Decode(&session)
		if lookupErr != nil && lookupErr != mongo.ErrNoDocuments {
			http.Error(w, "সেশন যাচাই করা যায়নি।", http.StatusServiceUnavailable)
			return
		}
		result, updateErr := h.mongo().Collection("sessions").UpdateOne(r.Context(), bson.M{"token_hash": TokenHash(cookie.Value), "revoked_at": nil}, bson.M{"$set": bson.M{"revoked_at": time.Now(), "revoked_reason": "logout"}})
		if updateErr != nil {
			http.Error(w, "সেশন বাতিল করা যায়নি। আবার চেষ্টা করুন।", http.StatusServiceUnavailable)
			return
		}
		if result.MatchedCount > 0 {
			h.recordEvent(r, &session.UserID, "logout", true, nil)
		}
	} else if err == nil {
		http.Error(w, "ডেটাবেস উপলব্ধ নয়; সেশন বাতিল করা যায়নি।", http.StatusServiceUnavailable)
		return
	}
	h.clearSessionCookie(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) LogoutAll(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok || h.mongo() == nil {
		http.Error(w, "অনুমোদিত প্রবেশ প্রয়োজন।", http.StatusUnauthorized)
		return
	}
	result, err := h.mongo().Collection("sessions").UpdateMany(r.Context(), bson.M{"user_id": user.ID, "revoked_at": nil}, bson.M{"$set": bson.M{"revoked_at": time.Now(), "revoked_reason": "logout_all"}})
	if err != nil {
		http.Error(w, "সেশনগুলো বাতিল করা যায়নি।", http.StatusServiceUnavailable)
		return
	}
	h.recordEvent(r, &user.ID, "logout_all", true, map[string]any{"revoked_count": result.ModifiedCount})
	h.clearSessionCookie(w)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusOK, map[string]any{"revoked_count": result.ModifiedCount})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) recordEvent(r *http.Request, userID *primitive.ObjectID, eventType string, success bool, metadata map[string]any) {
	if h.mongo() == nil {
		return
	}
	event := bson.M{
		"event_type": eventType, "created_at": time.Now(), "ip_address": clientIP(r.RemoteAddr),
		"user_agent": r.UserAgent(), "success": success,
	}
	if userID != nil {
		event["user_id"] = *userID
	}
	if metadata != nil {
		event["metadata"] = metadata
	}
	if _, err := h.mongo().Collection("authentication_events").InsertOne(r.Context(), event); err != nil {
		slog.Error("authentication event write failed", "event_type", eventType, "error", err)
	}
	switch eventType {
	case "password_changed", "password_reset_completed", "google_account_linked", "google_account_unlinked",
		"session_revoked", "other_sessions_revoked", "logout_all", "user_roles_changed", "user_permissions_changed", "email_changed":
		if _, err := h.mongo().Collection("account_security_events").InsertOne(r.Context(), event); err != nil {
			slog.Error("account security event write failed", "event_type", eventType, "error", err)
		}
	}
}

func (h *Handler) allow(ctx context.Context, key string, limit int, period time.Duration) (bool, error) {
	if h.mongo() == nil {
		return false, fmt.Errorf("MongoDB rate limiter is unavailable")
	}
	now := time.Now()
	activeWindow := bson.D{{Key: "$gt", Value: bson.A{
		bson.D{{Key: "$ifNull", Value: bson.A{"$expires_at", time.Unix(0, 0)}}}, now,
	}}}
	update := mongo.Pipeline{bson.D{{Key: "$set", Value: bson.D{
		{Key: "count", Value: bson.D{{Key: "$cond", Value: bson.A{
			activeWindow, bson.D{{Key: "$add", Value: bson.A{bson.D{{Key: "$ifNull", Value: bson.A{"$count", 0}}}, 1}}}, 1,
		}}}},
		{Key: "expires_at", Value: bson.D{{Key: "$cond", Value: bson.A{activeWindow, "$expires_at", now.Add(period)}}}},
	}}}}
	filter := bson.M{"_id": TokenHash(key)}
	var record struct {
		Count int `bson:"count"`
	}
	err := h.mongo().Collection("auth_rate_limits").FindOneAndUpdate(ctx, filter, update,
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)).Decode(&record)
	if mongo.IsDuplicateKeyError(err) {
		err = h.mongo().Collection("auth_rate_limits").FindOneAndUpdate(ctx, filter, update,
			options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&record)
	}
	if err != nil {
		return false, err
	}
	return record.Count <= limit, nil
}

func (h *Handler) allowRequest(ctx context.Context, r *http.Request, action, account string, ipLimit, accountLimit int, period time.Duration) (bool, error) {
	allowed, err := h.allow(ctx, action+":ip:"+clientIP(r.RemoteAddr), ipLimit, period)
	if err != nil || !allowed || account == "" || accountLimit < 1 {
		return allowed, err
	}
	return h.allow(ctx, action+":account:"+strings.ToLower(strings.TrimSpace(account)), accountLimit, period)
}

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email || len(email) > 254 {
		return "", fmt.Errorf("ইমেইল ঠিকানা সঠিক নয়")
	}
	return email, nil
}

func safeReturnURL(value string) bool {
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") ||
		strings.ContainsAny(value, "\\\r\n") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
		return false
	}
	decodedPath, err := url.PathUnescape(parsed.Path)
	return err == nil && !strings.HasPrefix(decodedPath, "//") && !strings.Contains(decodedPath, "\\")
}

func redirectAfterLogin(w http.ResponseWriter, r *http.Request, user User) {
	target := roleRedirect(user.Roles)
	requested := r.FormValue("return_to")
	if requested == "" {
		requested = r.URL.Query().Get("return_to")
	}
	if allowedReturnURL(requested, user.Roles) {
		target = requested
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func allowedReturnURL(value string, roles []string) bool {
	if !safeReturnURL(value) || value == "/login" || value == "/register" {
		return false
	}
	path, _, _ := strings.Cut(value, "?")
	switch {
	case path == "/admin" || strings.HasPrefix(path, "/admin/"):
		return hasRole(roles, "administrator") || hasRole(roles, "super_administrator")
	case path == "/editor" || strings.HasPrefix(path, "/editor/"):
		return hasRole(roles, "editor") || hasRole(roles, "administrator") || hasRole(roles, "super_administrator")
	case path == "/reviewer" || strings.HasPrefix(path, "/reviewer/"):
		return hasRole(roles, "reviewer") || hasRole(roles, "editor") || hasRole(roles, "administrator") || hasRole(roles, "super_administrator")
	case path == "/author" || strings.HasPrefix(path, "/author/") || path == "/dashboard/articles/new":
		return hasRole(roles, "author") || hasRole(roles, "editor") || hasRole(roles, "administrator") || hasRole(roles, "super_administrator")
	default:
		return true
	}
}

func roleRedirect(roles []string) string {
	for _, role := range roles {
		switch role {
		case "super_administrator", "administrator":
			return "/admin"
		case "editor":
			return "/editor"
		case "reviewer":
			return "/reviewer"
		}
	}
	return "/dashboard"
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write JSON response failed", "error", err)
	}
}

func randomAlphaNumeric(length int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	output := make([]byte, length)
	for i := range output {
		value, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		output[i] = alphabet[value.Int64()]
	}
	return string(output), nil
}

func (h *Handler) dbReady(w http.ResponseWriter) bool {
	if h.mongo() != nil {
		return true
	}
	http.Error(w, "ডেটাবেস উপলব্ধ নয়। পরে আবার চেষ্টা করুন।", http.StatusServiceUnavailable)
	return false
}
