package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"golang.org/x/oauth2"
)

const googleUserInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"

type googleProfile struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	GivenName     string `json:"given_name"`
	FamilyName    string `json:"family_name"`
	Picture       string `json:"picture"`
	Locale        string `json:"locale"`
}

func (h *Handler) GoogleLogin(w http.ResponseWriter, r *http.Request) {
	if user, ok := h.loadSessionUser(r); ok {
		http.Redirect(w, r, roleRedirect(user.Roles), http.StatusSeeOther)
		return
	}
	h.startGoogleFlow(w, r, "login", nil)
}

func (h *Handler) GoogleConnect(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		http.Error(w, "অনুমোদিত প্রবেশ প্রয়োজন।", http.StatusUnauthorized)
		return
	}
	h.startGoogleFlow(w, r, "connect", &user.ID)
}

func (h *Handler) startGoogleFlow(w http.ResponseWriter, r *http.Request, purpose string, userID *primitive.ObjectID) {
	if h.google == nil {
		http.Error(w, "Google প্রবেশ সেবা কনফিগার করা হয়নি।", http.StatusServiceUnavailable)
		return
	}
	if !h.dbReady(w) {
		return
	}
	accountKey := ""
	if userID != nil {
		accountKey = userID.Hex()
	}
	allowed, err := h.allowRequest(r.Context(), r, "google-oauth", accountKey, 20, 10, time.Hour)
	if err != nil {
		slog.Error("Google OAuth rate limit lookup failed", "error", err)
		http.Error(w, "নিরাপদে Google প্রবেশ যাচাই করা যাচ্ছে না।", http.StatusServiceUnavailable)
		return
	}
	if !allowed {
		http.Error(w, "অনেকবার Google প্রবেশের চেষ্টা হয়েছে। পরে আবার চেষ্টা করুন।", http.StatusTooManyRequests)
		return
	}
	state, err := RandomToken(32)
	if err != nil {
		http.Error(w, "নিরাপদ প্রবেশ অনুরোধ তৈরি করা যায়নি।", http.StatusInternalServerError)
		return
	}
	verifier, err := RandomToken(32)
	if err != nil {
		http.Error(w, "নিরাপদ প্রবেশ অনুরোধ তৈরি করা যায়নি।", http.StatusInternalServerError)
		return
	}
	challengeSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])
	nonce, err := RandomToken(32)
	if err != nil {
		http.Error(w, "নিরাপদ প্রবেশ অনুরোধ তৈরি করা যায়নি।", http.StatusInternalServerError)
		return
	}
	record := bson.M{
		"state_hash": TokenHash(state), "pkce_verifier": verifier, "nonce": nonce, "purpose": purpose,
		"expires_at": time.Now().Add(5 * time.Minute), "created_at": time.Now(),
	}
	if purpose == "login" && safeReturnURL(r.URL.Query().Get("return_to")) {
		record["return_to"] = r.URL.Query().Get("return_to")
	}
	if userID != nil {
		record["user_id"] = *userID
	}
	if _, err := h.mongo().Collection("oauth_states").InsertOne(r.Context(), record); err != nil {
		http.Error(w, "Google প্রবেশ অনুরোধ সংরক্ষণ করা যায়নি।", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "google_oauth_state", Value: state, Path: "/auth/google/callback", HttpOnly: true,
		Secure: h.cfg.AppEnv == "production", SameSite: http.SameSiteLaxMode, MaxAge: 300, Expires: time.Now().Add(5 * time.Minute),
	})
	http.Redirect(w, r, h.google.AuthCodeURL(state,
		oauth2.AccessTypeOffline,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("nonce", nonce),
	), http.StatusFound)
}

func (h *Handler) GoogleCallback(w http.ResponseWriter, r *http.Request) {
	clearOAuthStateCookie(w, h.cfg.AppEnv == "production")
	if h.google == nil || h.mongo() == nil {
		http.Error(w, "Google প্রবেশ সেবা বর্তমানে উপলব্ধ নয়।", http.StatusServiceUnavailable)
		return
	}
	stateCookie, err := r.Cookie("google_oauth_state")
	if err != nil || r.URL.Query().Get("state") == "" ||
		subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(r.URL.Query().Get("state"))) != 1 {
		http.Error(w, "Google প্রবেশ যাচাই ব্যর্থ হয়েছে। আবার চেষ্টা করুন।", http.StatusBadRequest)
		return
	}
	if providerError := r.URL.Query().Get("error"); providerError != "" {
		http.Error(w, "Google প্রবেশ সম্পন্ন হয়নি। আবার চেষ্টা করুন।", http.StatusUnauthorized)
		return
	}
	stateHash := TokenHash(stateCookie.Value)
	var state struct {
		Verifier string             `bson:"pkce_verifier"`
		Nonce    string             `bson:"nonce"`
		Purpose  string             `bson:"purpose"`
		ReturnTo string             `bson:"return_to"`
		UserID   primitive.ObjectID `bson:"user_id"`
	}
	err = h.mongo().Collection("oauth_states").FindOneAndDelete(r.Context(), bson.M{
		"state_hash": stateHash, "expires_at": bson.M{"$gt": time.Now()},
	}).Decode(&state)
	if err != nil {
		if !errors.Is(err, mongo.ErrNoDocuments) {
			slog.Error("OAuth state lookup failed", "error", err)
			http.Error(w, "Google প্রবেশ অনুরোধ যাচাই করা যাচ্ছে না।", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "Google প্রবেশ অনুরোধটি মেয়াদোত্তীর্ণ বা আগে ব্যবহৃত হয়েছে।", http.StatusBadRequest)
		return
	}
	if state.Purpose != "login" && state.Purpose != "connect" {
		http.Error(w, "Google প্রবেশের অনুরোধ সঠিক নয়।", http.StatusBadRequest)
		return
	}
	if state.Purpose == "connect" {
		current, ok := h.loadSessionUser(r)
		if !ok || current.ID != state.UserID {
			http.Error(w, "Google অ্যাকাউন্ট সংযোগের সেশন মেয়াদোত্তীর্ণ।", http.StatusUnauthorized)
			return
		}
	}
	if r.URL.Query().Get("code") == "" {
		http.Error(w, "Google প্রবেশের কোড পাওয়া যায়নি।", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	token, err := h.google.Exchange(ctx, r.URL.Query().Get("code"), oauth2.SetAuthURLParam("code_verifier", state.Verifier))
	if err != nil {
		slog.Error("Google token exchange failed", "error", err)
		http.Error(w, "Google প্রবেশ যাচাই করা যায়নি।", http.StatusUnauthorized)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		http.Error(w, "Google-এর পরিচয় যাচাই করা যায়নি।", http.StatusUnauthorized)
		return
	}
	provider, err := oidc.NewProvider(ctx, "https://accounts.google.com")
	if err != nil {
		slog.Error("Google OpenID provider discovery failed", "error", err)
		http.Error(w, "Google পরিচয় সেবা যাচাই করা যায়নি।", http.StatusServiceUnavailable)
		return
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: h.cfg.GoogleClientID}).Verify(ctx, rawIDToken)
	if err != nil || idToken.Nonce != state.Nonce {
		http.Error(w, "Google পরিচয় যাচাই ব্যর্থ হয়েছে।", http.StatusUnauthorized)
		return
	}
	var verifiedClaims struct {
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idToken.Claims(&verifiedClaims); err != nil || !verifiedClaims.EmailVerified || verifiedClaims.Subject == "" {
		http.Error(w, "Google-এ যাচাইকৃত ইমেইল পাওয়া যায়নি।", http.StatusForbidden)
		return
	}
	profile, err := fetchGoogleProfile(ctx, token.AccessToken)
	if err != nil {
		slog.Error("Google profile lookup failed", "error", err)
		http.Error(w, "Google প্রোফাইল যাচাই করা যায়নি।", http.StatusUnauthorized)
		return
	}
	profile.Email, err = normalizeEmail(profile.Email)
	claimEmail, claimErr := normalizeEmail(verifiedClaims.Email)
	if err != nil || claimErr != nil || !profile.EmailVerified || profile.Subject == "" ||
		profile.Subject != verifiedClaims.Subject || profile.Email != claimEmail {
		http.Error(w, "Google-এ যাচাইকৃত ইমেইল পাওয়া যায়নি।", http.StatusForbidden)
		return
	}
	if state.Purpose == "connect" {
		if err := h.linkGoogleIdentity(r.Context(), state.UserID, profile); err != nil {
			if errors.Is(err, errGoogleConflict) {
				http.Error(w, "এই Google অ্যাকাউন্টটি অন্য আইন অন্বেশন অ্যাকাউন্টের সঙ্গে যুক্ত।", http.StatusConflict)
			} else {
				slog.Error("Google account linking failed", "error", err)
				http.Error(w, "Google অ্যাকাউন্ট সংযুক্ত করা যায়নি।", http.StatusServiceUnavailable)
			}
			return
		}
		h.recordEvent(r, &state.UserID, "google_account_linked", true, nil)
		var user User
		if err := h.mongo().Collection("users").FindOne(r.Context(), bson.M{"_id": state.UserID}).Decode(&user); err == nil {
			if err := h.email.SendGoogleLinked(user.Email); err != nil && h.email.Configured() {
				slog.Error("Google link notification delivery failed", "error", err)
			}
		}
		http.Redirect(w, r, "/dashboard/security?google=connected", http.StatusSeeOther)
		return
	}

	user, err := h.matchGoogleUser(r.Context(), profile)
	if err != nil {
		if errors.Is(err, errGoogleConflict) {
			http.Error(w, "এই Google অ্যাকাউন্টটি অন্য আইন অন্বেশন অ্যাকাউন্টের সঙ্গে যুক্ত।", http.StatusConflict)
		} else if errors.Is(err, errUnverifiedAccount) {
			http.Error(w, "এই ইমেইল দিয়ে আগে তৈরি অ্যাকাউন্টের ইমেইল যাচাই সম্পন্ন করুন।", http.StatusForbidden)
		} else {
			slog.Error("Google account matching failed", "error", err)
			http.Error(w, "Google প্রবেশ সম্পন্ন করা যায়নি।", http.StatusServiceUnavailable)
		}
		return
	}
	now := time.Now()
	if _, err := h.mongo().Collection("users").UpdateOne(r.Context(), bson.M{"_id": user.ID, "status": "active"}, bson.M{"$set": bson.M{"last_login_at": now, "updated_at": now}}); err != nil {
		http.Error(w, "Google প্রবেশ সম্পন্ন করা যায়নি।", http.StatusServiceUnavailable)
		return
	}
	if err := h.setSession(w, r, user); err != nil {
		http.Error(w, "নিরাপদ সেশন তৈরি করা যায়নি।", http.StatusServiceUnavailable)
		return
	}
	h.recordEvent(r, &user.ID, "google_login", true, nil)
	if allowedReturnURL(state.ReturnTo, user.Roles) {
		http.Redirect(w, r, state.ReturnTo, http.StatusSeeOther)
		return
	}
	redirectAfterLogin(w, r, user)
}

func (h *Handler) loadSessionUser(r *http.Request) (User, bool) {
	cookie, err := r.Cookie(h.cfg.SessionCookieName)
	if err != nil || h.mongo() == nil {
		return User{}, false
	}
	var session struct {
		UserID    primitive.ObjectID `bson:"user_id"`
		ExpiresAt time.Time          `bson:"expires_at"`
	}
	if err := h.mongo().Collection("sessions").FindOne(r.Context(), bson.M{
		"token_hash": TokenHash(cookie.Value), "revoked_at": nil, "expires_at": bson.M{"$gt": time.Now()},
	}).Decode(&session); err != nil {
		return User{}, false
	}
	var user User
	err = h.mongo().Collection("users").FindOne(r.Context(), bson.M{
		"_id": session.UserID, "status": "active", "email_verified": true, "deleted_at": nil,
	}).Decode(&user)
	return user, err == nil
}

var errGoogleConflict = errors.New("Google identity is already linked to another account")
var errUnverifiedAccount = errors.New("matching account email is not verified")

func (h *Handler) linkGoogleIdentity(ctx context.Context, userID primitive.ObjectID, profile googleProfile) error {
	users := h.mongo().Collection("users")
	var linked User
	err := users.FindOne(ctx, bson.M{"google.subject": profile.Subject}).Decode(&linked)
	if err == nil {
		if linked.ID != userID {
			return errGoogleConflict
		}
		return nil
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}
	var emailOwner User
	err = users.FindOne(ctx, bson.M{"email_normalized": profile.Email}).Decode(&emailOwner)
	if err == nil && emailOwner.ID != userID {
		return errGoogleConflict
	}
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		return err
	}
	result, err := users.UpdateOne(ctx, bson.M{
		"_id": userID, "status": "active",
		"$or": bson.A{bson.M{"google.subject": bson.M{"$exists": false}}, bson.M{"google.subject": nil}, bson.M{"google.subject": ""}},
	}, bson.M{"$set": bson.M{"google": GoogleIdentity{Subject: profile.Subject, Email: profile.Email, ConnectedAt: time.Now()}, "updated_at": time.Now()}})
	if err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return errGoogleConflict
		}
		return err
	}
	if result.MatchedCount == 0 {
		return errGoogleConflict
	}
	return nil
}

func (h *Handler) matchGoogleUser(ctx context.Context, profile googleProfile) (User, error) {
	users := h.mongo().Collection("users")
	var user User
	err := users.FindOne(ctx, bson.M{"google.subject": profile.Subject}).Decode(&user)
	if err == nil {
		if user.Status != "active" || user.DeletedAt != nil {
			return User{}, mongo.ErrNoDocuments
		}
		update := bson.M{"updated_at": time.Now()}
		if strings.TrimSpace(user.FullName) == "" && profile.Name != "" {
			update["full_name"] = profile.Name
		}
		if user.ProfileImage == "" && profile.Picture != "" {
			update["profile_image"] = profile.Picture
		}
		_, err = users.UpdateOne(ctx, bson.M{"_id": user.ID}, bson.M{"$set": update})
		if err != nil {
			return User{}, err
		}
		if user.FullName == "" {
			user.FullName = profile.Name
		}
		if user.ProfileImage == "" {
			user.ProfileImage = profile.Picture
		}
		return user, nil
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return User{}, err
	}
	err = users.FindOne(ctx, bson.M{"email_normalized": profile.Email}).Decode(&user)
	if err == nil {
		if !user.EmailVerified {
			return User{}, errUnverifiedAccount
		}
		if user.Status != "active" || user.DeletedAt != nil {
			return User{}, mongo.ErrNoDocuments
		}
		if err := h.linkGoogleIdentity(ctx, user.ID, profile); err != nil {
			return User{}, err
		}
		if user.FullName == "" && profile.Name != "" {
			_, _ = users.UpdateOne(ctx, bson.M{"_id": user.ID, "full_name": ""}, bson.M{"$set": bson.M{"full_name": profile.Name}})
			user.FullName = profile.Name
		}
		if user.ProfileImage == "" && profile.Picture != "" {
			_, _ = users.UpdateOne(ctx, bson.M{"_id": user.ID, "profile_image": ""}, bson.M{"$set": bson.M{"profile_image": profile.Picture}})
			user.ProfileImage = profile.Picture
		}
		user.Google = &GoogleIdentity{Subject: profile.Subject, Email: profile.Email, ConnectedAt: time.Now()}
		return user, nil
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return User{}, err
	}
	user = User{
		FullName: profile.Name, Email: profile.Email, EmailNormalized: profile.Email,
		EmailVerified: true, Status: "active", Roles: []string{"reader"},
		ProfileImage: profile.Picture, Google: &GoogleIdentity{Subject: profile.Subject, Email: profile.Email, ConnectedAt: time.Now()},
	}
	created, err := h.repo.CreateUser(ctx, user)
	if err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return User{}, errGoogleConflict
		}
		return User{}, fmt.Errorf("create Google account: %w", err)
	}
	return created, nil
}

func fetchGoogleProfile(ctx context.Context, accessToken string) (googleProfile, error) {
	if accessToken == "" {
		return googleProfile{}, fmt.Errorf("Google access token missing")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, googleUserInfoURL, nil)
	if err != nil {
		return googleProfile{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	client := &http.Client{Timeout: 10 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		return googleProfile{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return googleProfile{}, fmt.Errorf("Google userinfo returned %s", response.Status)
	}
	var profile googleProfile
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&profile); err != nil {
		return googleProfile{}, err
	}
	return profile, nil
}

func clearOAuthStateCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{Name: "google_oauth_state", Value: "", Path: "/auth/google/callback", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0)})
}
