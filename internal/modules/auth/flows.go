package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type registrationInput struct {
	FullName        string `json:"full_name"`
	Email           string `json:"email"`
	Password        string `json:"password"`
	PasswordConfirm string `json:"password_confirm"`
	Phone           string `json:"phone"`
	Profession      string `json:"profession"`
	Institution     string `json:"institution"`
	Department      string `json:"department"`
	TermsAccepted   bool   `json:"terms_accepted"`
	PrivacyAccepted bool   `json:"privacy_accepted"`
}

func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w) {
		return
	}
	var input registrationInput
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "ফর্মের তথ্য সঠিক নয়।")
		return
	}
	if !input.TermsAccepted && r.FormValue("terms_accepted") != "" {
		input.TermsAccepted = true
	}
	if !input.PrivacyAccepted && r.FormValue("privacy_accepted") != "" {
		input.PrivacyAccepted = true
	}
	email, err := normalizeEmail(input.Email)
	if err != nil || len([]rune(strings.TrimSpace(input.FullName))) == 0 || len([]rune(input.FullName)) > 120 {
		authError(w, r, http.StatusBadRequest, "পূর্ণ নাম ও সঠিক ইমেইল ঠিকানা লিখুন।")
		return
	}
	input.FullName = strings.TrimSpace(input.FullName)
	if !input.TermsAccepted || !input.PrivacyAccepted {
		authError(w, r, http.StatusBadRequest, "নিবন্ধনের আগে ব্যবহারের শর্তাবলি ও গোপনীয়তা নীতিতে সম্মতি দিন।")
		return
	}
	if len(input.Phone) > 40 || len([]rune(input.Profession)) > 120 || len([]rune(input.Institution)) > 180 || len([]rune(input.Department)) > 120 {
		authError(w, r, http.StatusBadRequest, "ঐচ্ছিক প্রোফাইলের কোনো তথ্য সীমা অতিক্রম করেছে।")
		return
	}
	if input.Password != input.PasswordConfirm {
		authError(w, r, http.StatusBadRequest, "দুটি পাসওয়ার্ড এক নয়।")
		return
	}
	if err := ValidatePassword(input.Password); err != nil {
		authError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "register", email, 20, 5, time.Hour)
	if err != nil {
		slog.Error("registration rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে নিবন্ধন যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার নিবন্ধনের চেষ্টা হয়েছে। কিছুক্ষণ পরে আবার চেষ্টা করুন।")
		return
	}
	if _, err := h.repo.FindUserByEmail(r.Context(), email); err == nil {
		authError(w, r, http.StatusConflict, "এই ইমেইল দিয়ে অ্যাকাউন্ট তৈরি করা যাচ্ছে না।")
		return
	} else if !errors.Is(err, mongo.ErrNoDocuments) {
		authError(w, r, http.StatusServiceUnavailable, "অ্যাকাউন্ট যাচাই করা যায়নি। পরে আবার চেষ্টা করুন।")
		return
	}
	passwordHash, err := HashPassword(input.Password)
	if err != nil {
		authError(w, r, http.StatusInternalServerError, "পাসওয়ার্ড নিরাপদে সংরক্ষণ করা যায়নি।")
		return
	}
	code, err := randomAlphaNumeric(8)
	if err != nil {
		authError(w, r, http.StatusInternalServerError, "যাচাইকরণ কোড তৈরি করা যায়নি।")
		return
	}
	pendingToken, err := RandomToken(32)
	if err != nil {
		authError(w, r, http.StatusInternalServerError, "যাচাইকরণ সেশন তৈরি করা যায়নি।")
		return
	}
	now := time.Now()
	challenges := h.mongo().Collection("registration_challenges")
	if _, err := challenges.UpdateMany(r.Context(), bson.M{
		"email_normalized": email, "consumed_at": nil,
	}, bson.M{"$set": bson.M{"consumed_at": now, "consumed_reason": "superseded"}}); err != nil {
		authError(w, r, http.StatusServiceUnavailable, "আগের যাচাইকরণ অনুরোধ বাতিল করা যায়নি।")
		return
	}
	challenge := bson.M{
		"full_name": input.FullName, "email": email, "email_normalized": email, "password_hash": passwordHash,
		"optional_profile_data":  bson.M{"phone": input.Phone, "profession": input.Profession, "institution": input.Institution, "department": input.Department},
		"verification_code_hash": TokenHash(code), "challenge_token_hash": TokenHash(pendingToken),
		"expires_at": now.Add(h.cfg.EmailVerificationDuration), "cleanup_at": now.Add(24 * time.Hour), "attempts": 0, "resend_count": 0,
		"resend_after": now.Add(time.Minute), "created_at": now,
	}
	if _, err := challenges.InsertOne(r.Context(), challenge); err != nil {
		authError(w, r, http.StatusServiceUnavailable, "যাচাইকরণ অনুরোধ তৈরি করা যায়নি।")
		return
	}
	if err := h.email.SendVerification(email, code, h.cfg.EmailVerificationDuration); err != nil {
		_, _ = challenges.UpdateOne(r.Context(), bson.M{"challenge_token_hash": TokenHash(pendingToken), "consumed_at": nil}, bson.M{"$set": bson.M{"consumed_at": time.Now(), "consumed_reason": "delivery_failed"}})
		slog.Error("verification email delivery failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "যাচাইকরণ ইমেইল পাঠানো যায়নি। ইমেইল সেবা কনফিগারেশন যাচাই করে আবার চেষ্টা করুন।")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "pending_verification", Value: pendingToken, Path: "/", HttpOnly: true, Secure: h.cfg.AppEnv == "production", SameSite: http.SameSiteLaxMode, MaxAge: int((24 * time.Hour).Seconds()), Expires: time.Now().Add(24 * time.Hour)})
	h.recordEvent(r, nil, "registration_initiated", true, nil)
	if isJSON(r) {
		writeJSON(w, http.StatusAccepted, map[string]string{"message": "যাচাইকরণ কোড আপনার ইমেইলে পাঠানো হয়েছে।"})
		return
	}
	http.Redirect(w, r, "/verify-email", http.StatusSeeOther)
}

func (h *Handler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w) {
		return
	}
	cookie, err := r.Cookie("pending_verification")
	if err != nil {
		authError(w, r, http.StatusBadRequest, "যাচাইকরণের সেশন পাওয়া যায়নি। নিবন্ধন আবার শুরু করুন।")
		return
	}
	var input struct {
		Code string `json:"code"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "যাচাইকরণ কোড সঠিক নয়।")
		return
	}
	code := strings.ToUpper(strings.TrimSpace(input.Code))
	if len(code) != 8 || !validVerificationCode(code) {
		authError(w, r, http.StatusBadRequest, "৮ অক্ষরের যাচাইকরণ কোড লিখুন।")
		return
	}
	now := time.Now()
	challenges := h.mongo().Collection("registration_challenges")
	filter := bson.M{
		"challenge_token_hash": TokenHash(cookie.Value), "verification_code_hash": TokenHash(code),
		"expires_at": bson.M{"$gt": now}, "consumed_at": nil, "attempts": bson.M{"$lt": 5},
	}
	type challengeRecord struct {
		FullName     string `bson:"full_name"`
		Email        string `bson:"email"`
		PasswordHash string `bson:"password_hash"`
		Optional     struct {
			Phone       string `bson:"phone"`
			Profession  string `bson:"profession"`
			Institution string `bson:"institution"`
			Department  string `bson:"department"`
		} `bson:"optional_profile_data"`
	}
	var challenge challengeRecord
	tx, err := h.mongo().Client().StartSession()
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদ যাচাইকরণ শুরু করা যায়নি।")
		return
	}
	defer tx.EndSession(r.Context())
	var created User
	_, err = tx.WithTransaction(r.Context(), func(session mongo.SessionContext) (any, error) {
		challenge = challengeRecord{}
		if err := challenges.FindOneAndUpdate(session, filter, bson.M{"$set": bson.M{"consumed_at": now}},
			options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&challenge); err != nil {
			return nil, err
		}
		user := User{
			FullName: challenge.FullName, Email: challenge.Email, EmailNormalized: challenge.Email,
			PasswordHash: challenge.PasswordHash, EmailVerified: true, Status: "active", Roles: []string{"reader"},
			Phone: challenge.Optional.Phone, Profession: challenge.Optional.Profession,
			Institution: challenge.Optional.Institution, Department: challenge.Optional.Department,
		}
		created, err = h.repo.CreateUser(session, user)
		return nil, err
	})
	if err != nil {
		if !errors.Is(err, mongo.ErrNoDocuments) {
			if mongo.IsDuplicateKeyError(err) {
				if _, consumeErr := challenges.UpdateOne(r.Context(), bson.M{
					"challenge_token_hash": TokenHash(cookie.Value), "consumed_at": nil,
				}, bson.M{"$set": bson.M{"consumed_at": now, "consumed_reason": "duplicate_email"}}); consumeErr != nil {
					slog.Error("duplicate registration challenge cleanup failed", "error", consumeErr)
				}
				authError(w, r, http.StatusConflict, "এই ইমেইল দিয়ে অ্যাকাউন্ট তৈরি করা যাচ্ছে না।")
				return
			}
			slog.Error("registration challenge verification failed", "error", err)
			authError(w, r, http.StatusServiceUnavailable, "যাচাইকরণ সম্পন্ন করা যায়নি।")
			return
		}
		_, updateErr := challenges.UpdateOne(r.Context(), bson.M{
			"challenge_token_hash": TokenHash(cookie.Value), "expires_at": bson.M{"$gt": now}, "consumed_at": nil, "attempts": bson.M{"$lt": 5},
		}, bson.M{"$inc": bson.M{"attempts": 1}})
		if updateErr != nil {
			slog.Error("verification attempt counter update failed", "error", updateErr)
			authError(w, r, http.StatusServiceUnavailable, "যাচাইকরণ সম্পন্ন করা যায়নি।")
			return
		}
		http.Error(w, "কোডটি ভুল, ব্যবহৃত অথবা মেয়াদোত্তীর্ণ।", http.StatusBadRequest)
		return
	}
	_, eventErr := h.mongo().Collection("email_verification_events").InsertOne(r.Context(), bson.M{
		"email_normalized": challenge.Email, "user_id": created.ID, "event_type": "verified", "created_at": now, "success": true,
	})
	if eventErr != nil {
		slog.Error("email verification event write failed", "error", eventErr)
	}
	h.recordEvent(r, &created.ID, "email_verified", true, nil)
	h.recordEvent(r, &created.ID, "registration_completed", true, nil)
	http.SetCookie(w, &http.Cookie{Name: "pending_verification", Value: "", Path: "/", HttpOnly: true, Secure: h.cfg.AppEnv == "production", SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0)})
	if err := h.setSession(w, r, created); err != nil {
		http.Error(w, "অ্যাকাউন্ট তৈরি হয়েছে, তবে স্বয়ংক্রিয় প্রবেশ করা যায়নি। লগইন করুন।", http.StatusServiceUnavailable)
		return
	}
	if isJSON(r) {
		writeJSON(w, http.StatusCreated, map[string]string{"message": "আপনার ইমেইল সফলভাবে যাচাই হয়েছে। আইন অন্বেশনে স্বাগতম!", "redirect": "/dashboard"})
		return
	}
	http.Redirect(w, r, "/dashboard?welcome=1", http.StatusSeeOther)
}

func validVerificationCode(code string) bool {
	for _, char := range code {
		if !strings.ContainsRune("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", char) {
			return false
		}
	}
	return true
}

func (h *Handler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w) {
		return
	}
	cookie, err := r.Cookie("pending_verification")
	if err != nil {
		authError(w, r, http.StatusBadRequest, "যাচাইকরণের সেশন পাওয়া যায়নি।")
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "verify-resend", "", 5, 0, time.Hour)
	if err != nil {
		slog.Error("verification rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে অনুরোধ যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার কোড চাওয়া হয়েছে। পরে আবার চেষ্টা করুন।")
		return
	}
	code, err := randomAlphaNumeric(8)
	if err != nil {
		authError(w, r, http.StatusInternalServerError, "নতুন কোড তৈরি করা যায়নি।")
		return
	}
	now := time.Now()
	var challenge struct {
		Email string `bson:"email"`
	}
	err = h.mongo().Collection("registration_challenges").FindOneAndUpdate(r.Context(), bson.M{
		"challenge_token_hash": TokenHash(cookie.Value), "consumed_at": nil,
		"cleanup_at": bson.M{"$gt": now}, "resend_after": bson.M{"$lte": now}, "resend_count": bson.M{"$lt": 5},
	}, bson.M{"$set": bson.M{
		"verification_code_hash": TokenHash(code), "expires_at": now.Add(h.cfg.EmailVerificationDuration), "resend_after": now.Add(time.Minute), "attempts": 0,
	}, "$inc": bson.M{"resend_count": 1}}, options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&challenge)
	if err != nil {
		if !errors.Is(err, mongo.ErrNoDocuments) {
			slog.Error("verification challenge resend lookup failed", "error", err)
			authError(w, r, http.StatusServiceUnavailable, "যাচাইকরণ কোড পাঠানো যায়নি।")
			return
		}
		authError(w, r, http.StatusTooManyRequests, "কোড পুনরায় পাঠানোর সময় হয়নি অথবা অনুরোধের মেয়াদ শেষ।")
		return
	}
	if err := h.email.SendVerification(challenge.Email, code, h.cfg.EmailVerificationDuration); err != nil {
		slog.Error("verification resend email delivery failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "যাচাইকরণ ইমেইল পাঠানো যায়নি। পরে আবার চেষ্টা করুন।")
		return
	}
	if isJSON(r) {
		writeJSON(w, http.StatusAccepted, map[string]string{"message": "নতুন যাচাইকরণ কোড পাঠানো হয়েছে।"})
		return
	}
	http.Redirect(w, r, "/verify-email?resent=1", http.StatusSeeOther)
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w) {
		return
	}
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		ReturnTo string `json:"return_to"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "লগইন ফর্মের তথ্য সঠিক নয়।")
		return
	}
	if !isJSON(r) {
		input.Email, input.Password, input.ReturnTo = r.FormValue("email"), r.FormValue("password"), r.FormValue("return_to")
	}
	email, err := normalizeEmail(input.Email)
	if err != nil || len(input.Password) > 1024 {
		h.recordEvent(r, nil, "login_failed", false, nil)
		authError(w, r, http.StatusUnauthorized, "ইমেইল বা পাসওয়ার্ড সঠিক নয়।")
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "login", email, 60, 10, 15*time.Minute)
	if err != nil {
		slog.Error("login rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে লগইন যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার লগইনের চেষ্টা হয়েছে। ১৫ মিনিট পরে আবার চেষ্টা করুন।")
		return
	}
	user, err := h.repo.FindUserByEmail(r.Context(), email)
	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		slog.Error("login account lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "লগইন যাচাই করা যাচ্ছে না।")
		return
	}
	if errors.Is(err, mongo.ErrNoDocuments) {
		if _, hashErr := HashPassword("unavailable-account-login-check"); hashErr != nil {
			slog.Error("dummy password verification failed", "error", hashErr)
			authError(w, r, http.StatusServiceUnavailable, "লগইন যাচাই করা যাচ্ছে না।")
			return
		}
	}
	if errors.Is(err, mongo.ErrNoDocuments) || !CheckPassword(input.Password, user.PasswordHash) {
		var eventUserID *primitive.ObjectID
		if err == nil {
			eventUserID = &user.ID
		}
		h.recordEvent(r, eventUserID, "login_failed", false, nil)
		authError(w, r, http.StatusUnauthorized, "ইমেইল বা পাসওয়ার্ড সঠিক নয়।")
		return
	}
	if !user.EmailVerified {
		h.recordEvent(r, &user.ID, "login_failed", false, map[string]any{"reason": "email_unverified"})
		authError(w, r, http.StatusForbidden, "প্রবেশের আগে ইমেইল যাচাই করুন। যাচাইকরণ কোড আবার পাঠানো যাবে।")
		return
	}
	if user.Status != "active" || user.DeletedAt != nil {
		h.recordEvent(r, &user.ID, "login_failed", false, map[string]any{"reason": "account_inactive"})
		authError(w, r, http.StatusUnauthorized, "ইমেইল বা পাসওয়ার্ড সঠিক নয়।")
		return
	}
	now := time.Now()
	if _, err := h.mongo().Collection("users").UpdateOne(r.Context(), bson.M{"_id": user.ID, "status": "active"}, bson.M{"$set": bson.M{"last_login_at": now, "updated_at": now}}); err != nil {
		authError(w, r, http.StatusServiceUnavailable, "লগইন সম্পন্ন করা যায়নি।")
		return
	}
	if err := h.setSession(w, r, user); err != nil {
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদ সেশন তৈরি করা যায়নি।")
		return
	}
	h.recordEvent(r, &user.ID, "login_successful", true, nil)
	if err := h.email.SendNewLogin(user.Email, deviceName(r.UserAgent())); err != nil && h.email.Configured() {
		slog.Error("new login notification delivery failed", "error", err)
	}
	if isJSON(r) {
		target := roleRedirect(user.Roles)
		if allowedReturnURL(input.ReturnTo, user.Roles) {
			target = input.ReturnTo
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "লগইন সফল হয়েছে।", "redirect": target})
		return
	}
	if allowedReturnURL(input.ReturnTo, user.Roles) {
		http.Redirect(w, r, input.ReturnTo, http.StatusSeeOther)
		return
	}
	redirectAfterLogin(w, r, user)
}

func (h *Handler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w) {
		return
	}
	var input struct {
		Email string `json:"email"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "ইমেইল ঠিকানা লিখুন।")
		return
	}
	if !isJSON(r) {
		input.Email = r.FormValue("email")
	}
	email, err := normalizeEmail(input.Email)
	if err != nil {
		authError(w, r, http.StatusBadRequest, "সঠিক ইমেইল ঠিকানা লিখুন।")
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "password-reset", email, 20, 5, time.Hour)
	if err != nil {
		slog.Error("password reset rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে অনুরোধ যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার অনুরোধ করা হয়েছে। পরে আবার চেষ্টা করুন।")
		return
	}
	user, findErr := h.repo.FindUserByEmail(r.Context(), email)
	if findErr == nil && user.EmailVerified && user.Status == "active" && user.DeletedAt == nil {
		if h.email.Configured() {
			token, tokenErr := RandomToken(30)
			if tokenErr != nil {
				authError(w, r, http.StatusInternalServerError, "পুনরুদ্ধার অনুরোধ তৈরি করা যায়নি।")
				return
			}
			now := time.Now()
			collection := h.mongo().Collection("password_reset_tokens")
			if _, err := collection.UpdateMany(r.Context(), bson.M{"user_id": user.ID, "used": false}, bson.M{"$set": bson.M{"used": true, "consumed_at": now, "consumed_reason": "superseded"}}); err != nil {
				authError(w, r, http.StatusServiceUnavailable, "পুনরুদ্ধার অনুরোধ সংরক্ষণ করা যায়নি।")
				return
			}
			_, err = collection.InsertOne(r.Context(), bson.M{
				"user_id": user.ID, "token_hash": TokenHash(token), "expires_at": now.Add(h.cfg.PasswordResetDuration),
				"used": false, "created_at": now,
			})
			if err != nil {
				authError(w, r, http.StatusServiceUnavailable, "পুনরুদ্ধার অনুরোধ সংরক্ষণ করা যায়নি।")
				return
			}
			link := strings.TrimRight(h.cfg.AppBaseURL, "/") + "/reset-password?token=" + url.QueryEscape(token)
			if err := h.email.SendPasswordReset(user.Email, link, h.cfg.PasswordResetDuration); err != nil {
				_, _ = collection.UpdateOne(r.Context(), bson.M{"token_hash": TokenHash(token), "used": false}, bson.M{"$set": bson.M{"used": true, "consumed_at": time.Now(), "consumed_reason": "delivery_failed"}})
				slog.Error("password reset email delivery failed", "error", err)
			}
		} else {
			slog.Error("password reset requested while SMTP delivery is not configured")
		}
		h.recordEvent(r, &user.ID, "password_reset_requested", true, nil)
	} else if findErr != nil && !errors.Is(findErr, mongo.ErrNoDocuments) {
		slog.Error("password reset account lookup failed", "error", findErr)
		authError(w, r, http.StatusServiceUnavailable, "পুনরুদ্ধার অনুরোধ যাচাই করা যাচ্ছে না।")
		return
	}
	const message = "অনুরোধ গ্রহণ করা হয়েছে। যোগ্য অ্যাকাউন্টের জন্য নির্দেশনা পাঠানো হবে।"
	if isJSON(r) {
		writeJSON(w, http.StatusAccepted, map[string]string{"message": message})
		return
	}
	http.Error(w, message, http.StatusAccepted)
}

func (h *Handler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	if !h.dbReady(w) {
		return
	}
	var input struct {
		Token           string `json:"token"`
		Password        string `json:"password"`
		PasswordConfirm string `json:"password_confirm"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "পাসওয়ার্ড পরিবর্তনের তথ্য সঠিক নয়।")
		return
	}
	if !isJSON(r) {
		input.Token = r.FormValue("token")
		if input.Token == "" {
			input.Token = r.URL.Query().Get("token")
		}
		input.Password, input.PasswordConfirm = r.FormValue("password"), r.FormValue("password_confirm")
	}
	if len(input.Token) != 40 || input.Password != input.PasswordConfirm {
		authError(w, r, http.StatusBadRequest, "রিসেট লিংক অথবা পাসওয়ার্ড সঠিক নয়।")
		return
	}
	if err := ValidatePassword(input.Password); err != nil {
		authError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "password-reset-attempt", TokenHash(input.Token), 30, 10, time.Hour)
	if err != nil {
		slog.Error("password reset attempt limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে অনুরোধ যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার চেষ্টা করা হয়েছে।")
		return
	}
	passwordHash, err := HashPassword(input.Password)
	if err != nil {
		authError(w, r, http.StatusInternalServerError, "পাসওয়ার্ড প্রক্রিয়া করা যায়নি।")
		return
	}
	tokenHash := TokenHash(input.Token)
	now := time.Now()
	session, err := h.mongo().Client().StartSession()
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদ পাসওয়ার্ড পরিবর্তন শুরু করা যায়নি।")
		return
	}
	defer session.EndSession(r.Context())
	var changedUser User
	_, err = session.WithTransaction(r.Context(), func(tx mongo.SessionContext) (any, error) {
		var token struct {
			UserID primitive.ObjectID `bson:"user_id"`
		}
		if err := h.mongo().Collection("password_reset_tokens").FindOneAndUpdate(tx, bson.M{
			"token_hash": tokenHash, "expires_at": bson.M{"$gt": now}, "used": false,
		}, bson.M{"$set": bson.M{"used": true, "consumed_at": now}}, options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&token); err != nil {
			return nil, err
		}
		result, err := h.mongo().Collection("users").UpdateOne(tx, bson.M{"_id": token.UserID, "status": "active", "deleted_at": nil}, bson.M{
			"$set": bson.M{"password_hash": passwordHash, "password_changed_at": now, "updated_at": now},
		})
		if err != nil {
			return nil, err
		}
		if result.MatchedCount != 1 {
			return nil, mongo.ErrNoDocuments
		}
		var account struct {
			Email string `bson:"email"`
		}
		if err := h.mongo().Collection("users").FindOne(tx, bson.M{"_id": token.UserID}).Decode(&account); err != nil {
			return nil, err
		}
		_, err = h.mongo().Collection("sessions").UpdateMany(tx, bson.M{"user_id": token.UserID, "revoked_at": nil}, bson.M{"$set": bson.M{"revoked_at": now, "revoked_reason": "password_reset"}})
		if err != nil {
			return nil, err
		}
		_, err = h.mongo().Collection("password_reset_tokens").UpdateMany(tx, bson.M{"user_id": token.UserID, "used": false}, bson.M{"$set": bson.M{"used": true, "consumed_at": now, "consumed_reason": "password_changed"}})
		if err != nil {
			return nil, err
		}
		changedUser.ID, changedUser.Email = token.UserID, account.Email
		return nil, nil
	})
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			authError(w, r, http.StatusBadRequest, "রিসেট লিংকটি ভুল, ব্যবহৃত অথবা মেয়াদোত্তীর্ণ।")
		} else {
			slog.Error("password reset transaction failed", "error", err)
			authError(w, r, http.StatusServiceUnavailable, "পাসওয়ার্ড পরিবর্তন সম্পন্ন করা যায়নি।")
		}
		return
	}
	h.recordEvent(r, &changedUser.ID, "password_reset_completed", true, nil)
	h.recordEvent(r, &changedUser.ID, "password_changed", true, nil)
	if err := h.email.SendPasswordChanged(changedUser.Email); err != nil && h.email.Configured() {
		slog.Error("password change notification delivery failed", "error", err)
	}
	h.clearSessionCookie(w)
	if isJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"message": "পাসওয়ার্ড পরিবর্তন সম্পন্ন হয়েছে। আবার লগইন করুন।", "redirect": "/login"})
		return
	}
	http.Redirect(w, r, "/login?password_reset=1", http.StatusSeeOther)
}

func (h *Handler) ResetTokenValid(ctx context.Context, token string) (bool, error) {
	if h.mongo() == nil || len(token) != 40 {
		return false, nil
	}
	count, err := h.mongo().Collection("password_reset_tokens").CountDocuments(ctx, bson.M{
		"token_hash": TokenHash(token), "expires_at": bson.M{"$gt": time.Now()}, "used": false,
	}, options.Count().SetLimit(1))
	if err != nil {
		return false, err
	}
	return count == 1, nil
}

func decodeInput(r *http.Request, target any) error {
	if isJSON(r) {
		decoder := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		return decoder.Decode(target)
	}
	return r.ParseForm()
}

func isJSON(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
}

func authError(w http.ResponseWriter, r *http.Request, status int, message string) {
	if isJSON(r) {
		writeJSON(w, status, map[string]string{"error": message})
		return
	}
	http.Error(w, message, status)
}

func wrapFlowError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}
