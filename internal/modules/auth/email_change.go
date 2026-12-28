package auth

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func (h *Handler) ChangeEmail(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		authError(w, r, http.StatusUnauthorized, "অনুমোদিত প্রবেশ প্রয়োজন।")
		return
	}
	var input struct {
		Email string `json:"new_email"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "নতুন ইমেইল ঠিকানা লিখুন।")
		return
	}
	if !isJSON(r) {
		input.Email = r.FormValue("new_email")
	}
	newEmail, err := normalizeEmail(input.Email)
	if err != nil {
		authError(w, r, http.StatusBadRequest, "সঠিক ইমেইল ঠিকানা লিখুন।")
		return
	}
	if newEmail == user.EmailNormalized {
		authError(w, r, http.StatusBadRequest, "নতুন ইমেইল ঠিকানাটি বর্তমান ঠিকানার সঙ্গে একই।")
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "email-change", user.ID.Hex(), 10, 5, time.Hour)
	if err != nil {
		slog.Error("email change rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে ইমেইল পরিবর্তনের অনুরোধ যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার ইমেইল পরিবর্তনের অনুরোধ হয়েছে।")
		return
	}
	if existing, lookupErr := h.repo.FindUserByEmail(r.Context(), newEmail); lookupErr == nil && existing.ID != user.ID {
		authError(w, r, http.StatusConflict, "এই ইমেইল ঠিকানাটি ব্যবহার করা যাচ্ছে না।")
		return
	} else if lookupErr != nil && !errors.Is(lookupErr, mongo.ErrNoDocuments) {
		authError(w, r, http.StatusServiceUnavailable, "ইমেইল ঠিকানাটি যাচাই করা যায়নি।")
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
	challenges := h.mongo().Collection("email_change_challenges")
	if _, err := challenges.UpdateMany(r.Context(), bson.M{"user_id": user.ID, "consumed_at": nil}, bson.M{"$set": bson.M{"consumed_at": now, "consumed_reason": "superseded"}}); err != nil {
		authError(w, r, http.StatusServiceUnavailable, "আগের ইমেইল পরিবর্তনের অনুরোধ বাতিল করা যায়নি।")
		return
	}
	if _, err := challenges.InsertOne(r.Context(), bson.M{
		"user_id": user.ID, "new_email": newEmail, "new_email_normalized": newEmail,
		"verification_code_hash": TokenHash(code), "challenge_token_hash": TokenHash(pendingToken),
		"expires_at": now.Add(h.cfg.EmailVerificationDuration), "attempts": 0, "created_at": now,
	}); err != nil {
		authError(w, r, http.StatusServiceUnavailable, "ইমেইল পরিবর্তনের অনুরোধ সংরক্ষণ করা যায়নি।")
		return
	}
	if err := h.email.SendEmailChangeVerification(newEmail, code, h.cfg.EmailVerificationDuration); err != nil {
		_, _ = challenges.UpdateOne(r.Context(), bson.M{"challenge_token_hash": TokenHash(pendingToken), "consumed_at": nil}, bson.M{"$set": bson.M{"consumed_at": time.Now(), "consumed_reason": "delivery_failed"}})
		slog.Error("email change verification delivery failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নতুন ঠিকানায় যাচাইকরণ ইমেইল পাঠানো যায়নি।")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "pending_email_change", Value: pendingToken, Path: "/", HttpOnly: true, Secure: h.cfg.AppEnv == "production", SameSite: http.SameSiteLaxMode, MaxAge: int(h.cfg.EmailVerificationDuration.Seconds()), Expires: time.Now().Add(h.cfg.EmailVerificationDuration)})
	if isJSON(r) {
		writeJSON(w, http.StatusAccepted, map[string]string{"message": "নতুন ইমেইলে যাচাইকরণ কোড পাঠানো হয়েছে।"})
		return
	}
	http.Redirect(w, r, "/dashboard/profile?email_verification=1", http.StatusSeeOther)
}

func (h *Handler) VerifyEmailChange(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		authError(w, r, http.StatusUnauthorized, "অনুমোদিত প্রবেশ প্রয়োজন।")
		return
	}
	cookie, err := r.Cookie("pending_email_change")
	if err != nil {
		authError(w, r, http.StatusBadRequest, "ইমেইল পরিবর্তনের যাচাইকরণ সেশন পাওয়া যায়নি।")
		return
	}
	var input struct {
		Code string `json:"code"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "যাচাইকরণ কোড সঠিক নয়।")
		return
	}
	if !isJSON(r) {
		input.Code = r.FormValue("code")
	}
	code := strings.ToUpper(strings.TrimSpace(input.Code))
	if len(code) != 8 || !validVerificationCode(code) {
		authError(w, r, http.StatusBadRequest, "৮ অক্ষরের যাচাইকরণ কোড লিখুন।")
		return
	}
	now := time.Now()
	tx, err := h.mongo().Client().StartSession()
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "ইমেইল যাচাই শুরু করা যায়নি।")
		return
	}
	defer tx.EndSession(r.Context())
	var changedEmail string
	_, err = tx.WithTransaction(r.Context(), func(session mongo.SessionContext) (any, error) {
		var challenge struct {
			Email string `bson:"new_email_normalized"`
		}
		if err := h.mongo().Collection("email_change_challenges").FindOneAndUpdate(session, bson.M{
			"user_id": user.ID, "challenge_token_hash": TokenHash(cookie.Value),
			"verification_code_hash": TokenHash(code), "expires_at": bson.M{"$gt": now},
			"consumed_at": nil, "attempts": bson.M{"$lt": 5},
		}, bson.M{"$set": bson.M{"consumed_at": now}}, options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(&challenge); err != nil {
			return nil, err
		}
		result, err := h.mongo().Collection("users").UpdateOne(session, bson.M{"_id": user.ID, "status": "active", "email_normalized": user.EmailNormalized}, bson.M{
			"$set": bson.M{"email": challenge.Email, "email_normalized": challenge.Email, "email_verified": true, "updated_at": now},
		})
		if err != nil {
			return nil, err
		}
		if result.MatchedCount != 1 {
			return nil, mongo.ErrNoDocuments
		}
		changedEmail = challenge.Email
		return nil, nil
	})
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			_, attemptErr := h.mongo().Collection("email_change_challenges").UpdateOne(r.Context(), bson.M{
				"user_id": user.ID, "challenge_token_hash": TokenHash(cookie.Value),
				"expires_at": bson.M{"$gt": now}, "consumed_at": nil, "attempts": bson.M{"$lt": 5},
			}, bson.M{"$inc": bson.M{"attempts": 1}})
			if attemptErr != nil {
				slog.Error("email change attempt counter update failed", "error", attemptErr)
				authError(w, r, http.StatusServiceUnavailable, "ইমেইল যাচাই সম্পন্ন করা যায়নি।")
				return
			}
			authError(w, r, http.StatusBadRequest, "কোডটি ভুল, ব্যবহৃত অথবা মেয়াদোত্তীর্ণ।")
		} else if mongo.IsDuplicateKeyError(err) {
			authError(w, r, http.StatusConflict, "এই ইমেইল ঠিকানাটি ব্যবহার করা যাচ্ছে না।")
		} else {
			slog.Error("email change transaction failed", "error", err)
			authError(w, r, http.StatusServiceUnavailable, "ইমেইল ঠিকানা পরিবর্তন সম্পন্ন করা যায়নি।")
		}
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "pending_email_change", Value: "", Path: "/", HttpOnly: true, Secure: h.cfg.AppEnv == "production", SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0)})
	_, eventErr := h.mongo().Collection("email_verification_events").InsertOne(r.Context(), bson.M{
		"user_id": user.ID, "email_normalized": changedEmail, "event_type": "email_changed", "created_at": now, "success": true,
	})
	if eventErr != nil {
		slog.Error("email change event write failed", "error", eventErr)
	}
	h.recordEvent(r, &user.ID, "email_changed", true, nil)
	if err := h.email.SendEmailChanged(user.Email, changedEmail); err != nil && h.email.Configured() {
		slog.Error("email change notification delivery failed", "error", err)
	}
	if isJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"message": "নতুন ইমেইল ঠিকানা সফলভাবে যাচাই হয়েছে।"})
		return
	}
	http.Redirect(w, r, "/dashboard/profile?email_updated=1", http.StatusSeeOther)
}

func PendingEmailChange(r *http.Request) bool {
	cookie, err := r.Cookie("pending_email_change")
	return err == nil && cookie.Value != ""
}
