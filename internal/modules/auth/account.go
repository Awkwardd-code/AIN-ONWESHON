package auth

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type profileInput struct {
	FullName     string `json:"full_name"`
	ProfileImage string `json:"profile_image"`
	Phone        string `json:"phone"`
	Profession   string `json:"profession"`
	Institution  string `json:"institution"`
	Department   string `json:"department"`
	Biography    string `json:"biography"`
	Website      string `json:"website"`
	ORCID        string `json:"orcid"`
}

func (h *Handler) GetProfile(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "অনুমোদিত প্রবেশ প্রয়োজন।"})
		return
	}
	writeJSON(w, http.StatusOK, user)
}

func (h *Handler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		authError(w, r, http.StatusUnauthorized, "অনুমোদিত প্রবেশ প্রয়োজন।")
		return
	}
	var input profileInput
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "প্রোফাইলের তথ্য সঠিক নয়।")
		return
	}
	if !isJSON(r) {
		input = profileInput{
			FullName: r.FormValue("full_name"), ProfileImage: r.FormValue("profile_image"), Phone: r.FormValue("phone"),
			Profession: r.FormValue("profession"), Institution: r.FormValue("institution"), Department: r.FormValue("department"),
			Biography: r.FormValue("biography"), Website: r.FormValue("website"), ORCID: r.FormValue("orcid"),
		}
	}
	input.FullName = strings.TrimSpace(input.FullName)
	if input.FullName == "" || len([]rune(input.FullName)) > 120 || len(input.Phone) > 40 ||
		len(input.Profession) > 120 || len(input.Institution) > 180 || len(input.Department) > 120 ||
		len([]rune(input.Biography)) > 2000 {
		authError(w, r, http.StatusBadRequest, "নাম অথবা প্রোফাইলের কোনো তথ্য সীমা অতিক্রম করেছে।")
		return
	}
	if !validOptionalURL(input.ProfileImage) || !validOptionalURL(input.Website) || !validORCID(input.ORCID) {
		authError(w, r, http.StatusBadRequest, "ওয়েবসাইট, প্রোফাইল ছবির ঠিকানা অথবা ORCID সঠিক নয়।")
		return
	}
	now := time.Now()
	update := bson.M{"full_name": input.FullName, "profile_image": input.ProfileImage, "phone": input.Phone,
		"profession": input.Profession, "institution": input.Institution, "department": input.Department,
		"biography": input.Biography, "website": input.Website, "orcid": input.ORCID, "updated_at": now}
	if _, err := h.mongo().Collection("users").UpdateOne(r.Context(), bson.M{"_id": user.ID, "status": "active"}, bson.M{"$set": update}); err != nil {
		authError(w, r, http.StatusServiceUnavailable, "প্রোফাইল সংরক্ষণ করা যায়নি।")
		return
	}
	h.recordEvent(r, &user.ID, "profile_updated", true, nil)
	if isJSON(r) {
		var updated User
		if err := h.mongo().Collection("users").FindOne(r.Context(), bson.M{"_id": user.ID}).Decode(&updated); err != nil {
			http.Error(w, "প্রোফাইল সংরক্ষিত হয়েছে; হালনাগাদ তথ্য আনা যায়নি।", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, updated)
		return
	}
	http.Redirect(w, r, "/dashboard/profile?updated=1", http.StatusSeeOther)
}

func validOptionalURL(value string) bool {
	if value == "" {
		return true
	}
	parsed, err := url.ParseRequestURI(value)
	return err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Host != "" && parsed.User == nil
}

var orcidPattern = regexp.MustCompile(`^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$`)

func validORCID(value string) bool { return value == "" || orcidPattern.MatchString(value) }

func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		authError(w, r, http.StatusUnauthorized, "অনুমোদিত প্রবেশ প্রয়োজন।")
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "change-password", user.ID.Hex(), 15, 5, time.Hour)
	if err != nil {
		slog.Error("password change rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে পাসওয়ার্ড পরিবর্তন যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার পাসওয়ার্ড পরিবর্তনের চেষ্টা হয়েছে। পরে আবার চেষ্টা করুন।")
		return
	}
	var input struct {
		Current         string `json:"current_password"`
		Password        string `json:"password"`
		PasswordConfirm string `json:"password_confirm"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "পাসওয়ার্ডের তথ্য সঠিক নয়।")
		return
	}
	if !isJSON(r) {
		input.Current, input.Password, input.PasswordConfirm = r.FormValue("current_password"), r.FormValue("password"), r.FormValue("password_confirm")
	}
	if user.PasswordHash != "" && !CheckPassword(input.Current, user.PasswordHash) {
		h.recordEvent(r, &user.ID, "password_change_failed", false, nil)
		authError(w, r, http.StatusUnauthorized, "বর্তমান পাসওয়ার্ড সঠিক নয়।")
		return
	}
	if input.Password != input.PasswordConfirm {
		authError(w, r, http.StatusBadRequest, "নতুন পাসওয়ার্ড দুটি এক নয়।")
		return
	}
	if err := ValidatePassword(input.Password); err != nil {
		authError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	newHash, err := HashPassword(input.Password)
	if err != nil {
		authError(w, r, http.StatusInternalServerError, "নতুন পাসওয়ার্ড নিরাপদে তৈরি করা যায়নি।")
		return
	}
	cookie, err := r.Cookie(h.cfg.SessionCookieName)
	if err != nil {
		authError(w, r, http.StatusUnauthorized, "বর্তমান সেশন পাওয়া যায়নি।")
		return
	}
	currentHash := TokenHash(cookie.Value)
	now := time.Now()
	dbSession, err := h.mongo().Client().StartSession()
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "পাসওয়ার্ড পরিবর্তন শুরু করা যায়নি।")
		return
	}
	defer dbSession.EndSession(r.Context())
	_, err = dbSession.WithTransaction(r.Context(), func(tx mongo.SessionContext) (any, error) {
		result, err := h.mongo().Collection("users").UpdateOne(tx, bson.M{"_id": user.ID, "password_hash": user.PasswordHash, "status": "active"}, bson.M{
			"$set": bson.M{"password_hash": newHash, "password_changed_at": now, "updated_at": now},
		})
		if err != nil {
			return nil, err
		}
		if result.MatchedCount != 1 {
			return nil, mongo.ErrNoDocuments
		}
		_, err = h.mongo().Collection("sessions").UpdateMany(tx, bson.M{
			"user_id": user.ID, "token_hash": bson.M{"$ne": currentHash}, "revoked_at": nil,
		}, bson.M{"$set": bson.M{"revoked_at": now, "revoked_reason": "password_changed"}})
		return nil, err
	})
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			authError(w, r, http.StatusConflict, "অ্যাকাউন্টের পাসওয়ার্ড ইতিমধ্যে পরিবর্তিত হয়েছে। আবার প্রবেশ করুন।")
		} else {
			slog.Error("password change transaction failed", "error", err)
			authError(w, r, http.StatusServiceUnavailable, "পাসওয়ার্ড পরিবর্তন সম্পন্ন করা যায়নি।")
		}
		return
	}
	h.recordEvent(r, &user.ID, "password_changed", true, nil)
	if err := h.email.SendPasswordChanged(user.Email); err != nil && h.email.Configured() {
		slog.Error("password change notification delivery failed", "error", err)
	}
	if isJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"message": "পাসওয়ার্ড পরিবর্তিত হয়েছে।"})
		return
	}
	http.Redirect(w, r, "/dashboard/security?password_changed=1", http.StatusSeeOther)
}

type sessionView struct {
	ID              primitive.ObjectID `json:"id" bson:"_id"`
	DeviceName      string             `json:"device_name" bson:"device_name"`
	Browser         string             `json:"browser" bson:"browser"`
	OperatingSystem string             `json:"operating_system" bson:"operating_system"`
	IPAddress       string             `json:"ip_address" bson:"ip_address"`
	CreatedAt       time.Time          `json:"created_at" bson:"created_at"`
	LastActivityAt  time.Time          `json:"last_activity_at" bson:"last_activity_at"`
	ExpiresAt       time.Time          `json:"expires_at" bson:"expires_at"`
	Current         bool               `json:"current"`
}

func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "অনুমোদিত প্রবেশ প্রয়োজন।"})
		return
	}
	cookie, err := r.Cookie(h.cfg.SessionCookieName)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "সেশন পাওয়া যায়নি।"})
		return
	}
	current := TokenHash(cookie.Value)
	cursor, err := h.mongo().Collection("sessions").Find(r.Context(), bson.M{
		"user_id": user.ID, "revoked_at": nil, "expires_at": bson.M{"$gt": time.Now()},
	}, options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}).SetLimit(100))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "সক্রিয় সেশন আনা যায়নি।"})
		return
	}
	defer cursor.Close(r.Context())
	sessions := make([]sessionView, 0)
	for cursor.Next(r.Context()) {
		var item struct {
			ID              primitive.ObjectID `bson:"_id"`
			DeviceName      string             `bson:"device_name"`
			Browser         string             `bson:"browser"`
			OperatingSystem string             `bson:"operating_system"`
			IPAddress       string             `bson:"ip_address"`
			CreatedAt       time.Time          `bson:"created_at"`
			LastActivityAt  time.Time          `bson:"last_activity_at"`
			ExpiresAt       time.Time          `bson:"expires_at"`
			TokenHash       string             `bson:"token_hash"`
		}
		if err := cursor.Decode(&item); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "সেশন তথ্য পড়া যায়নি।"})
			return
		}
		if item.LastActivityAt.IsZero() {
			item.LastActivityAt = item.CreatedAt
		}
		sessions = append(sessions, sessionView{
			ID: item.ID, DeviceName: item.DeviceName, Browser: item.Browser, OperatingSystem: item.OperatingSystem,
			IPAddress: item.IPAddress, CreatedAt: item.CreatedAt, LastActivityAt: item.LastActivityAt,
			ExpiresAt: item.ExpiresAt, Current: item.TokenHash == current,
		})
	}
	if err := cursor.Err(); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "সেশন তথ্য পড়া যায়নি।"})
		return
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (h *Handler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		http.Error(w, "অনুমোদিত প্রবেশ প্রয়োজন।", http.StatusUnauthorized)
		return
	}
	id, err := primitive.ObjectIDFromHex(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "সেশন আইডি সঠিক নয়।", http.StatusBadRequest)
		return
	}
	result, err := h.mongo().Collection("sessions").UpdateOne(r.Context(), bson.M{
		"_id": id, "user_id": user.ID, "revoked_at": nil, "expires_at": bson.M{"$gt": time.Now()},
	}, bson.M{"$set": bson.M{"revoked_at": time.Now(), "revoked_reason": "user_revoked"}})
	if err != nil {
		http.Error(w, "সেশন বাতিল করা যায়নি।", http.StatusServiceUnavailable)
		return
	}
	if result.MatchedCount == 0 {
		http.Error(w, "সেশনটি পাওয়া যায়নি অথবা ইতিমধ্যে বাতিল হয়েছে।", http.StatusNotFound)
		return
	}
	h.recordEvent(r, &user.ID, "session_revoked", true, nil)
	if isJSON(r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/dashboard/security", http.StatusSeeOther)
}

func (h *Handler) RevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		authError(w, r, http.StatusUnauthorized, "অনুমোদিত প্রবেশ প্রয়োজন।")
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "revoke-sessions", user.ID.Hex(), 30, 10, time.Hour)
	if err != nil {
		slog.Error("session revocation rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে সেশন বাতিল যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার সেশন বাতিলের চেষ্টা হয়েছে।")
		return
	}
	cookie, err := r.Cookie(h.cfg.SessionCookieName)
	if err != nil {
		authError(w, r, http.StatusUnauthorized, "বর্তমান সেশন পাওয়া যায়নি।")
		return
	}
	result, err := h.mongo().Collection("sessions").UpdateMany(r.Context(), bson.M{
		"user_id": user.ID, "token_hash": bson.M{"$ne": TokenHash(cookie.Value)}, "revoked_at": nil,
	}, bson.M{"$set": bson.M{"revoked_at": time.Now(), "revoked_reason": "user_revoked_others"}})
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "অন্যান্য সেশন বাতিল করা যায়নি।")
		return
	}
	h.recordEvent(r, &user.ID, "other_sessions_revoked", true, map[string]any{"revoked_count": result.ModifiedCount})
	if isJSON(r) {
		writeJSON(w, http.StatusOK, map[string]int64{"revoked_count": result.ModifiedCount})
		return
	}
	http.Redirect(w, r, "/dashboard/security?sessions_revoked=1", http.StatusSeeOther)
}

func (h *Handler) GoogleConnection(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "অনুমোদিত প্রবেশ প্রয়োজন।"})
		return
	}
	result := map[string]any{"connected": false}
	if user.Google != nil && user.Google.Subject != "" {
		result["connected"] = true
		result["email"] = user.Google.Email
		result["connected_at"] = user.Google.ConnectedAt
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) DisconnectGoogle(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		authError(w, r, http.StatusUnauthorized, "অনুমোদিত প্রবেশ প্রয়োজন।")
		return
	}
	allowed, err := h.allowRequest(r.Context(), r, "disconnect-google", user.ID.Hex(), 10, 5, time.Hour)
	if err != nil {
		slog.Error("Google disconnect rate limit lookup failed", "error", err)
		authError(w, r, http.StatusServiceUnavailable, "নিরাপদে Google সংযোগ যাচাই করা যাচ্ছে না।")
		return
	}
	if !allowed {
		authError(w, r, http.StatusTooManyRequests, "অনেকবার সংযোগ বিচ্ছিন্ন করার চেষ্টা হয়েছে।")
		return
	}
	if user.Google == nil || user.Google.Subject == "" {
		authError(w, r, http.StatusNotFound, "কোনো Google অ্যাকাউন্ট সংযুক্ত নেই।")
		return
	}
	if user.PasswordHash == "" {
		authError(w, r, http.StatusConflict, "এটিই আপনার একমাত্র প্রবেশ পদ্ধতি। আগে পাসওয়ার্ড নির্ধারণ করুন।")
		return
	}
	result, err := h.mongo().Collection("users").UpdateOne(r.Context(), bson.M{"_id": user.ID, "google.subject": user.Google.Subject}, bson.M{"$unset": bson.M{"google": ""}, "$set": bson.M{"updated_at": time.Now()}})
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "Google সংযোগ বিচ্ছিন্ন করা যায়নি।")
		return
	}
	if result.MatchedCount == 0 {
		authError(w, r, http.StatusConflict, "Google সংযোগের অবস্থা বদলে গেছে। পৃষ্ঠা রিফ্রেশ করুন।")
		return
	}
	h.recordEvent(r, &user.ID, "google_account_unlinked", true, nil)
	if isJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"message": "Google অ্যাকাউন্ট সংযোগ বিচ্ছিন্ন হয়েছে।"})
		return
	}
	http.Redirect(w, r, "/dashboard/security?google=disconnected", http.StatusSeeOther)
}

func (h *Handler) SecurityActivity(w http.ResponseWriter, r *http.Request) {
	user, ok := AuthenticatedUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "অনুমোদিত প্রবেশ প্রয়োজন।"})
		return
	}
	cursor, err := h.mongo().Collection("authentication_events").Find(r.Context(), bson.M{"user_id": user.ID},
		options.Find().SetSort(bson.D{{Key: "created_at", Value: -1}}).SetLimit(50).SetProjection(bson.M{
			"event_type": 1, "created_at": 1, "ip_address": 1, "user_agent": 1, "success": 1,
		}))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "নিরাপত্তা কার্যক্রম আনা যায়নি।"})
		return
	}
	defer cursor.Close(r.Context())
	var events []bson.M
	if err := cursor.All(r.Context(), &events); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "নিরাপত্তা কার্যক্রম পড়া যায়নি।"})
		return
	}
	if events == nil {
		events = []bson.M{}
	}
	writeJSON(w, http.StatusOK, events)
}
