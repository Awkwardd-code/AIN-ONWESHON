package auth

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

var validPermission = regexp.MustCompile(`^[a-z][a-z0-9:_-]{1,63}$`)

func (h *Handler) AssignRoles(w http.ResponseWriter, r *http.Request) {
	actor, ok := AuthenticatedUser(r)
	if !ok || !hasRole(actor.Roles, "super_administrator") {
		http.Error(w, "এই কাজের অনুমতি নেই।", http.StatusForbidden)
		return
	}
	targetID, err := primitive.ObjectIDFromHex(chi.URLParam(r, "id"))
	if err != nil {
		authError(w, r, http.StatusBadRequest, "ব্যবহারকারীর পরিচিতি সঠিক নয়।")
		return
	}
	if targetID == actor.ID {
		authError(w, r, http.StatusConflict, "নিজের ভূমিকা পরিবর্তন করা যাবে না।")
		return
	}
	var input struct {
		Roles []string `json:"roles"`
	}
	if err := decodeInput(r, &input); err != nil || len(input.Roles) == 0 {
		authError(w, r, http.StatusBadRequest, "কমপক্ষে একটি বৈধ ভূমিকা নির্ধারণ করুন।")
		return
	}
	allowed := map[string]bool{"reader": true, "author": true, "reviewer": true, "editor": true, "administrator": true, "super_administrator": true}
	unique := make(map[string]bool, len(input.Roles))
	roles := make([]string, 0, len(input.Roles))
	for _, role := range input.Roles {
		role = strings.TrimSpace(role)
		if !allowed[role] {
			authError(w, r, http.StatusBadRequest, "নির্ধারিত ভূমিকার তালিকায় অজানা মান রয়েছে।")
			return
		}
		if !unique[role] {
			unique[role] = true
			roles = append(roles, role)
		}
	}
	result, err := h.mongo().Collection("users").UpdateOne(r.Context(), bson.M{"_id": targetID, "deleted_at": nil}, bson.M{"$set": bson.M{"roles": roles, "updated_at": time.Now()}})
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "ভূমিকা সংরক্ষণ করা যায়নি।")
		return
	}
	if result.MatchedCount == 0 {
		authError(w, r, http.StatusNotFound, "ব্যবহারকারী পাওয়া যায়নি।")
		return
	}
	h.recordEvent(r, &actor.ID, "user_roles_changed", true, map[string]any{"target_user_id": targetID.Hex(), "roles": roles})
	if isJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"user_id": targetID.Hex(), "roles": roles})
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *Handler) AssignPermissions(w http.ResponseWriter, r *http.Request) {
	actor, ok := AuthenticatedUser(r)
	if !ok || !hasRole(actor.Roles, "super_administrator") {
		http.Error(w, "এই কাজের অনুমতি নেই।", http.StatusForbidden)
		return
	}
	targetID, err := primitive.ObjectIDFromHex(chi.URLParam(r, "id"))
	if err != nil {
		authError(w, r, http.StatusBadRequest, "ব্যবহারকারীর পরিচিতি সঠিক নয়।")
		return
	}
	if targetID == actor.ID {
		authError(w, r, http.StatusConflict, "নিজের অনুমতি পরিবর্তন করা যাবে না।")
		return
	}
	var input struct {
		Permissions []string `json:"permissions"`
	}
	if err := decodeInput(r, &input); err != nil {
		authError(w, r, http.StatusBadRequest, "অনুমতির তথ্য সঠিক নয়।")
		return
	}
	unique := make(map[string]bool, len(input.Permissions))
	permissions := make([]string, 0, len(input.Permissions))
	for _, permission := range input.Permissions {
		permission = strings.TrimSpace(permission)
		if !validPermission.MatchString(permission) {
			authError(w, r, http.StatusBadRequest, "অনুমতির পরিচিতি সঠিক নয়।")
			return
		}
		if !unique[permission] {
			unique[permission] = true
			permissions = append(permissions, permission)
		}
	}
	result, err := h.mongo().Collection("users").UpdateOne(r.Context(), bson.M{"_id": targetID, "deleted_at": nil}, bson.M{"$set": bson.M{"permissions": permissions, "updated_at": time.Now()}})
	if err != nil {
		authError(w, r, http.StatusServiceUnavailable, "অনুমতি সংরক্ষণ করা যায়নি।")
		return
	}
	if result.MatchedCount == 0 {
		authError(w, r, http.StatusNotFound, "ব্যবহারকারী পাওয়া যায়নি।")
		return
	}
	h.recordEvent(r, &actor.ID, "user_permissions_changed", true, map[string]any{"target_user_id": targetID.Hex(), "permissions": permissions})
	if isJSON(r) {
		writeJSON(w, http.StatusOK, map[string]any{"user_id": targetID.Hex(), "permissions": permissions})
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}
