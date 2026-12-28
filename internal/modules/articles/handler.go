package articles

import (
	"encoding/json"
	"net/http"

	"ain-onweshon/internal/modules/auth"
	"github.com/go-chi/chi/v5"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

type Handler struct{ repo *Repository }

func NewHandler(repo *Repository) *Handler { return &Handler{repo: repo} }

func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	if h.repo == nil || !h.repo.Available() {
		http.Error(w, "ডেটাবেস উপলব্ধ নয়", 503)
		return
	}
	user, ok := auth.AuthenticatedUser(r)
	if !ok {
		http.Error(w, "অনুমোদন প্রয়োজন", 401)
		return
	}
	var input struct {
		Title, Subtitle, Excerpt, ContentType, ContentHTML string
		ContentJSON                                        interface{} `json:"contentJson"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "অবৈধ তথ্য", 400)
		return
	}
	if input.Title == "" {
		http.Error(w, "শিরোনাম প্রয়োজন", 400)
		return
	}
	input.ContentHTML = sanitizeHTML(input.ContentHTML)
	article := Article{Title: input.Title, Subtitle: input.Subtitle, Excerpt: input.Excerpt, ContentType: input.ContentType, ContentJSON: input.ContentJSON, ContentHTML: input.ContentHTML, AuthorID: user.ID, Status: "draft"}
	article, err := h.repo.Create(r.Context(), article)
	if err != nil {
		http.Error(w, "খসড়া তৈরি করা যায়নি", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(article)
}

func (h *Handler) Autosave(w http.ResponseWriter, r *http.Request) {
	if h.repo == nil || !h.repo.Available() {
		http.Error(w, "ডেটাবেস উপলব্ধ নয়", 503)
		return
	}
	user, ok := auth.AuthenticatedUser(r)
	if !ok {
		http.Error(w, "অনুমোদন প্রয়োজন", 401)
		return
	}
	idText := chi.URLParam(r, "id")
	id, err := primitive.ObjectIDFromHex(idText)
	if err != nil {
		http.Error(w, "অবৈধ প্রবন্ধ আইডি", 400)
		return
	}
	var input struct {
		Expected                                           int `json:"expected"`
		Title, Subtitle, Excerpt, ContentType, ContentHTML string
		ContentJSON                                        interface{} `json:"contentJson"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, "অবৈধ তথ্য", 400)
		return
	}
	input.ContentHTML = sanitizeHTML(input.ContentHTML)
	if err := h.repo.Autosave(r.Context(), id, user.ID, input.Expected, input.Title, input.Subtitle, input.Excerpt, input.ContentType, input.ContentJSON, input.ContentHTML); err != nil {
		http.Error(w, "সংরক্ষণ সংঘাত বা অনুমতি সমস্যা", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": input.Expected + 1})
}
