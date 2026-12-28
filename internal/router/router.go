package router

import (
	"encoding/json"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"

	"ain-onweshon/internal/config"
	"ain-onweshon/internal/database"
	"ain-onweshon/internal/modules/articles"
	"ain-onweshon/internal/modules/auth"
	"ain-onweshon/internal/publicdata"
	"github.com/go-chi/chi/v5"
)

type pageData struct {
	Title, Description, TemplateName, Active, Query, QueryType, Slug string
	TopicName                                                        string
	FullName                                                         string
	Email, Phone, Profession, Institution, Department                string
	Biography, Website, ORCID, ProfileImage, GoogleEmail             string
	CSRFToken, ResetToken, ReturnTo                                  string
	GoogleConnected                                                  bool
	EmailChangePending                                               bool
	Roles                                                            []string
	Articles                                                         []publicdata.Article
	Authors                                                          []publicdata.Author
	Research                                                         []publicdata.ResearchPaper
	Topics                                                           []publicdata.Topic
	Discussions                                                      []publicdata.Discussion
}

func renderAuth(w http.ResponseWriter, templates *template.Template, name string, data pageData, err error) {
	if err != nil {
		http.Error(w, "পাতা রেন্ডার করা যায়নি", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	templateName := "base"
	switch data.TemplateName {
	case "login", "register", "verify-email", "forgot-password", "reset-password", "reset-password-invalid", "email-verification":
		templateName = "auth-base"
	}
	if execErr := templates.ExecuteTemplate(w, templateName, data); execErr != nil {
		slog.Error("auth template render failed", "template", templateName, "error", execErr)
		http.Error(w, "পাতা রেন্ডার করা যায়নি", 500)
	}
}

func New(cfg config.Config, mongo *database.Mongo) (http.Handler, error) {
	templates, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	r := chi.NewRouter()
	r.Use(requestID, securityHeaders)
	r.Use(auth.CSRFMiddleware(cfg))
	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.Dir("web/static"))))
	authHandler := auth.NewHandler(cfg, mongo)
	articleHandler := articles.NewHandler(articles.NewRepository(mongo))

	r.Get("/login", func(w http.ResponseWriter, r *http.Request) {
		if authHandler.RedirectIfAuthenticated(w, r) {
			return
		}
		renderAuth(w, templates, "login", pageData{Title: "আইন অন্বেশনে স্বাগতম", TemplateName: "login", CSRFToken: auth.CSRFToken(r), ReturnTo: r.URL.Query().Get("return_to")}, nil)
	})
	r.Post("/login", authHandler.Login)
	r.Get("/register", func(w http.ResponseWriter, r *http.Request) {
		if authHandler.RedirectIfAuthenticated(w, r) {
			return
		}
		renderAuth(w, templates, "auth", pageData{Title: "আইন অন্বেশনে যুক্ত হোন", TemplateName: "register", CSRFToken: auth.CSRFToken(r)}, nil)
	})
	r.Post("/register", authHandler.Register)
	r.Get("/verify-email", func(w http.ResponseWriter, r *http.Request) {
		renderAuth(w, templates, "auth", pageData{Title: "আপনার ইমেইল যাচাই করুন", TemplateName: "verify-email", CSRFToken: auth.CSRFToken(r)}, nil)
	})
	r.Post("/verify-email", authHandler.VerifyEmail)
	r.Post("/verify-email/resend", authHandler.ResendVerification)
	r.Post("/logout", authHandler.Logout)
	r.With(authHandler.RequireAuthentication).Post("/logout-all", authHandler.LogoutAll)
	r.With(authHandler.RequireAnyRole([]string{"author", "editor", "administrator"})).Post("/api/v1/articles", articleHandler.Create)
	r.With(authHandler.RequireAnyRole([]string{"author", "editor", "administrator"})).Patch("/api/v1/articles/{id}/autosave", articleHandler.Autosave)
	r.Get("/forgot-password", func(w http.ResponseWriter, r *http.Request) {
		renderAuth(w, templates, "auth", pageData{Title: "পাসওয়ার্ড পুনরুদ্ধার", TemplateName: "forgot-password", CSRFToken: auth.CSRFToken(r)}, nil)
	})
	r.Post("/forgot-password", authHandler.ForgotPassword)
	r.Get("/reset-password", func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		templateName, title := "reset-password", "নতুন পাসওয়ার্ড তৈরি করুন"
		valid, err := authHandler.ResetTokenValid(r.Context(), token)
		if err != nil {
			slog.Error("password reset token lookup failed", "error", err)
			http.Error(w, "রিসেট লিংক যাচাই করা যাচ্ছে না।", http.StatusServiceUnavailable)
			return
		}
		if !valid {
			templateName, title = "reset-password-invalid", "রিসেট লিংকটি কার্যকর নয়"
		}
		renderAuth(w, templates, "auth", pageData{Title: title, TemplateName: templateName, ResetToken: token, CSRFToken: auth.CSRFToken(r)}, nil)
	})
	r.Post("/reset-password", authHandler.ResetPassword)
	r.Get("/auth/google", authHandler.GoogleLogin)
	r.Get("/auth/google/callback", authHandler.GoogleCallback)

	r.Get("/api/v1/csrf", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": auth.CSRFToken(r)})
	})
	r.Post("/api/v1/auth/register", authHandler.Register)
	r.Post("/api/v1/auth/verify-email", authHandler.VerifyEmail)
	r.Post("/api/v1/auth/resend-verification", authHandler.ResendVerification)
	r.Post("/api/v1/auth/login", authHandler.Login)
	r.Post("/api/v1/auth/logout", authHandler.Logout)
	r.With(authHandler.RequireAuthentication).Post("/api/v1/auth/logout-all", authHandler.LogoutAll)
	r.Post("/api/v1/auth/forgot-password", authHandler.ForgotPassword)
	r.Post("/api/v1/auth/reset-password", authHandler.ResetPassword)
	r.With(authHandler.RequireAuthentication).Get("/api/v1/account/profile", authHandler.GetProfile)
	r.With(authHandler.RequireAuthentication).Put("/api/v1/account/profile", authHandler.UpdateProfile)
	r.With(authHandler.RequireAuthentication).Post("/api/v1/account/email/change", authHandler.ChangeEmail)
	r.With(authHandler.RequireAuthentication).Post("/api/v1/account/email/verify", authHandler.VerifyEmailChange)
	r.With(authHandler.RequireAuthentication).Post("/api/v1/account/change-password", authHandler.ChangePassword)
	r.With(authHandler.RequireAuthentication).Get("/api/v1/account/sessions", authHandler.ListSessions)
	r.With(authHandler.RequireAuthentication).Delete("/api/v1/account/sessions/{id}", authHandler.RevokeSession)
	r.With(authHandler.RequireAuthentication).Post("/api/v1/account/sessions/revoke-others", authHandler.RevokeOtherSessions)
	r.With(authHandler.RequireAuthentication).Get("/api/v1/account/google", authHandler.GoogleConnection)
	r.With(authHandler.RequireAuthentication).Post("/api/v1/account/google/connect", authHandler.GoogleConnect)
	r.With(authHandler.RequireAuthentication).Delete("/api/v1/account/google/disconnect", authHandler.DisconnectGoogle)
	r.With(authHandler.RequireAuthentication).Get("/api/v1/account/security/activity", authHandler.SecurityActivity)
	r.With(authHandler.RequireRole("super_administrator")).Post("/api/v1/admin/users/{id}/roles", authHandler.AssignRoles)
	r.With(authHandler.RequireRole("super_administrator")).Post("/api/v1/admin/users/{id}/permissions", authHandler.AssignPermissions)

	r.Get("/dashboard", authHandler.RequireAuthentication(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.AuthenticatedUser(r)
		renderAuth(w, templates, "auth", pageData{Title: "ড্যাশবোর্ড", TemplateName: "dashboard", FullName: user.FullName, Roles: user.Roles, CSRFToken: auth.CSRFToken(r)}, nil)
	})).ServeHTTP)
	r.With(authHandler.RequireAuthentication).Get("/dashboard/profile", func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.AuthenticatedUser(r)
		renderAuth(w, templates, "profile", pageData{Title: "আমার প্রোফাইল", TemplateName: "profile-page", FullName: user.FullName, Email: user.Email,
			Phone: user.Phone, Profession: user.Profession, Institution: user.Institution, Department: user.Department, Biography: user.Biography,
			Website: user.Website, ORCID: user.ORCID, ProfileImage: user.ProfileImage, Roles: user.Roles, CSRFToken: auth.CSRFToken(r),
			EmailChangePending: auth.PendingEmailChange(r)}, nil)
	})
	r.With(authHandler.RequireAuthentication).Post("/dashboard/profile", authHandler.UpdateProfile)
	r.With(authHandler.RequireAuthentication).Post("/dashboard/email/change", authHandler.ChangeEmail)
	r.With(authHandler.RequireAuthentication).Post("/dashboard/email/verify", authHandler.VerifyEmailChange)
	r.With(authHandler.RequireAuthentication).Get("/dashboard/security", func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.AuthenticatedUser(r)
		data := pageData{Title: "অ্যাকাউন্ট নিরাপত্তা", TemplateName: "security-page", FullName: user.FullName, Email: user.Email,
			CSRFToken: auth.CSRFToken(r), GoogleConnected: user.Google != nil && user.Google.Subject != ""}
		if user.PasswordChangedAt != nil {
			data.Query = user.PasswordChangedAt.Format("02-01-2006")
		}
		if user.Google != nil {
			data.GoogleEmail = user.Google.Email
		}
		renderAuth(w, templates, "security", data, nil)
	})
	r.With(authHandler.RequireAuthentication).Get("/dashboard/sessions", func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.AuthenticatedUser(r)
		renderAuth(w, templates, "sessions", pageData{Title: "সক্রিয় সেশন", TemplateName: "sessions-page", FullName: user.FullName, CSRFToken: auth.CSRFToken(r)}, nil)
	})
	r.With(authHandler.RequireAuthentication).Post("/dashboard/change-password", authHandler.ChangePassword)
	r.With(authHandler.RequireAuthentication).Post("/dashboard/logout-all", authHandler.LogoutAll)
	r.With(authHandler.RequireAuthentication).Post("/dashboard/logout-others", authHandler.RevokeOtherSessions)
	r.With(authHandler.RequireAuthentication).Get("/dashboard/security/google/connect", authHandler.GoogleConnect)
	r.With(authHandler.RequireAuthentication).Post("/dashboard/security/google/disconnect", authHandler.DisconnectGoogle)
	protectedPages := map[string]string{"/dashboard/settings": "অ্যাকাউন্ট সেটিংস", "/dashboard/author-application": "লেখক হওয়ার আবেদন"}
	for route, title := range protectedPages {
		route, title := route, title
		r.With(authHandler.RequireAuthentication).Get(route, func(w http.ResponseWriter, r *http.Request) {
			renderAuth(w, templates, "auth", pageData{Title: title, TemplateName: "protected-foundation", CSRFToken: auth.CSRFToken(r)}, nil)
		})
	}
	r.With(authHandler.RequireAuthentication).Get("/dashboard/articles", func(w http.ResponseWriter, r *http.Request) {
		renderAuth(w, templates, "auth", pageData{Title: "আমার প্রবন্ধ", TemplateName: "article-list"}, nil)
	})
	r.With(authHandler.RequireAnyRole([]string{"author", "editor", "administrator"})).Get("/dashboard/articles/new", func(w http.ResponseWriter, r *http.Request) {
		renderAuth(w, templates, "auth", pageData{Title: "নতুন প্রবন্ধ", TemplateName: "article-editor", CSRFToken: auth.CSRFToken(r)}, nil)
	})

	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "আইন অন্বেশন", Description: "আইন, জ্ঞান, গবেষণা ও মুক্তচিন্তার অন্বেষণ", TemplateName: "home", Active: "হোম", Articles: publicdata.Articles(), Topics: publicdata.Topics(), Authors: publicdata.Authors()})
	})
	r.Get("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("User-agent: *\nAllow: /\nSitemap: /sitemap.xml\n"))
	})
	r.Get("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>/</loc></url><url><loc>/articles</loc></url><url><loc>/research</loc></url></urlset>`))
	})

	r.Get("/articles", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "প্রবন্ধ ও বিশ্লেষণ", Description: "আইন, সমাজ, রাষ্ট্র, প্রযুক্তি এবং মানবাধিকারের প্রকাশিত প্রবন্ধ।", TemplateName: "articles", Active: "প্রবন্ধ", Articles: publicdata.Articles(), Authors: publicdata.Authors(), Topics: publicdata.Topics()})
	})
	r.Get("/articles/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := chi.URLParam(r, "slug")
		render(w, templates, pageData{Title: "প্রবন্ধ — আইন অন্বেশন", Description: "প্রদর্শনী প্রবন্ধ পাঠ পৃষ্ঠা", TemplateName: "article-detail", Active: "প্রবন্ধ", Slug: slug, Articles: publicdata.Articles()})
	})
	r.Get("/research", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "গবেষণা ও একাডেমিক প্রকাশনা", Description: "আইন ও সমাজ বিষয়ক একাডেমিক প্রকাশনা", TemplateName: "research", Active: "গবেষণা", Research: publicdata.Research()})
	})
	r.Get("/research/{slug}", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "গবেষণাপত্র — আইন অন্বেশন", TemplateName: "research-detail", Active: "গবেষণা", Slug: chi.URLParam(r, "slug"), Research: publicdata.Research()})
	})
	r.Get("/authors", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "আমাদের লেখক ও গবেষক", TemplateName: "authors", Active: "লেখক", Authors: publicdata.Authors()})
	})
	r.Get("/authors/{username}", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "লেখক পরিচিতি", TemplateName: "author-profile", Active: "লেখক", Slug: chi.URLParam(r, "username"), Authors: publicdata.Authors(), Articles: publicdata.Articles()})
	})
	r.Get("/topics", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "বিষয়সমূহ", TemplateName: "topics", Active: "বিষয়সমূহ", Topics: publicdata.Topics()})
	})
	r.Get("/topics/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := chi.URLParam(r, "slug")
		topicName := "বিষয়ভিত্তিক প্রকাশনা"
		for _, topic := range publicdata.Topics() {
			if topic.Slug == slug {
				topicName = topic.Name
				break
			}
		}
		render(w, templates, pageData{Title: topicName + " — আইন অন্বেশন", TemplateName: "topic-detail", Active: "বিষয়সমূহ", Slug: slug, TopicName: topicName, Topics: publicdata.Topics(), Articles: publicdata.Articles(), Research: publicdata.Research()})
	})
	r.Get("/community", func(w http.ResponseWriter, r *http.Request) {
		render(w, templates, pageData{Title: "পাঠকসমাজ", TemplateName: "community", Active: "পাঠকসমাজ", Discussions: publicdata.Discussions()})
	})
	r.Get("/search", func(w http.ResponseWriter, r *http.Request) {
		query := strings.TrimSpace(r.URL.Query().Get("q"))
		queryType := r.URL.Query().Get("type")
		render(w, templates, pageData{Title: "অনুসন্ধান", TemplateName: "search", Active: "", Query: query, QueryType: queryType, Articles: publicdata.Articles(), Authors: publicdata.Authors(), Topics: publicdata.Topics(), Research: publicdata.Research()})
	})

	pages := map[string]struct{ title, template string }{
		"/about": {"আমাদের পরিচয়", "about"}, "/contact": {"যোগাযোগ", "contact"}, "/faq": {"প্রশ্নোত্তর", "faq"},
		"/guidelines": {"লেখা জমা দেওয়ার নির্দেশিকা", "guidelines"}, "/editorial-policy": {"সম্পাদকীয় নীতিমালা", "editorial-policy"},
		"/privacy-policy": {"গোপনীয়তা নীতি", "privacy-policy"}, "/terms": {"ব্যবহারের শর্তাবলি", "terms"}, "/security": {"নিরাপত্তা", "security"},
	}
	for route, page := range pages {
		route, page := route, page
		r.Get(route, func(w http.ResponseWriter, r *http.Request) {
			render(w, templates, pageData{Title: page.title, TemplateName: page.template, Active: page.title})
		})
	}
	for route, role := range map[string]string{"/author": "author", "/editor": "editor", "/reviewer": "reviewer", "/admin": "administrator"} {
		route, role := route, role
		r.With(authHandler.RequireRole(role)).Get(route, func(w http.ResponseWriter, r *http.Request) {
			render(w, templates, pageData{Title: "এই বিভাগ পরবর্তী ধাপে প্রস্তুত হবে", TemplateName: "generic", Active: ""})
		})
	}
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		render(w, templates, pageData{Title: "পৃষ্ঠা খুঁজে পাওয়া যায়নি", TemplateName: "notfound", Active: ""})
	})
	return r, nil
}

func loadTemplates() (*template.Template, error) {
	files := []string{}
	err := filepath.WalkDir("web/templates", func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && filepath.Ext(path) == ".html" {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return template.New("").Option("missingkey=zero").ParseFiles(files...)
}

func render(w http.ResponseWriter, templates *template.Template, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := templates.ExecuteTemplate(w, "base", data); err != nil {
		slog.Error("template render failed", "error", err)
		http.Error(w, "পাতা রেন্ডার করা যায়নি", http.StatusInternalServerError)
	}
}

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", strings.ReplaceAll(r.URL.Path, "/", "-"))
		next.ServeHTTP(w, r)
	})
}
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}
