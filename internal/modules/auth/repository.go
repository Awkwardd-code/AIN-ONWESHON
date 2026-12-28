package auth

import (
	"context"
	"net"
	"strings"
	"time"

	"ain-onweshon/internal/database"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

type User struct {
	ID                primitive.ObjectID `bson:"_id,omitempty" json:"id"`
	FullName          string             `bson:"full_name" json:"full_name"`
	Email             string             `bson:"email" json:"email"`
	EmailNormalized   string             `bson:"email_normalized" json:"-"`
	PasswordHash      string             `bson:"password_hash" json:"-"`
	EmailVerified     bool               `bson:"email_verified" json:"email_verified"`
	Status            string             `bson:"status" json:"status"`
	Roles             []string           `bson:"roles" json:"roles"`
	Permissions       []string           `bson:"permissions,omitempty" json:"permissions,omitempty"`
	ProfileImage      string             `bson:"profile_image,omitempty" json:"profile_image,omitempty"`
	Phone             string             `bson:"phone,omitempty" json:"phone,omitempty"`
	Profession        string             `bson:"profession,omitempty" json:"profession,omitempty"`
	Institution       string             `bson:"institution,omitempty" json:"institution,omitempty"`
	Department        string             `bson:"department,omitempty" json:"department,omitempty"`
	Biography         string             `bson:"biography,omitempty" json:"biography,omitempty"`
	Website           string             `bson:"website,omitempty" json:"website,omitempty"`
	ORCID             string             `bson:"orcid,omitempty" json:"orcid,omitempty"`
	Google            *GoogleIdentity    `bson:"google,omitempty" json:"-"`
	CreatedAt         time.Time          `bson:"created_at" json:"created_at"`
	UpdatedAt         time.Time          `bson:"updated_at" json:"updated_at"`
	LastLoginAt       *time.Time         `bson:"last_login_at,omitempty" json:"last_login_at,omitempty"`
	PasswordChangedAt *time.Time         `bson:"password_changed_at,omitempty" json:"password_changed_at,omitempty"`
	DeletedAt         *time.Time         `bson:"deleted_at,omitempty" json:"-"`
}

type GoogleIdentity struct {
	Subject     string    `bson:"subject" json:"subject,omitempty"`
	Email       string    `bson:"email" json:"email,omitempty"`
	ConnectedAt time.Time `bson:"connected_at" json:"connected_at,omitempty"`
}

type Repository struct{ db *mongo.Database }

func NewRepository(m *database.Mongo) *Repository {
	if m == nil {
		return &Repository{}
	}
	return &Repository{db: m.DB}
}

func (r *Repository) Available() bool { return r.db != nil }

func (r *Repository) FindUserByEmail(ctx context.Context, email string) (User, error) {
	var user User
	err := r.db.Collection("users").FindOne(ctx, bson.M{"email_normalized": email}).Decode(&user)
	return user, err
}

func (r *Repository) CreateUser(ctx context.Context, user User) (User, error) {
	user.ID = primitive.NewObjectID()
	user.CreatedAt = time.Now()
	user.UpdatedAt = user.CreatedAt
	_, err := r.db.Collection("users").InsertOne(ctx, user)
	return user, err
}

func (r *Repository) CreateSession(ctx context.Context, userID primitive.ObjectID, tokenHash string, duration time.Duration, ua, ip string) error {
	now := time.Now()
	_, err := r.db.Collection("sessions").InsertOne(ctx, bson.M{
		"user_id": userID, "token_hash": tokenHash, "device_name": deviceName(ua),
		"browser": browserName(ua), "operating_system": operatingSystem(ua),
		"user_agent": ua, "ip_address": clientIP(ip), "created_at": now, "last_activity_at": now,
		"expires_at": now.Add(duration), "revoked_at": nil,
	})
	return err
}

func (r *Repository) RevokeSessions(ctx context.Context, userID primitive.ObjectID) error {
	_, err := r.db.Collection("sessions").UpdateMany(ctx, bson.M{"user_id": userID, "revoked_at": nil}, bson.M{"$set": bson.M{"revoked_at": time.Now(), "revoked_reason": "logout_all"}})
	return err
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

func deviceName(ua string) string {
	switch {
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "Android"):
		return "মোবাইল ডিভাইস"
	case strings.Contains(ua, "iPad"):
		return "ট্যাবলেট"
	case ua == "":
		return "অজানা ডিভাইস"
	default:
		return "কম্পিউটার"
	}
}

func browserName(ua string) string {
	switch {
	case strings.Contains(ua, "Edg/"):
		return "Microsoft Edge"
	case strings.Contains(ua, "Firefox/"):
		return "Mozilla Firefox"
	case strings.Contains(ua, "Chrome/"):
		return "Google Chrome"
	case strings.Contains(ua, "Safari/"):
		return "Safari"
	default:
		return "অজানা ব্রাউজার"
	}
}

func operatingSystem(ua string) string {
	switch {
	case strings.Contains(ua, "Windows"):
		return "Windows"
	case strings.Contains(ua, "Mac OS"):
		return "macOS"
	case strings.Contains(ua, "Android"):
		return "Android"
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		return "iOS"
	case strings.Contains(ua, "Linux"):
		return "Linux"
	default:
		return "অজানা অপারেটিং সিস্টেম"
	}
}
