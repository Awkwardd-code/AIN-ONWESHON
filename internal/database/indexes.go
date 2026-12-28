package database

import (
	"context"
	"fmt"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// EnsureIndexes creates indexes for core publishing entities when MongoDB is available.
func (m *Mongo) EnsureIndexes(ctx context.Context) error {
	_, err := m.DB.Collection("users").UpdateMany(ctx, bson.M{
		"email": bson.M{"$type": "string", "$ne": ""},
		"$or": bson.A{
			bson.M{"email_normalized": bson.M{"$exists": false}},
			bson.M{"email_normalized": nil},
			bson.M{"email_normalized": ""},
		},
	}, mongo.Pipeline{bson.D{{Key: "$set", Value: bson.M{
		"email_normalized": bson.M{"$toLower": bson.M{"$trim": bson.M{"input": "$email"}}},
	}}}})
	if err != nil {
		return fmt.Errorf("normalize existing account emails: %w", err)
	}

	indexes := map[string][]mongo.IndexModel{
		"users": {{Keys: bson.D{{Key: "email_normalized", Value: 1}}, Options: options.Index().SetUnique(true).SetPartialFilterExpression(
			bson.M{"email_normalized": bson.M{"$type": "string", "$gt": ""}})},
			{Keys: bson.D{{Key: "username", Value: 1}}, Options: options.Index().SetUnique(true).SetSparse(true)},
			{Keys: bson.D{{Key: "google.subject", Value: 1}}, Options: options.Index().SetUnique(true).SetPartialFilterExpression(bson.M{"google.subject": bson.M{"$type": "string"}})}},
		"sessions": {{Keys: bson.D{{Key: "token_hash", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "expires_at", Value: -1}}},
			{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"registration_challenges": {{Keys: bson.D{{Key: "email_normalized", Value: 1}, {Key: "created_at", Value: -1}}},
			{Keys: bson.D{{Key: "cleanup_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"email_change_challenges": {{Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "created_at", Value: -1}}},
			{Keys: bson.D{{Key: "challenge_token_hash", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"password_reset_tokens": {{Keys: bson.D{{Key: "user_id", Value: 1}}},
			{Keys: bson.D{{Key: "token_hash", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"oauth_states": {{Keys: bson.D{{Key: "state_hash", Value: 1}}, Options: options.Index().SetUnique(true)},
			{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"auth_rate_limits": {{Keys: bson.D{{Key: "expires_at", Value: 1}}, Options: options.Index().SetExpireAfterSeconds(0)}},
		"authentication_events": {{Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "created_at", Value: -1}}},
			{Keys: bson.D{{Key: "event_type", Value: 1}, {Key: "created_at", Value: -1}}},
			{Keys: bson.D{{Key: "ip_address", Value: 1}, {Key: "created_at", Value: -1}}}},
		"email_verification_events": {{Keys: bson.D{{Key: "email_normalized", Value: 1}, {Key: "created_at", Value: -1}}}},
		"account_security_events":   {{Keys: bson.D{{Key: "user_id", Value: 1}, {Key: "created_at", Value: -1}}}},
		"audit_logs":                {{Keys: bson.D{{Key: "created_at", Value: -1}}}},
		"articles": {{Keys: bson.D{{Key: "slug", Value: 1}}, Options: options.Index().SetUnique(true).SetSparse(true)},
			{Keys: bson.D{{Key: "author_id", Value: 1}, {Key: "updated_at", Value: -1}}},
			{Keys: bson.D{{Key: "status", Value: 1}, {Key: "published_at", Value: -1}}},
			{Keys: bson.D{{Key: "published_at", Value: -1}}}, {Keys: bson.D{{Key: "category_id", Value: 1}}}},
		"article_versions": {{Keys: bson.D{{Key: "article_id", Value: 1}, {Key: "version_number", Value: 1}}, Options: options.Index().SetUnique(true)}},
		"research_papers":  {{Keys: bson.D{{Key: "slug", Value: 1}}, Options: options.Index().SetUnique(true)}},
		"categories":       {{Keys: bson.D{{Key: "slug", Value: 1}}, Options: options.Index().SetUnique(true)}},
		"tags":             {{Keys: bson.D{{Key: "slug", Value: 1}}, Options: options.Index().SetUnique(true)}},
	}
	for collection, models := range indexes {
		if _, err := m.DB.Collection(collection).Indexes().CreateMany(ctx, models); err != nil {
			return err
		}
	}
	return nil
}
