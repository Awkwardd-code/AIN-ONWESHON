package articles

import (
	"context"
	"time"

	"ain-onweshon/internal/database"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

type Repository struct{ db *mongo.Database }

func NewRepository(db *database.Mongo) *Repository {
	if db == nil {
		return &Repository{}
	}
	return &Repository{db: db.DB}
}

func (r *Repository) Available() bool { return r.db != nil }

func (r *Repository) Create(ctx context.Context, article Article) (Article, error) {
	article.ID = primitive.NewObjectID()
	now := time.Now()
	article.CreatedAt = now
	article.UpdatedAt = now
	article.LastSavedAt = now
	if article.Status == "" {
		article.Status = "draft"
	}
	if article.Version == 0 {
		article.Version = 1
	}
	_, err := r.db.Collection("articles").InsertOne(ctx, article)
	return article, err
}

func (r *Repository) Autosave(ctx context.Context, id, author primitive.ObjectID, expected int, title, subtitle, excerpt, contentType string, contentJSON interface{}, contentHTML string) error {
	now := time.Now()
	filter := bson.M{"_id": id, "author_id": author, "status": "draft", "version": expected}
	update := bson.M{"$set": bson.M{"title": title, "subtitle": subtitle, "excerpt": excerpt, "content_type": contentType, "content_json": contentJSON, "content_html": contentHTML, "updated_at": now, "last_saved_at": now}, "$inc": bson.M{"version": 1}}
	result, err := r.db.Collection("articles").UpdateOne(ctx, filter, update)
	if err != nil {
		return err
	}
	if result.MatchedCount == 0 {
		return mongo.ErrNoDocuments
	}
	return nil
}

func (r *Repository) ListByAuthor(ctx context.Context, author primitive.ObjectID) ([]Article, error) {
	cursor, err := r.db.Collection("articles").Find(ctx, bson.M{"author_id": author})
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)
	var articles []Article
	err = cursor.All(ctx, &articles)
	return articles, err
}
