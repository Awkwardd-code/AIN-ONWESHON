package articles

import (
	"time"

	"go.mongodb.org/mongo-driver/bson/primitive"
)

type Article struct {
	ID          primitive.ObjectID `bson:"_id,omitempty" json:"id"`
	Title       string             `bson:"title" json:"title"`
	Subtitle    string             `bson:"subtitle" json:"subtitle"`
	Slug        string             `bson:"slug" json:"slug"`
	Excerpt     string             `bson:"excerpt" json:"excerpt"`
	ContentType string             `bson:"content_type" json:"contentType"`
	ContentJSON interface{}        `bson:"content_json" json:"contentJson"`
	ContentHTML string             `bson:"content_html" json:"contentHtml"`
	AuthorID    primitive.ObjectID `bson:"author_id" json:"authorId"`
	Status      string             `bson:"status" json:"status"`
	Version     int                `bson:"version" json:"version"`
	CreatedAt   time.Time          `bson:"created_at" json:"createdAt"`
	UpdatedAt   time.Time          `bson:"updated_at" json:"updatedAt"`
	LastSavedAt time.Time          `bson:"last_saved_at" json:"lastSavedAt"`
}
