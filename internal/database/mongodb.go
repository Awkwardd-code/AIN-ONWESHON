package database

import (
	"context"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type Mongo struct {
	Client *mongo.Client
	DB     *mongo.Database
}

func Connect(ctx context.Context, uri, databaseName string, timeout time.Duration) (*Mongo, error) {
	connectCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, err := mongo.Connect(connectCtx, options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("connect mongo: %w", err)
	}
	db := client.Database(databaseName)
	pingCtx, cancelPing := context.WithTimeout(ctx, timeout)
	defer cancelPing()
	if err := db.RunCommand(pingCtx, map[string]any{"ping": 1}).Err(); err != nil {
		_ = client.Disconnect(ctx)
		return nil, fmt.Errorf("ping mongo: %w", err)
	}
	return &Mongo{Client: client, DB: db}, nil
}

func (m *Mongo) Close(ctx context.Context) error {
	if m == nil || m.Client == nil {
		return nil
	}
	return m.Client.Disconnect(ctx)
}

func (m *Mongo) RequireReplicaSet(ctx context.Context) error {
	var hello struct {
		SetName string `bson:"setName"`
	}
	if err := m.DB.RunCommand(ctx, map[string]any{"hello": 1}).Decode(&hello); err != nil {
		return fmt.Errorf("check MongoDB transaction support: %w", err)
	}
	if hello.SetName == "" {
		return fmt.Errorf("MongoDB replica set is required for authentication transactions")
	}
	return nil
}
