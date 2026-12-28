package main

import (
	"context"
	"log"

	"ain-onweshon/internal/config"
	"ain-onweshon/internal/database"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	mongo, err := database.Connect(context.Background(), cfg.MongoURI, cfg.MongoDatabase, cfg.MongoTimeout)
	if err != nil {
		log.Fatal(err)
	}
	defer mongo.Close(context.Background())
	if err := mongo.EnsureIndexes(context.Background()); err != nil {
		log.Fatal(err)
	}
	log.Println("MongoDB indexes initialized")
}
