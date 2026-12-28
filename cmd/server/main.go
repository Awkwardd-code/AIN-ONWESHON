package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ain-onweshon/internal/config"
	"ain-onweshon/internal/database"
	"ain-onweshon/internal/router"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("configuration failed", "error", err)
		os.Exit(1)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	mongo, err := database.Connect(ctx, cfg.MongoURI, cfg.MongoDatabase, cfg.MongoTimeout)
	if err != nil {
		if cfg.AppEnv == "production" {
			slog.Error("MongoDB is required in production", "error", err)
			os.Exit(1)
		}
		slog.Warn("MongoDB unavailable; the application will continue in demonstration mode", "error", err)
	} else {
		defer mongo.Close(context.Background())
		if err := mongo.EnsureIndexes(ctx); err != nil {
			if cfg.AppEnv == "production" {
				slog.Error("MongoDB indexes are required in production", "error", err)
				os.Exit(1)
			}
			slog.Warn("MongoDB index initialization failed", "error", err)
		} else {
			if cfg.AppEnv == "production" {
				if err := mongo.RequireReplicaSet(ctx); err != nil {
					slog.Error("MongoDB replica set is required in production", "error", err)
					os.Exit(1)
				}
			}
			slog.Info("MongoDB connected and indexes initialized")
		}
	}

	srv, err := router.New(cfg, mongo)
	if err != nil {
		slog.Error("router initialization failed", "error", err)
		os.Exit(1)
	}
	server := &http.Server{Addr: ":" + cfg.ServerPort, Handler: srv, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		slog.Info("server starting", "port", cfg.ServerPort)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown failed", "error", err)
	}
}
