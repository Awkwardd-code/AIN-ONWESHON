.PHONY: run build test docker-up docker-down fmt

run:
	go run ./cmd/server

build:
	go build ./...

test:
	go test ./...

docker-up:
	docker compose up --build

docker-down:
	docker compose down

fmt:
	gofmt -w cmd internal
