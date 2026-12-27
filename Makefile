VERSION ?= dev
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
HELPER := github.com/alexandrovas/gophkeeper/internal/cmd/helper
LDFLAGS := -X $(HELPER).buildVersion=$(VERSION) -X $(HELPER).buildDate=$(BUILD_DATE)
EXE := $(shell go env GOEXE)

.PHONY: build up down generate test integration
build:
	go build -ldflags "$(LDFLAGS)" -o bin/gophkeeper$(EXE) ./cmd/client
	go build -ldflags "$(LDFLAGS)" -o bin/gophkeeper-server$(EXE) ./cmd/server

up:
	docker compose up -d --build --wait nginx

down:
	docker compose down

generate:
	go generate ./internal/proto

test:
	go test ./...

integration:
	sh scripts/integration.sh
