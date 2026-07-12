GO ?= go
TEMPL_VERSION := v0.3.1020
VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: generate fmt vet test build run clean cross-build

generate:
	$(GO) run github.com/a-h/templ/cmd/templ@$(TEMPL_VERSION) generate

fmt:
	$(GO) run github.com/a-h/templ/cmd/templ@$(TEMPL_VERSION) fmt web
	$(GO) fmt ./...

vet: generate
	$(GO) vet ./...

test: generate
	$(GO) test ./...

build: generate
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/kanidm-admin ./cmd/kanidm-admin

run: generate
	$(GO) run ./cmd/kanidm-admin

clean:
	rm -rf bin dist

cross-build: generate
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/kanidm-admin-linux-amd64 ./cmd/kanidm-admin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/kanidm-admin-linux-arm64 ./cmd/kanidm-admin
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/kanidm-admin-darwin-amd64 ./cmd/kanidm-admin
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/kanidm-admin-darwin-arm64 ./cmd/kanidm-admin
