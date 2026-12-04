BINARY  := stg
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X stg/internal/app.Version=$(VERSION)
GO      ?= go
export CGO_ENABLED := 0

PLATFORMS := linux/arm64 linux/amd64 windows/amd64 darwin/amd64 darwin/arm64

.PHONY: build test vet cross snapshot clean

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/stg

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

cross:
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "building $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" \
			-o dist/$(BINARY)-$$os-$$arch$$ext ./cmd/stg || exit 1; \
	done

# Release archives and checksums for every platform, without publishing.
# Needs GoReleaser v2 and a git repository.
snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -rf bin dist
