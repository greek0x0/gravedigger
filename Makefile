# gravedigger builds into ONE executable file you can drop anywhere on your PATH.
PREFIX ?= /usr/local
GO     ?= $(shell command -v go 2>/dev/null || echo $(HOME)/.local/go/bin/go)
BUILD   = CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w"

build: bin/gravedigger

bin/gravedigger: cmd/gravedigger/*.go go.mod go.sum
	@mkdir -p bin
	$(BUILD) -o bin/gravedigger ./cmd/gravedigger
	@echo "built bin/gravedigger"

# One binary per platform in bin/release/ - nothing else is needed on the target machine.
release:
	@mkdir -p bin/release
	GOOS=darwin  GOARCH=arm64 $(BUILD) -o bin/release/gravedigger-macos-arm64       ./cmd/gravedigger
	GOOS=darwin  GOARCH=amd64 $(BUILD) -o bin/release/gravedigger-macos-intel       ./cmd/gravedigger
	GOOS=linux   GOARCH=amd64 $(BUILD) -o bin/release/gravedigger-linux-amd64       ./cmd/gravedigger
	GOOS=linux   GOARCH=arm64 $(BUILD) -o bin/release/gravedigger-linux-arm64       ./cmd/gravedigger
	GOOS=windows GOARCH=amd64 $(BUILD) -o bin/release/gravedigger-windows-amd64.exe ./cmd/gravedigger
	@ls -1 bin/release

install: build
	install -d $(PREFIX)/bin
	install -m 755 bin/gravedigger $(PREFIX)/bin/gravedigger
	@echo "installed $(PREFIX)/bin/gravedigger"

uninstall:
	rm -f $(PREFIX)/bin/gravedigger

test:
	$(GO) vet ./...
	$(GO) test ./...

clean:
	rm -rf bin

.PHONY: build release install uninstall test clean
