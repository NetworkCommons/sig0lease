# Makefile for sig0lease
# DNS proxy server with SIG(0) authentication and SRP support

BINARY_NAME=sig0lease
CLIENT_9664=sig0lease-client
CLIENT_9665=sig0lease-srp-client
AGENT=sig0lease-agent

OS := $(shell uname -s | tr '[:upper:]' '[:lower:]')
VERSION ?= 0.1.0
BUILD_DIR := ./bin/$(OS)
# Holds only what release ships; release empties it first.
RELEASE_DIR := ./bin/release
CLIENT_KEYSTORE_DIR ?=

.PHONY: all build build-all build-client build-client-all clean clean-binary deploy deploy-check deploy-rollback deps docs fmt lint promote release run-server test-unit test-register test-update test-update-local test-srp test-agent test-mdnsresponder-interop vet web image image-test

all: build build-client test

# Build the server binary for current OS/architecture
build:
	go build -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/sig0lease

# Build the client binaries for current OS/architecture
build-client:
	go build -o $(BUILD_DIR)/$(CLIENT_9664) ./cmd/$(CLIENT_9664)
	go build -o $(BUILD_DIR)/$(CLIENT_9665) ./cmd/$(CLIENT_9665)
	go build -o $(BUILD_DIR)/$(AGENT) ./cmd/$(AGENT)

# Build the demo's browser page (docs/demo.md, D6) into ./bin/web: cmd/sig0lease-web for
# WebAssembly, gzipped (a quarter of the size; the page unzips it), and beside it the page and
# Go's loader for it. The DNS library does not build for
# WebAssembly as released, so the program is built against a copy of it patched with
# docs/miekg-dns-wasm-build.patch, in ./bin/web-dns while it builds, with go.mod and go.sum left
# as they are (docs/siglease_rfc9664.md, "The library does not build for WebAssembly"). The same
# code and Go build the same page, byte for byte: the program records the copy's path, the same
# relative one on every build, and neither the commit nor where it was built; gzip records no
# time.
web:
	@set -e; W=$$(mktemp -d); D=bin/web-dns; trap 'rm -rf "$$W" "$$D"' EXIT; \
	go mod download codeberg.org/miekg/dns; \
	rm -rf "$$D"; mkdir -p bin; \
	cp -R "$$(go list -m -f '{{.Dir}}' codeberg.org/miekg/dns)" "$$D"; chmod -R u+w "$$D"; \
	git apply --directory="$$D" docs/miekg-dns-wasm-build.patch; \
	cp go.mod go.sum "$$W/"; \
	go mod edit -modfile="$$W/go.mod" -replace codeberg.org/miekg/dns="./$$D"; \
	GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -modfile="$$W/go.mod" -ldflags="-s -w" -o "$$W/sig0lease-web.wasm" ./cmd/sig0lease-web; \
	mkdir -p ./bin/web; \
	gzip -9 -n -c "$$W/sig0lease-web.wasm" > ./bin/web/sig0lease-web.wasm.gz; \
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" demo/web/index.html ./bin/web/

# Cross-compile server for multiple platforms. The macOS builds need cgo for syslog
# (logging/syslog_darwin.go), and cgo can only target macOS from a Mac -- for both Mac
# architectures -- so this runs on macOS only. Linux and Windows need no cgo: log/syslog is
# pure Go, and Windows has no syslog, so the Windows server logs to stdout only.
# To build the server for this machine alone, on any OS, use build.
build-all:
	@if [ "$(OS)" != "darwin" ]; then \
		echo "build-all must run on macOS: the macOS servers need cgo for syslog, which can't target macOS from $(OS) (make build works anywhere)"; \
		exit 1; \
	fi
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(BINARY_NAME)-linux-amd64 ./cmd/sig0lease
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(BINARY_NAME)-linux-arm64 ./cmd/sig0lease
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=1 go build -o $(RELEASE_DIR)/darwin/$(BINARY_NAME)-darwin-amd64 ./cmd/sig0lease
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 go build -o $(RELEASE_DIR)/darwin/$(BINARY_NAME)-darwin-arm64 ./cmd/sig0lease
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(BINARY_NAME)-windows-amd64.exe ./cmd/sig0lease
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(BINARY_NAME)-windows-arm64.exe ./cmd/sig0lease

# Cross-compile client for multiple platforms. The clients have no C code, so cgo is off for
# all of them: otherwise a Mac would build its own architecture with cgo and the other
# without, and the release would depend on which Mac made it.
build-client-all:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(CLIENT_9664)-linux-amd64 ./cmd/$(CLIENT_9664)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(CLIENT_9664)-linux-arm64 ./cmd/$(CLIENT_9664)
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/darwin/$(CLIENT_9664)-darwin-amd64 ./cmd/$(CLIENT_9664)
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/darwin/$(CLIENT_9664)-darwin-arm64 ./cmd/$(CLIENT_9664)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(CLIENT_9664)-windows-amd64.exe ./cmd/$(CLIENT_9664)
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(CLIENT_9664)-windows-arm64.exe ./cmd/$(CLIENT_9664)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(CLIENT_9665)-linux-amd64 ./cmd/$(CLIENT_9665)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(CLIENT_9665)-linux-arm64 ./cmd/$(CLIENT_9665)
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/darwin/$(CLIENT_9665)-darwin-amd64 ./cmd/$(CLIENT_9665)
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/darwin/$(CLIENT_9665)-darwin-arm64 ./cmd/$(CLIENT_9665)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(CLIENT_9665)-windows-amd64.exe ./cmd/$(CLIENT_9665)
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(CLIENT_9665)-windows-arm64.exe ./cmd/$(CLIENT_9665)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(AGENT)-linux-amd64 ./cmd/$(AGENT)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/linux/$(AGENT)-linux-arm64 ./cmd/$(AGENT)
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/darwin/$(AGENT)-darwin-amd64 ./cmd/$(AGENT)
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/darwin/$(AGENT)-darwin-arm64 ./cmd/$(AGENT)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(AGENT)-windows-amd64.exe ./cmd/$(AGENT)
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -o $(RELEASE_DIR)/windows/$(AGENT)-windows-arm64.exe ./cmd/$(AGENT)

# Create release archive from a fresh $(RELEASE_DIR), so it holds exactly what build-all
# and build-client-all build -- never development builds or test tools left in ./bin.
# COPYFILE_DISABLE and --no-xattrs keep macOS tar from adding a ._ AppleDouble file per
# entry and the files' extended attributes (com.apple.provenance), which other tars warn about.
release:
	rm -rf $(RELEASE_DIR)
	$(MAKE) build-all build-client-all
	COPYFILE_DISABLE=1 tar --no-xattrs -czf $(BINARY_NAME)-$(VERSION).tar.gz -C $(RELEASE_DIR) .

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR)
	go clean ./...

# Clean only binaries, keep cache
clean-binary:
	rm -f $(BUILD_DIR)/$(BINARY_NAME)*
	rm -f $(BUILD_DIR)/$(CLIENT_9664)*
	rm -f $(BUILD_DIR)/$(CLIENT_9665)*
	rm -f $(BUILD_DIR)/$(AGENT)*

# Clean all build artifacts
clean-all:
	rm -rf ./bin/*
	rm -f $(BINARY_NAME)-*.tar.gz
	go clean ./...

# Install dependencies
deps:
	go mod tidy
	go mod download

# Generate documentation
# `go doc -all ./...` looks like it should work the way `go build`/`go test` do, but `go doc`
# only ever takes a single package argument -- with a wildcard it silently produces nothing.
# List packages explicitly and concatenate each one's own `go doc -all` output instead.
docs:
	mkdir -p docs
	rm -f docs/packages.md
	for pkg in $$(go list ./...); do \
		echo "## $$pkg" >> docs/packages.md; \
		echo '```' >> docs/packages.md; \
		go doc -all "$$pkg" >> docs/packages.md 2>/dev/null; \
		echo '```' >> docs/packages.md; \
		echo "" >> docs/packages.md; \
	done

# Format code
fmt:
	go fmt ./...

# Verify code without building
vet:
	go vet ./...

# Lint code (requires golangci-lint)
lint:
	golangci-lint run ./...

# Run the complete test matrix.
# Requires CLIENT_KEYSTORE_DIR for the client key, ex. CLIENT_KEYSTORE_DIR=${PWD}/keystore/client make test-full
# All go test targets run with the race detector: the handlers' lease-expiry timers run on
# their own goroutines, and an unsynchronized test/timer access is only caught with -race.
test-unit: fmt vet
	CLIENT_KEYSTORE_DIR=$(CLIENT_KEYSTORE_DIR) go test -race ./...

# Run specific test file or package
# Example: make test-pkg PKG=./pkg/sig0
test-pkg:
	go test -race $(PKG) -v

# Run tests with coverage
# Requires CLIENT_KEYSTORE_DIR for the client key, ex. CLIENT_KEYSTORE_DIR=${PWD}/keystore/client make test-cover
test-cover:
	CLIENT_KEYSTORE_DIR=$(CLIENT_KEYSTORE_DIR) go test -race ./... -coverprofile=coverage.out
	go tool cover -func=coverage.out

# Every end-to-end suite below writes its proxy's config to /tmp/sig0lease-debug/<suite>/ and,
# with PROXY_LAUNCH=manual, waits for you to start the proxy with it, e.g. in a debugger
# (tests/README.md), instead of starting it itself.

# Run full end-to-end update workflow via test script.
# Requires CLIENT_KEYSTORE_DIR for the client key, ex. CLIENT_KEYSTORE_DIR=${PWD}/keystore/client make test-update
test-update: build build-client
	CLIENT_KEYSTORE_DIR=$(CLIENT_KEYSTORE_DIR) ./tests/test_update.sh run

# Run the same RFC 9664 suite against a real, disposable local BIND 9 (tests/lib/bind9.sh,
# zone update.test.) instead of the live dev.zenr.io. zone, with config.yaml localized for
# that deployment -- no CLIENT_KEYSTORE_DIR or network needed, it generates its own client
# keys.
test-update-local: build build-client
	AUTH_BACKEND=local ./tests/test_update.sh run

# Run the RFC 9665 SRP end-to-end suite (register/refresh/conflict/remove/expiry/discovery) against a
# real, disposable local BIND 9 -- no CLIENT_KEYSTORE_DIR needed, it generates its own
# per-test identities.
test-srp:
	./tests/test_srp.sh run

# Run the sig0lease-agent end-to-end suite (template -> registrations, probes withdrawing and
# re-adding a service, template reloads, a rename lasting until a restart, which asks for the
# name again, RFC 9664 names, with Prosody installed two XMPP servers federating through the
# names' SRV records, and with kubo installed an IPFS community) against the real proxy and a
# real, disposable local BIND 9; the probed service is python3's http.server.
test-agent:
	./tests/test_agent.sh run

# Run the SRP interop suite against the real, unmodified mDNSResponder/ServiceRegistration
# srp-client/srp-mdns-proxy binaries (a sibling checkout -- see tests/README.md for setup):
# real srp-client against our registrar, our own client/srp against the real srp-mdns-proxy,
# and sig0lease-agent's mdns mirror reading the mDNS daemon. On Linux it starts mDNSResponder's mdnsd and
# needs root; on macOS it uses the system's daemon.
test-mdnsresponder-interop:
	./tests/test_mdnsresponder_interop.sh run

# Build and run the proxy with example config
run-server: build
	./$(BUILD_DIR)/$(BINARY_NAME) ./config.yaml

# The community registrar, from this machine, with Ansible (deploy/README.md). It runs two
# instances: staging, where deploy builds this checkout's proxy and page, installs them as a
# release and checks it; and stable, where promote moves the release staging runs, and checks it.
# Neither installs anything in an instance that runs the same release already. Either goes back
# to its release before when a check fails. deploy-check checks the release an instance runs,
# deploy-rollback takes it back one release: INSTANCE, staging or stable, default staging. ARGS
# goes to ansible-playbook, e.g. ARGS="-e sig0lease_allow_dirty=true" or ARGS="--tags nginx".
INSTANCE ?= staging

deploy:
	cd deploy/ansible && ansible-playbook site.yml $(ARGS)

promote:
	cd deploy/ansible && ansible-playbook promote.yml $(ARGS)

deploy-check:
	cd deploy/ansible && ansible-playbook check.yml -e registrar_instance=$(INSTANCE) $(ARGS)

deploy-rollback:
	cd deploy/ansible && ansible-playbook rollback.yml -e registrar_instance=$(INSTANCE) $(ARGS)

DOCKER ?= docker
IMAGE ?= sig0lease:dev

image:
	$(DOCKER) build --build-arg VERSION=$(VERSION) --build-arg REVISION=$$(git rev-parse HEAD) -t $(IMAGE) .

image-test:
	DOCKER=$(DOCKER) IMAGE=$(IMAGE) tests/test_image.sh
