GO ?= go
NODE ?= node
GOPROXY ?= https://goproxy.cn,direct
VERSION ?= dev

export GOPROXY

LDFLAGS := -s -w -X github.com/fugare/fugare/internal/version.Version=$(VERSION)
AGENT_DIST := internal/webui/dist/downloads
RELEASE_DIR := dist/release
DOWNLOAD_BASE ?= https://download.fugare.example
SHA256 ?= $(shell if command -v sha256sum >/dev/null 2>&1; then echo sha256sum; else echo "shasum -a 256"; fi)

.PHONY: web agent agent-amd64 agent-arm64 center ctl build release dev test clean

CLEAN ?= 1
DEV_LISTEN ?= :7261
DEV_DB ?= fugare-center.db
DEV_UPDATE_CONFIG ?= .dev/update.json

web:
	$(NODE) web/build.mjs

agent-amd64:
	mkdir -p $(AGENT_DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(AGENT_DIST)/fugare-agent-linux-amd64 ./cmd/fugare-agent

agent-arm64:
	mkdir -p $(AGENT_DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(AGENT_DIST)/fugare-agent-linux-arm64 ./cmd/fugare-agent

agent: agent-amd64 agent-arm64

center: web agent ctl
	mkdir -p dist internal/webui/dist
	cp deploy/install.sh internal/webui/dist/install.sh
	cp deploy/install.sh dist/install.sh
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/fugare-center ./cmd/fugare-center

ctl:
	mkdir -p dist
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/fugarectl ./cmd/fugarectl

build: center

# Build a self-contained release directory for the one-command installer.
# Upload dist/release/* to $DOWNLOAD_BASE/$VERSION/ and install-center.sh to
# $DOWNLOAD_BASE/install-center.sh. The center binary embeds the web UI, both
# linux agent binaries and the agent installer, so only two binaries per arch
# are needed on the download server.
release: web agent
ifeq ($(CLEAN),1)
	rm -rf $(RELEASE_DIR)
endif
	mkdir -p $(RELEASE_DIR) internal/webui/dist
	cp deploy/install.sh internal/webui/dist/install.sh
	for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(RELEASE_DIR)/fugare-center-linux-$$arch ./cmd/fugare-center || exit 1; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(RELEASE_DIR)/fugarectl-linux-$$arch ./cmd/fugarectl || exit 1; \
	done
	printf '%s\n' "$(VERSION)" > $(RELEASE_DIR)/VERSION
	sed 's|^DEFAULT_DOWNLOAD_BASE=.*|DEFAULT_DOWNLOAD_BASE="$(DOWNLOAD_BASE)"|' deploy/install-center.sh > $(RELEASE_DIR)/install-center.sh
	chmod +x $(RELEASE_DIR)/install-center.sh
	cp deploy/install.sh $(RELEASE_DIR)/install.sh
	chmod +x $(RELEASE_DIR)/install.sh
	(cd $(RELEASE_DIR) && $(SHA256) fugare-center-linux-amd64 fugare-center-linux-arm64 \
		fugarectl-linux-amd64 fugarectl-linux-arm64 VERSION install-center.sh install.sh > SHA256SUMS)
	@printf 'release artifacts written to %s (download base: %s)\n' "$(RELEASE_DIR)" "$(DOWNLOAD_BASE)"

# Build the web panel and run center locally for development.
# Admin credentials are bootstrapped as usual; set FUGARE_ADMIN_PASSWORD to
# choose the initial password instead of the generated one.
dev: web
	mkdir -p $(dir $(DEV_DB))
	$(GO) run ./cmd/fugare-center -listen $(DEV_LISTEN) -db $(DEV_DB) -update-config $(DEV_UPDATE_CONFIG)

test:
	$(GO) test ./...

clean:
	rm -rf dist internal/webui/dist/*
