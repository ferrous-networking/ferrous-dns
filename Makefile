# ============================================================================
# Ferrous DNS - Makefile
# ============================================================================
# Automates common development and deployment tasks
# Usage: make [target]
# ============================================================================

.PHONY: help build test test-postgres clean install run dev docker release fuzz fuzz-short fuzz-seeds disk prune

# Default target
.DEFAULT_GOAL := help

# Variables
CARGO := cargo
DOCKER := docker
DOCKER_COMPOSE := docker-compose
IMAGE_NAME := ferrous-dns
VERSION := $(shell grep '^version = ' Cargo.toml | head -1 | sed 's/version = "\(.*\)"/\1/')

# Artifacts untouched for this many days are dropped by `make prune`
PRUNE_DAYS ?= 14

# Parallelism of every cargo build and test run: half of this machine's
# logical CPUs, so the rest stays usable. `JOBS=all` uses every core and
# `JOBS=<n>` sets the count. Under CI (GitHub Actions sets CI=true) the
# default is every core.
CPUS := $(shell nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)
HALF_CPUS := $(shell echo $$(( ($(CPUS) + 1) / 2 )))
ifdef CI
JOBS ?= all
else
JOBS ?= $(HALF_CPUS)
endif
ifeq ($(JOBS),all)
override JOBS := $(CPUS)
endif
export CARGO_BUILD_JOBS := $(JOBS)
export RUST_TEST_THREADS := $(JOBS)

# Colors for output
BLUE := \033[0;34m
GREEN := \033[0;32m
YELLOW := \033[1;33m
RED := \033[0;31m
NC := \033[0m # No Color

# ============================================================================
# Help
# ============================================================================

help: ## Show this help message
	@echo "$(BLUE)Ferrous DNS - Available Commands$(NC)"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  $(GREEN)%-20s$(NC) %s\n", $$1, $$2}'
	@echo ""
	@echo "Parallelism: JOBS=$(JOBS) of $(CPUS) CPUs (JOBS=all for every core, JOBS=<n> to set it)"
	@echo ""

# ============================================================================
# Development
# ============================================================================

build: ## Build the project in release mode
	@echo "$(BLUE)Building Ferrous DNS...$(NC)"
	$(CARGO) build --release
	@echo "$(GREEN)✓ Build completed$(NC)"

build-dev: ## Build the project in debug mode
	@echo "$(BLUE)Building Ferrous DNS (debug)...$(NC)"
	$(CARGO) build
	@echo "$(GREEN)✓ Build completed$(NC)"

test: ## Run all tests
	@echo "$(BLUE)Running tests...$(NC)"
	$(CARGO) test --all-features --workspace
	@echo "$(GREEN)✓ Tests passed$(NC)"

# The database tests' PostgreSQL: a throwaway container, removed when the run ends.
PG_VERSION ?= 18
PG_PORT ?= 55432
PG_TEST_PASSWORD := ferrous-test-pw
PG_CONTAINER := ferrous-test-postgres-$(PG_VERSION)
PG_TEST_URL := postgres://ferrous:$(PG_TEST_PASSWORD)@127.0.0.1:$(PG_PORT)/ferrous

test-postgres: ## Run the database tests on SQLite and PostgreSQL (PG_VERSION=15|18; needs Docker)
	@echo "$(BLUE)Running the database tests on PostgreSQL $(PG_VERSION)...$(NC)"
	@$(DOCKER) rm -f $(PG_CONTAINER) >/dev/null 2>&1 || true
	@$(DOCKER) run -d --rm --name $(PG_CONTAINER) -e POSTGRES_USER=ferrous \
		-e POSTGRES_PASSWORD=$(PG_TEST_PASSWORD) -e POSTGRES_DB=ferrous \
		-p 127.0.0.1:$(PG_PORT):5432 postgres:$(PG_VERSION)-alpine >/dev/null
	@until $(DOCKER) exec $(PG_CONTAINER) pg_isready -q -U ferrous -h 127.0.0.1; do sleep 1; done
	@FERROUS_TEST_POSTGRES_URL=$(PG_TEST_URL) FERROUS_TEST_POSTGRES_REQUIRED=1 \
		sh -c '$(CARGO) test --all-features -p ferrous-dns-infrastructure && \
			$(CARGO) test --all-features -p ferrous-dns --test database_flags_test'; \
		status=$$?; $(DOCKER) rm -f $(PG_CONTAINER) >/dev/null; exit $$status
	@echo "$(GREEN)✓ Database tests passed on PostgreSQL $(PG_VERSION)$(NC)"

test-unit: ## Run unit tests only
	@echo "$(BLUE)Running unit tests...$(NC)"
	$(CARGO) test --lib --all-features --workspace
	@echo "$(GREEN)✓ Unit tests passed$(NC)"

test-integration: ## Run integration tests only
	@echo "$(BLUE)Running integration tests...$(NC)"
	$(CARGO) test --test '*' --all-features --workspace
	@echo "$(GREEN)✓ Integration tests passed$(NC)"

bench: ## Run benchmarks
	@echo "$(BLUE)Running benchmarks...$(NC)"
	$(CARGO) bench
	@echo "$(GREEN)✓ Benchmarks completed$(NC)"

# ============================================================================
# Code Quality
# ============================================================================

fmt: ## Format code
	@echo "$(BLUE)Formatting code...$(NC)"
	$(CARGO) fmt --all
	@echo "$(GREEN)✓ Code formatted$(NC)"

fmt-check: ## Check code formatting
	@echo "$(BLUE)Checking code formatting...$(NC)"
	$(CARGO) fmt --all -- --check
	@echo "$(GREEN)✓ Code formatting is correct$(NC)"

clippy: ## Run clippy lints
	@echo "$(BLUE)Running clippy...$(NC)"
	$(CARGO) clippy --all-targets --all-features -- -D warnings
	@echo "$(GREEN)✓ Clippy passed$(NC)"

check: ## Check compilation without building
	@echo "$(BLUE)Checking compilation...$(NC)"
	$(CARGO) check --all-targets --all-features
	@echo "$(GREEN)✓ Check completed$(NC)"

audit: ## Security audit
	@echo "$(BLUE)Running security audit...$(NC)"
	$(CARGO) audit
	@echo "$(GREEN)✓ Security audit completed$(NC)"

# ============================================================================
# Fuzzing
# ============================================================================
# Requires nightly and cargo-fuzz:
#   rustup toolchain install nightly && cargo install cargo-fuzz
# `make ci` deliberately does NOT depend on these — the gate stays on stable.
# `+nightly` is a rustup shim feature; on a distro-packaged Rust, point
# CARGO_NIGHTLY at the rustup cargo, e.g.
#   make fuzz-short CARGO_NIGHTLY="$$HOME/.cargo/bin/cargo +nightly"

CARGO_NIGHTLY ?= $(CARGO) +nightly
FUZZ_TARGETS := query_fast_path response_lowercase_0x20 upstream_relay dnssec_records proxy_protocol_v2 blocklist_text mdns_announcement
FUZZ_TIME ?= 60
FUZZ_FLAGS := -dict=fuzz/dict/dns.dict -timeout=25 -rss_limit_mb=4096

fuzz-short: ## Fuzz every target for FUZZ_TIME seconds each (default 60)
	@echo "$(BLUE)Fuzzing all targets for $(FUZZ_TIME)s each...$(NC)"
	@for target in $(FUZZ_TARGETS); do \
		echo "$(BLUE)→ $$target$(NC)"; \
		$(CARGO_NIGHTLY) fuzz run $$target -- $(FUZZ_FLAGS) -max_total_time=$(FUZZ_TIME) || exit 1; \
	done
	@echo "$(GREEN)✓ No crashes$(NC)"

fuzz: ## Fuzz one target: make fuzz TARGET=query_fast_path [FUZZ_TIME=300]
	@test -n "$(TARGET)" || { echo "$(RED)Set TARGET=<name>, one of: $(FUZZ_TARGETS)$(NC)"; exit 1; }
	$(CARGO_NIGHTLY) fuzz run $(TARGET) -- $(FUZZ_FLAGS) -max_total_time=$(FUZZ_TIME)

fuzz-seeds: ## Regenerate the versioned seed corpus under fuzz/corpus/
	@echo "$(BLUE)Regenerating fuzz seed corpus...$(NC)"
	python3 fuzz/seeds.py
	@echo "$(GREEN)✓ Seed corpus written$(NC)"

# ============================================================================
# Running
# ============================================================================

run: ## Run the application in release mode
	@echo "$(BLUE)Running Ferrous DNS...$(NC)"
	$(CARGO) run --release

run-dev: ## Run the application in debug mode
	@echo "$(BLUE)Running Ferrous DNS (debug)...$(NC)"
	$(CARGO) run -- --log-level debug

watch: ## Watch for changes and rebuild
	@echo "$(BLUE)Watching for changes...$(NC)"
	$(CARGO) watch -x run

# ============================================================================
# Installation
# ============================================================================

install: ## Install the binary
	@echo "$(BLUE)Installing Ferrous DNS...$(NC)"
	$(CARGO) install --path crates/cli
	@echo "$(GREEN)✓ Installation completed$(NC)"

uninstall: ## Uninstall the binary
	@echo "$(BLUE)Uninstalling Ferrous DNS...$(NC)"
	$(CARGO) uninstall ferrous-dns
	@echo "$(GREEN)✓ Uninstallation completed$(NC)"

# ============================================================================
# Cleaning
# ============================================================================

clean: ## Clean build artifacts
	@echo "$(BLUE)Cleaning build artifacts...$(NC)"
	$(CARGO) clean
	@echo "$(GREEN)✓ Clean completed$(NC)"

disk: ## Show what the build cache is currently costing on disk
	@du -sh target 2>/dev/null || echo "no target/ yet"
	@du -sh target/debug/deps target/debug/incremental target/release 2>/dev/null || true

prune: ## Drop incremental caches and build artifacts unused for $(PRUNE_DAYS) days
	@echo "$(BLUE)Pruning build cache (older than $(PRUNE_DAYS) days)...$(NC)"
	@rm -rf target/debug/incremental target/dev-opt/incremental
	@find target -mindepth 2 -path '*/deps/*' -type f -mtime +$(PRUNE_DAYS) -delete 2>/dev/null || true
	@echo "$(GREEN)✓ Pruned — target/ is now $$(du -sh target 2>/dev/null | cut -f1)$(NC)"

clean-all: clean ## Clean all generated files
	@echo "$(BLUE)Cleaning all generated files...$(NC)"
	rm -rf target/
	rm -rf data/
	rm -rf logs/
	rm -f *.db *.sqlite
	@echo "$(GREEN)✓ Deep clean completed$(NC)"

# ============================================================================
# Documentation
# ============================================================================

doc: ## Generate documentation
	@echo "$(BLUE)Generating documentation...$(NC)"
	$(CARGO) doc --no-deps --all-features --workspace
	@echo "$(GREEN)✓ Documentation generated$(NC)"

doc-open: ## Generate and open documentation
	@echo "$(BLUE)Generating and opening documentation...$(NC)"
	$(CARGO) doc --no-deps --all-features --workspace --open

# ============================================================================
# Docker
# ============================================================================

docker-build: ## Build Docker image
	@echo "$(BLUE)Building Docker image...$(NC)"
	$(DOCKER) build -t $(IMAGE_NAME):$(VERSION) -t $(IMAGE_NAME):latest .
	@echo "$(GREEN)✓ Docker image built$(NC)"

docker-run: ## Run Docker container
	@echo "$(BLUE)Running Docker container...$(NC)"
	$(DOCKER) run -d \
		--name ferrous-dns \
		-p 53:53/udp \
		-p 53:53/tcp \
		-p 8080:8080 \
		-v ferrous-data:/var/lib/ferrous-dns \
		$(IMAGE_NAME):latest
	@echo "$(GREEN)✓ Container started$(NC)"

docker-stop: ## Stop Docker container
	@echo "$(BLUE)Stopping Docker container...$(NC)"
	$(DOCKER) stop ferrous-dns
	$(DOCKER) rm ferrous-dns
	@echo "$(GREEN)✓ Container stopped$(NC)"

docker-logs: ## View Docker container logs
	@echo "$(BLUE)Viewing container logs...$(NC)"
	$(DOCKER) logs -f ferrous-dns

docker-compose-up: ## Start services with docker-compose
	@echo "$(BLUE)Starting services with docker-compose...$(NC)"
	$(DOCKER_COMPOSE) up -d
	@echo "$(GREEN)✓ Services started$(NC)"

docker-compose-down: ## Stop services with docker-compose
	@echo "$(BLUE)Stopping services with docker-compose...$(NC)"
	$(DOCKER_COMPOSE) down
	@echo "$(GREEN)✓ Services stopped$(NC)"

docker-compose-logs: ## View docker-compose logs
	@echo "$(BLUE)Viewing docker-compose logs...$(NC)"
	$(DOCKER_COMPOSE) logs -f

# ============================================================================
# Release
# ============================================================================
# A release is a pull request: release-pr.yml bumps the version, prepends the
# notes to CHANGELOG.md and opens it; merging it tags and ships the release.

release-patch: ## Open the release PR for a patch release (0.0.X)
	gh workflow run release-pr.yml -f bump_type=patch

release-minor: ## Open the release PR for a minor release (0.X.0)
	gh workflow run release-pr.yml -f bump_type=minor

release-major: ## Open the release PR for a major release (X.0.0)
	gh workflow run release-pr.yml -f bump_type=major

version: ## Show current version
	@echo "$(GREEN)Current version: $(VERSION)$(NC)"

changelog: ## Preview the notes of the next release
	@GITHUB_TOKEN=$${GITHUB_TOKEN:-$$(gh auth token)} git-cliff --unreleased --strip all

# ============================================================================
# CI/CD
# ============================================================================

ci: fmt-check clippy test ## Run CI checks locally
	@echo "$(GREEN)✓ All CI checks passed$(NC)"

pre-commit: fmt clippy test ## Run pre-commit checks
	@echo "$(GREEN)✓ Pre-commit checks passed$(NC)"

# ============================================================================
# Utilities
# ============================================================================

deps: ## Check for outdated dependencies
	@echo "$(BLUE)Checking for outdated dependencies...$(NC)"
	$(CARGO) outdated

update: ## Update dependencies
	@echo "$(BLUE)Updating dependencies...$(NC)"
	$(CARGO) update
	@echo "$(GREEN)✓ Dependencies updated$(NC)"

tree: ## Show dependency tree
	@echo "$(BLUE)Dependency tree:$(NC)"
	$(CARGO) tree

bloat: ## Find what's taking up space in the binary
	@echo "$(BLUE)Analyzing binary size...$(NC)"
	$(CARGO) bloat --release

# ============================================================================
# Development Tools
# ============================================================================

install-tools: ## Install development tools
	@echo "$(BLUE)Installing development tools...$(NC)"
	$(CARGO) install cargo-watch
	$(CARGO) install cargo-outdated
	$(CARGO) install cargo-tree
	$(CARGO) install cargo-bloat
	$(CARGO) install cargo-audit
	$(CARGO) install git-cliff
	@echo "$(GREEN)✓ Tools installed$(NC)"
