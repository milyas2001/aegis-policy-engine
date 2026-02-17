# AEGIS - Autonomous eBPF Security Policy Synthesizer
# Top-level Makefile

.PHONY: all build clean test lint docker helm profiler synthesizer operator dashboard ebpf

VERSION ?= 0.1.0
REGISTRY ?= ghcr.io/aegis-security
CLANG ?= clang
LLC ?= llc
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')
KERNEL_HEADERS ?= /usr/src/linux-headers-$(shell uname -r)

# ──────────────────────────────────────────────
# Top-level targets
# ──────────────────────────────────────────────

all: ebpf profiler synthesizer operator dashboard

build: all

clean:
	@echo "==> Cleaning all build artifacts"
	cd profiler && cargo clean 2>/dev/null || true
	rm -rf synthesizer/bin operator/bin
	rm -rf dashboard/dist dashboard/node_modules/.cache
	rm -f ebpf/*.o ebpf/*.ll
	rm -rf bin/ dist/

# ──────────────────────────────────────────────
# eBPF Programs
# ──────────────────────────────────────────────

EBPF_SOURCES := $(wildcard ebpf/*.c)
EBPF_OBJECTS := $(EBPF_SOURCES:.c=.o)

ebpf: $(EBPF_OBJECTS)

ebpf/%.o: ebpf/%.c
	@echo "==> Compiling eBPF program: $<"
	$(CLANG) -g -O2 -target bpf \
		-D__TARGET_ARCH_$(ARCH) \
		-I$(KERNEL_HEADERS)/include \
		-I$(KERNEL_HEADERS)/include/uapi \
		-I$(KERNEL_HEADERS)/arch/$(ARCH)/include \
		-Wall -Werror \
		-c $< -o $@

ebpf-clean:
	rm -f ebpf/*.o ebpf/*.ll

# ──────────────────────────────────────────────
# Profiler (Rust)
# ──────────────────────────────────────────────

profiler:
	@echo "==> Building profiler (Rust)"
	cd profiler && cargo build --release

profiler-test:
	@echo "==> Testing profiler"
	cd profiler && cargo test

profiler-lint:
	@echo "==> Linting profiler"
	cd profiler && cargo clippy -- -D warnings
	cd profiler && cargo fmt --check

# ──────────────────────────────────────────────
# Synthesizer (Go)
# ──────────────────────────────────────────────

synthesizer:
	@echo "==> Building synthesizer (Go)"
	cd synthesizer && go build -o bin/synthesizer ./cmd/

synthesizer-test:
	@echo "==> Testing synthesizer"
	cd synthesizer && go test ./...

synthesizer-lint:
	@echo "==> Linting synthesizer"
	cd synthesizer && golangci-lint run ./...

# ──────────────────────────────────────────────
# Operator (Go)
# ──────────────────────────────────────────────

operator:
	@echo "==> Building operator (Go)"
	cd operator && go build -o bin/operator ./cmd/

operator-test:
	@echo "==> Testing operator"
	cd operator && go test ./...

operator-generate:
	@echo "==> Generating deepcopy functions"
	cd operator && controller-gen object:headerFile="hack/boilerplate.go.txt" paths="./..."

operator-manifests:
	@echo "==> Generating CRD manifests"
	cd operator && controller-gen crd paths="./api/..." output:crd:artifacts:config=../deploy/crds

# ──────────────────────────────────────────────
# Dashboard (React + TypeScript)
# ──────────────────────────────────────────────

dashboard:
	@echo "==> Building dashboard"
	cd dashboard && npm install && npm run build

dashboard-dev:
	@echo "==> Starting dashboard dev server"
	cd dashboard && npm install && npm run dev

dashboard-lint:
	@echo "==> Linting dashboard"
	cd dashboard && npm run lint

# ──────────────────────────────────────────────
# Verifier (Python)
# ──────────────────────────────────────────────

verifier-test:
	@echo "==> Testing Z3 verifier"
	cd synthesizer/internal/verifier && python -m pytest . -v

verifier-lint:
	@echo "==> Linting verifier"
	cd synthesizer/internal/verifier && python -m flake8 .

# ──────────────────────────────────────────────
# Docker images
# ──────────────────────────────────────────────

docker: docker-profiler docker-synthesizer docker-operator docker-dashboard

docker-profiler:
	@echo "==> Building profiler Docker image"
	docker build -f deploy/docker/Dockerfile.profiler -t $(REGISTRY)/aegis-profiler:$(VERSION) .

docker-synthesizer:
	@echo "==> Building synthesizer Docker image"
	docker build -f deploy/docker/Dockerfile.synthesizer -t $(REGISTRY)/aegis-synthesizer:$(VERSION) .

docker-operator:
	@echo "==> Building operator Docker image"
	docker build -f deploy/docker/Dockerfile.operator -t $(REGISTRY)/aegis-operator:$(VERSION) .

docker-dashboard:
	@echo "==> Building dashboard Docker image"
	docker build -f deploy/docker/Dockerfile.dashboard -t $(REGISTRY)/aegis-dashboard:$(VERSION) .

docker-push:
	docker push $(REGISTRY)/aegis-profiler:$(VERSION)
	docker push $(REGISTRY)/aegis-synthesizer:$(VERSION)
	docker push $(REGISTRY)/aegis-operator:$(VERSION)
	docker push $(REGISTRY)/aegis-dashboard:$(VERSION)

# ──────────────────────────────────────────────
# Helm
# ──────────────────────────────────────────────

helm-lint:
	@echo "==> Linting Helm chart"
	helm lint deploy/helm/aegis

helm-template:
	@echo "==> Rendering Helm templates"
	helm template aegis deploy/helm/aegis

helm-install:
	@echo "==> Installing AEGIS via Helm"
	helm upgrade --install aegis deploy/helm/aegis \
		--namespace aegis-system --create-namespace

helm-uninstall:
	helm uninstall aegis --namespace aegis-system

# ──────────────────────────────────────────────
# CRDs
# ──────────────────────────────────────────────

crds-install:
	@echo "==> Installing CRDs"
	kubectl apply -f deploy/crds/

crds-uninstall:
	kubectl delete -f deploy/crds/

# ──────────────────────────────────────────────
# Testing
# ──────────────────────────────────────────────

test: profiler-test synthesizer-test operator-test verifier-test
	@echo "==> All tests passed"

lint: profiler-lint synthesizer-lint dashboard-lint verifier-lint
	@echo "==> All lint checks passed"

# ──────────────────────────────────────────────
# Development helpers
# ──────────────────────────────────────────────

dev-setup:
	@echo "==> Setting up development environment"
	rustup component add clippy rustfmt
	go install sigs.k8s.io/controller-tools/cmd/controller-gen@latest
	pip install z3-solver pytest flake8
	cd dashboard && npm install

kind-cluster:
	@echo "==> Creating local Kind cluster"
	kind create cluster --name aegis-dev --config tests/kind-config.yaml

kind-load: docker
	@echo "==> Loading images into Kind"
	kind load docker-image $(REGISTRY)/aegis-profiler:$(VERSION) --name aegis-dev
	kind load docker-image $(REGISTRY)/aegis-synthesizer:$(VERSION) --name aegis-dev
	kind load docker-image $(REGISTRY)/aegis-operator:$(VERSION) --name aegis-dev
	kind load docker-image $(REGISTRY)/aegis-dashboard:$(VERSION) --name aegis-dev

e2e-test: kind-cluster kind-load helm-install
	@echo "==> Running e2e tests"
	cd tests && go test -tags=e2e -v ./...
