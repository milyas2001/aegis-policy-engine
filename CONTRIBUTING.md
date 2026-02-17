# Contributing to AEGIS

Thank you for your interest in contributing to AEGIS. This guide will help you get started with development, testing, and submitting changes.

---

## Table of Contents

- [Prerequisites](#prerequisites)
- [Development Setup](#development-setup)
- [Building](#building)
- [Testing](#testing)
- [Code Style](#code-style)
- [Commit Convention](#commit-convention)
- [Pull Request Process](#pull-request-process)
- [Issue Guidelines](#issue-guidelines)
- [Community](#community)

---

## Prerequisites

AEGIS spans multiple languages and subsystems. You will need the following installed on your development machine:

| Tool | Minimum Version | Purpose |
|------|----------------|---------|
| Linux kernel | 5.15+ | eBPF support (BTF, CO-RE) |
| Rust | 1.77+ | Profiler (libbpf-rs userspace) |
| Go | 1.22+ | Synthesizer, Operator |
| Python | 3.11+ | Z3 formal verification |
| Node.js | 20+ | Dashboard (React + D3.js) |
| clang / LLVM | 15+ | eBPF C program compilation |
| Kubernetes | 1.28+ | Deployment target |
| Docker or Podman | latest | Container builds |
| Helm | 3.x | Chart deployment |
| Kind | latest | Local E2E testing clusters |

> **Note:** eBPF development and testing requires a Linux environment with kernel 5.15 or later. macOS and Windows users should use a Linux VM or WSL2.

---

## Development Setup

```bash
# Clone the repository
git clone https://github.com/milyas2001/aegis.git
cd aegis

# Install all development dependencies (Rust toolchain, Go modules,
# Python venv with Z3, Node packages, eBPF build tools)
make dev-setup

# Build every component
make all
```

The `make dev-setup` target handles:

- Rust toolchain installation via rustup
- Go module download
- Python virtual environment creation with Z3 solver
- Node.js dependency installation for the dashboard
- Verification that clang/LLVM is available for eBPF compilation

---

## Building

```bash
# Build all components
make all

# Build individual components
make ebpf          # Compile eBPF C programs
make profiler      # Build Rust profiler
make synthesizer   # Build Go synthesizer
make operator      # Build Go operator
make dashboard     # Build React dashboard

# Build container images
make docker-build
```

---

## Testing

### Run the Full Test Suite

```bash
make test
```

### Component-Specific Tests

```bash
# Rust profiler unit tests
cargo test --manifest-path profiler/Cargo.toml --lib

# Go synthesizer tests (with race detection)
cd synthesizer && go test ./... -v -race

# Go operator tests (with race detection)
cd operator && go test ./... -v -race

# Python Z3 verifier tests
cd synthesizer/internal/verifier && python -m pytest test_verifier.py -v

# Dashboard build verification
cd dashboard && npm run build
```

### E2E Testing with Kind

End-to-end tests deploy AEGIS into a local Kind cluster and exercise the full profiling-to-policy pipeline:

```bash
# Create a Kind cluster with the required configuration
make kind-cluster

# Run the E2E test suite
make e2e-test
```

### Test Coverage

- Aim for **80%+ coverage** on new code.
- All policy generators must have corresponding test cases.
- Z3 verification tests must cover liveness, consistency, and compliance properties.

---

## Code Style

Each language in the project has its own formatting and linting requirements. CI enforces all of these automatically.

### Rust

```bash
# Format code
cargo fmt --manifest-path profiler/Cargo.toml

# Run linter
cargo clippy --manifest-path profiler/Cargo.toml -- -D warnings
```

### Go

```bash
# Format code
gofmt -w synthesizer/ operator/

# Run linter
golangci-lint run ./synthesizer/... ./operator/...
```

### Python

```bash
# Format code
black synthesizer/internal/verifier/

# Type checking
mypy synthesizer/internal/verifier/

# Lint
ruff check synthesizer/internal/verifier/
```

### TypeScript

```bash
# Lint
cd dashboard && npx eslint src/

# Type check
cd dashboard && npx tsc --noEmit
```

---

## Commit Convention

This project follows [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/). Every commit message must match this format:

```
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

### Types

| Type | Description |
|------|-------------|
| `feat` | A new feature |
| `fix` | A bug fix |
| `docs` | Documentation-only changes |
| `style` | Formatting, missing semicolons, etc. (no code change) |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf` | Performance improvement |
| `test` | Adding or updating tests |
| `build` | Build system or external dependency changes |
| `ci` | CI/CD configuration changes |
| `chore` | Other changes that don't modify src or test files |

### Scopes

Use the component name as the scope: `ebpf`, `profiler`, `synthesizer`, `verifier`, `operator`, `dashboard`, `deploy`, `ci`.

### Examples

```
feat(profiler): add DNS query name extraction from cgroup_skb
fix(verifier): correct Z3 encoding for conditional seccomp rules
docs(readme): update quick start with Helm values
test(synthesizer): add fuzz tests for CiliumNetworkPolicy generator
ci: add arm64 cross-compilation to release workflow
```

---

## Pull Request Process

1. **Fork the repository** and create a feature branch from `main`:
   ```bash
   git checkout -b feat/my-feature main
   ```

2. **Make your changes.** Keep commits atomic and follow the commit convention above.

3. **Run the full test suite** before submitting:
   ```bash
   make test
   ```

4. **Run linters** for every language you touched:
   ```bash
   cargo fmt --check --manifest-path profiler/Cargo.toml
   cargo clippy --manifest-path profiler/Cargo.toml -- -D warnings
   cd synthesizer && go vet ./...
   cd dashboard && npx eslint src/
   ```

5. **Open a Pull Request** against `main`. Fill out the PR template completely.

6. **Requirements for merge:**
   - All CI checks pass (build, test, lint)
   - At least one maintainer approval
   - No unresolved review comments
   - Branch is up to date with `main`

7. **After merge,** the branch will be deleted automatically.

---

## Issue Guidelines

- **Bug reports:** Use the bug report issue template. Include your OS, kernel version, Rust/Go/Python versions, Kubernetes version, and steps to reproduce.
- **Feature requests:** Use the feature request template. Describe the use case and proposed solution.
- **Security vulnerabilities:** Do **not** open a public issue. See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

---

## Community

- **Discussions:** Use [GitHub Discussions](https://github.com/milyas2001/aegis/discussions) for questions and ideas.
- **Code of Conduct:** All participants must follow our [Code of Conduct](CODE_OF_CONDUCT.md).

Thank you for helping make Kubernetes security autonomous and verifiable.
