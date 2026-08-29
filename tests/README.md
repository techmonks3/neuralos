# NeuralOS Test Suite

Production-ready testing infrastructure for NeuralOS, covering unit tests,
integration tests, and end-to-end scenarios.

## Quick Start

```bash
# Run all tests
./scripts/run_tests.sh all

# Run only unit tests
./scripts/run_tests.sh unit

# Run integration tests for a specific daemon
./scripts/run_tests.sh integration ai-shell

# Run with Docker
docker compose -f docker-compose.test.yml run test-all
```

## Test Structure

```
tests/
├── README.md                    # This file
├── Dockerfile.test             # Multi-stage Docker image for all test types
├── docker-compose.test.yml     # Compose file for test environments
├── scripts/
│   └── run_tests.sh           # Main test runner
├── rust/                       # Rust unit + integration tests
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs             # Test utilities
│       ├── ipc_framing_tests.rs
│       ├── ipc_auth_tests.rs
│       ├── ipc_inference_tests.rs
│       ├── daemon_tests.rs
│       ├── performance_tests.rs
│       └── ipc_integration_tests.rs
├── python/                     # Python unit tests
│   ├── pytest.ini
│   ├── test_ai_fs.py
│   └── test_neuralshell.py
├── typescript/                # TypeScript tests
│   ├── package.json
│   ├── tsconfig.json
│   ├── jest.config.js
│   └── src/
│       ├── types.ts
│       └── types.test.ts
├── e2e/                       # End-to-end test scenarios
│   └── test_system_boot.sh
└── .github/
    └── workflows/
        └── test.yml            # GitHub Actions CI configuration
```

## Test Levels

### Unit Tests (`unit`)

Fast, isolated tests that verify individual components:

```bash
./scripts/run_tests.sh unit
```

| Language | Coverage | Command |
|---|---|---|
| Rust | IPC framing, auth, inference protocol | `cargo test --lib` |
| Python | ai-fs semantic search, BM25 scoring | `pytest tests/python/` |
| TypeScript | NeuralShell types, API contracts | `npm test` |

### Integration Tests (`integration`)

Tests that verify daemon-to-daemon communication and the IPC layer:

```bash
./scripts/run_tests.sh integration
```

- **IPC Handshake**: Full socket handshake with mock aikd
- **Inference Flow**: Request → Response round-trip
- **Multi-client**: 64 concurrent connections
- **Auth Validation**: Token format, capability grants, UID matching
- **Schema Compatibility**: Protobuf/Avro schema evolution

### End-to-End Tests (`e2e`)

Full system tests that exercise the complete stack:

```bash
./scripts/run_tests.sh e2e
```

- **System Boot**: Full boot within 12s target
- **Daemon Lifecycle**: Start, stop, restart sequences
- **IPC Stress**: High-throughput telemetry, burst alerts

## Performance Targets

| Metric | Target | Test |
|---|---|---|
| Frame encode/decode | <10μs | `test_frame_header_*_latency` |
| Telemetry throughput | ≥1000 msg/s | `test_telemetry_sustained_throughput` |
| Semantic search | <200ms | `test_semantic_search_latency` |
| Inference P99 | <500ms | `test_inference_latency_p50_p99` |
| System boot | ≤12s | `test_boot_time_simulation` |

## CI/CD

Tests run automatically on every push via GitHub Actions:

```yaml
# .github/workflows/test.yml
on: [push, pull_request]
jobs:
  rust-unit-tests:  runs-on: ubuntu-latest  steps: ...
  python-unit-tests: ...
  typescript-tests: ...
  rust-integration: ...
  e2e-tests: ...
  security-scan: ...
```

### Local CI

```bash
# Run full CI locally (requires Docker)
docker compose -f tests/docker-compose.test.yml run test-all
```

## Test Fixtures

Test fixtures are stored in `tests/fixtures/`:

```
fixtures/
├── tokens/                    # Test capability tokens
│   ├── aikd.token
│   ├── ai-shell.token
│   └── ...
├── certs/                    # TLS certificates for mTLS
│   └── server.crt
└── models/                   # Mini test models (if available)
    └── mini-model.gguf
```

Tokens are 64-character lowercase hex strings:
```
a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2
```

## Debugging Tests

```bash
# Run with verbose output
RUST_LOG=debug ./scripts/run_tests.sh unit

# Run single test
cargo test -- test_frame_header_roundtrip_basic

# Attach debugger (Rust)
cargo test --test ipc_framing_tests -- --nocapture

# Python debug mode
pytest tests/python/test_ai_fs.py -v -s --tb=long

# Docker shell for debugging
docker compose -f docker-compose.test.yml run --rm test-base /bin/bash
```

## Coverage Requirements

| Component | Minimum Coverage |
|---|---|
| IPC Framing | 90% |
| IPC Auth | 85% |
| IPC Inference | 80% |
| ai-fs Search | 75% |
| ai-shell Translation | 70% |

## Adding New Tests

### Rust

```rust
// tests/rust/src/my_new_tests.rs
use neuralos_tests::harness;

#[test]
fn test_my_feature() {
    harness::setup();
    // test code
}
```

Add to `Cargo.toml`:
```toml
[[test]]
name = "my_new_tests"
path = "src/my_new_tests.rs"
```

### Python

```python
# tests/python/test_my_feature.py
import pytest

def test_my_feature():
    # test code
```

### TypeScript

```typescript
// tests/typescript/src/my-feature.test.ts
describe('MyFeature', () => {
  test('works', () => { ... });
});
```

## Docker Testing

Build the test image:
```bash
docker build -f tests/Dockerfile.test --target test-all -t neuralos-test .
```

Run specific test stage:
```bash
docker build -f tests/Dockerfile.test --target rust-unit -t neuralos-rust-test .
docker run --rm neuralos-rust-test
```

## Continuous Integration Environment Variables

| Variable | Default | Description |
|---|---|---|
| `CI` | `false` | Enable CI mode (no interactive prompts) |
| `RUST_LOG` | `info` | Logging level |
| `TEST_TIMEOUT` | `30` | Per-test timeout in seconds |
| `AIKD_SOCKET` | `/run/aikd/aikd.sock` | Socket path for tests |
| `COVERAGE_THRESHOLD` | `70` | Minimum coverage percentage |

## Test Runner Options

```bash
./scripts/run_tests.sh [unit|integration|e2e|all] [daemon]

Options:
  unit         Run only unit tests
  integration  Run only integration tests
  e2e         Run only end-to-end tests
  all         Run all test levels (default)

  daemon       Optional: filter by daemon name (e.g., ai-shell)
```

## Success Criteria

All tests must pass for a PR to be merged:
- ✅ All unit tests pass
- ✅ All integration tests pass
- ✅ All E2E tests pass
- ✅ Coverage meets minimum thresholds
- ✅ No new clippy warnings
- ✅ Security scan passes (no critical CVEs)
