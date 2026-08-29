#!/usr/bin/env bash
#
# NeuralOS Test Runner
#
# Usage:
#   ./run_tests.sh [unit|integration|e2e|all] [daemon]
#
# Examples:
#   ./run_tests.sh unit              # Run all unit tests
#   ./run_tests.sh integration ai-shell  # Run ai-shell integration tests
#   ./run_tests.sh all             # Run all tests
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
TESTS_DIR="$ROOT_DIR/tests"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Defaults
TEST_LEVEL="${1:-all}"
TARGET_DAEMON="${2:-}"

# Counters
TOTAL=0
PASSED=0
FAILED=0

log_info() { echo -e "${BLUE}[INFO]${NC} $*"; }
log_pass() { echo -e "${GREEN}[PASS]${NC} $*"; }
log_fail() { echo -e "${RED}[FAIL]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }

# Ensure we're in the right directory
cd "$ROOT_DIR"

# ============================================================================
# Setup
# ============================================================================

setup() {
    log_info "Setting up test environment..."

    # Create test runtime directories
    mkdir -p /tmp/neuralos-test/{run,sock,shm,journal}

    # Create test token files
    mkdir -p /tmp/neuralos-test/tokens
    for daemon in aikd ai-shell ai-sched ai-fs ai-netd ai-secmon ai-syslogd neural-desktop; do
        echo "a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2" \
            > "/tmp/neuralos-test/tokens/${daemon}.token"
    done

    log_info "Test environment ready"
}

# ============================================================================
# Rust Tests
# ============================================================================

run_rust_tests() {
    local test_type="${1:-unit}"
    local daemon="${2:-}"

    log_info "Running Rust tests ($test_type)..."

    if [[ ! -f "tests/rust/Cargo.toml" ]]; then
        log_warn "Rust test Cargo.toml not found"
        return
    fi

    cd "$TESTS_DIR/rust"

    # Build tests
    if ! cargo test --no-run 2>&1 | tail -5; then
        log_fail "Rust test build failed"
        return 1
    fi

    # Run tests
    local test_filter=""
    case "$test_type" in
        unit)
            test_filter="--test-unit "
            ;;
        integration)
            test_filter="--test-integration "
            ;;
        performance)
            test_filter="--test-performance "
            ;;
    esac

    if [[ -n "$daemon" ]]; then
        test_filter="$test_filter $daemon"
    fi

    # Run and capture output
    local output
    output=$(cargo test $test_filter 2>&1) || true

    # Parse results
    echo "$output"

    local test_count
    test_count=$(echo "$output" | grep -cE "test result: ok|test result: FAILED" || true)
    local passed
    passed=$(echo "$output" | grep -c "test result: ok" || true)
    local failed
    failed=$(echo "$output" | grep -c "test result: FAILED" || true)

    TOTAL=$((TOTAL + test_count))
    PASSED=$((PASSED + passed))
    FAILED=$((FAILED + failed))

    if [[ $failed -gt 0 ]]; then
        log_fail "$failed Rust test(s) failed"
    else
        log_pass "All Rust tests passed"
    fi
}

# ============================================================================
# Python Tests
# ============================================================================

run_python_tests() {
    local test_type="${1:-unit}"

    log_info "Running Python tests ($test_type)..."

    if [[ ! -d "tests/python" ]]; then
        log_warn "Python test directory not found"
        return
    fi

    cd "$TESTS_DIR/python"

    # Check for pytest
    if ! command -v pytest &> /dev/null; then
        log_warn "pytest not found, installing..."
        pip install pytest pytest-cov pytest-asyncio 2>/dev/null || true
    fi

    # Run pytest
    local args="-v --tb=short"
    [[ "$test_type" == "unit" ]] && args="$args -m unit"
    [[ "$test_type" == "integration" ]] && args="$args -m integration"

    if pytest $args 2>&1; then
        log_pass "Python tests passed"
        PASSED=$((PASSED + 1))
    else
        log_fail "Python tests failed"
        FAILED=$((FAILED + 1))
    fi
    TOTAL=$((TOTAL + 1))
}

# ============================================================================
# TypeScript Tests
# ============================================================================

run_typescript_tests() {
    log_info "Running TypeScript tests..."

    if [[ ! -d "tests/typescript" ]]; then
        log_warn "TypeScript test directory not found"
        return
    fi

    cd "$TESTS_DIR/typescript"

    if ! command -v npm &> /dev/null; then
        log_warn "npm not found, skipping TypeScript tests"
        return
    fi

    npm install 2>/dev/null || true
    npm test 2>&1 || log_fail "TypeScript tests failed"
}

# ============================================================================
# IPC Integration Tests
# ============================================================================

run_ipc_tests() {
    log_info "Running IPC integration tests..."

    # These test the actual socket protocol
    if [[ -f "tests/rust/target/debug/test-ipc_integration" ]]; then
        ./tests/rust/target/debug/test-ipc_integration
    else
        log_warn "IPC integration test binary not found"
    fi
}

# ============================================================================
# E2E Tests
# ============================================================================

run_e2e_tests() {
    log_info "Running end-to-end tests..."

    if [[ ! -d "tests/e2e" ]]; then
        log_warn "E2E test directory not found"
        return
    fi

    for test_script in tests/e2e/*.sh; do
        if [[ -x "$test_script" ]]; then
            log_info "Running: $(basename $test_script)"
            if bash "$test_script"; then
                log_pass "$(basename $test_script) passed"
                PASSED=$((PASSED + 1))
            else
                log_fail "$(basename $test_script) failed"
                FAILED=$((FAILED + 1))
            fi
            TOTAL=$((TOTAL + 1))
        fi
    done
}

# ============================================================================
# Cleanup
# ============================================================================

cleanup() {
    log_info "Cleaning up test environment..."
    rm -rf /tmp/neuralos-test
}

# ============================================================================
# Main
# ============================================================================

main() {
    echo "=============================================="
    echo "  NeuralOS Test Suite"
    echo "  Level: $TEST_LEVEL"
    [[ -n "$TARGET_DAEMON" ]] && echo "  Daemon: $TARGET_DAEMON"
    echo "=============================================="

    setup

    case "$TEST_LEVEL" in
        unit)
            run_rust_tests unit "$TARGET_DAEMON"
            run_python_tests unit
            ;;
        integration)
            run_rust_tests integration "$TARGET_DAEMON"
            run_python_tests integration
            run_ipc_tests
            ;;
        e2e)
            run_e2e_tests
            ;;
        all)
            run_rust_tests unit "$TARGET_DAEMON"
            run_rust_tests integration "$TARGET_DAEMON"
            run_python_tests unit
            run_python_tests integration
            run_ipc_tests
            run_e2e_tests
            ;;
        *)
            echo "Unknown test level: $TEST_LEVEL"
            echo "Usage: $0 [unit|integration|e2e|all] [daemon]"
            exit 1
            ;;
    esac

    # Summary
    echo ""
    echo "=============================================="
    echo "  Test Summary"
    echo "=============================================="
    echo -e "  Total:  ${BLUE}$TOTAL${NC}"
    echo -e "  Passed: ${GREEN}$PASSED${NC}"
    echo -e "  Failed: ${RED}$FAILED${NC}"
    echo "=============================================="

    if [[ $FAILED -gt 0 ]]; then
        log_fail "Some tests failed"
        cleanup
        exit 1
    else
        log_pass "All tests passed!"
        cleanup
        exit 0
    fi
}

# Trap for cleanup on exit
trap cleanup EXIT

main "$@"
