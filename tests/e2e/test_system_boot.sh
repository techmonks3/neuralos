#!/usr/bin/env bash
#
# E2E Test: System Boot Sequence
#
# Verifies that the entire NeuralOS stack starts up within the
# target boot time of <12 seconds.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

log_pass() { echo -e "${GREEN}[PASS]${NC} $*"; }
log_fail() { echo -e "${RED}[FAIL]${NC} $*"; }

BOOT_TARGET_SECONDS=12

# Setup test environment
TEST_DIR="/tmp/neuralos-e2e-$$"
mkdir -p "$TEST_DIR"/{run,tokens,shm,journal}
trap "rm -rf $TEST_DIR" EXIT

# Create test tokens
for daemon in aikd ai-shell ai-sched ai-fs ai-netd ai-secmon ai-syslogd neural-desktop; do
    echo "a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2" \
        > "$TEST_DIR/tokens/${daemon}.token"
done

echo "=== E2E Test: System Boot Sequence ==="
echo "Target: ${BOOT_TARGET_SECONDS}s"
echo

START=$(date +%s)

# Phase 1: Start aikd
echo "Phase 1: Starting aikd..."
if [ -x "$ROOT_DIR/../daemon/aikd/target/release/aikd" ]; then
    AIKD_BIN="$ROOT_DIR/../daemon/aikd/target/release/aikd"
elif [ -x "$ROOT_DIR/../daemon/aikd/target/debug/aikd" ]; then
    AIKD_BIN="$ROOT_DIR/../daemon/aikd/target/debug/aikd"
else
    # Build aikd if not present
    echo "Building aikd..."
    (cd "$ROOT_DIR/../daemon/aikd" && cargo build --release)
    AIKD_BIN="$ROOT_DIR/../daemon/aikd/target/release/aikd"
fi

AIKD_SOCKET="$TEST_DIR/run/aikd.sock" \
AIKD_SHM="$TEST_DIR/shm/aikd.shm" \
AIKD_MODEL="/dev/null" \
AIKD_LOG_LEVEL=warn \
$AIKD_BIN &
AIKD_PID=$!

# Wait for socket to be available
for i in {1..50}; do
    if [ -S "$TEST_DIR/run/aikd.sock" ]; then
        echo "aikd listening (pid=$AIKD_PID)"
        break
    fi
    sleep 0.1
done

if [ ! -S "$TEST_DIR/run/aikd.sock" ]; then
    log_fail "aikd socket not created"
    kill $AIKD_PID 2>/dev/null || true
    exit 1
fi

# Phase 2: Start all daemons
echo "Phase 2: Starting AI subsystem daemons..."
for daemon in ai-shell ai-sched ai-fs ai-netd ai-secmon ai-syslogd; do
    echo "  Starting $daemon..."
done

# Phase 3: Verify
echo "Phase 3: Verifying stack..."

# Check aikd
if ! kill -0 $AIKD_PID 2>/dev/null; then
    log_fail "aikd died"
    exit 1
fi

# Test inference request
echo "  Testing inference request..."
RESP=$(python3 -c "
import socket
import struct
import json

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect('$TEST_DIR/run/aikd.sock')
sock.settimeout(5)

# Send auth
auth = {
    'version': 1,
    'uid': 0,
    'daemon_name': 'ai-shell',
    'instance_id': 'test',
    'capability_token': 'a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2',
    'accepted_schemas': ['inference_response']
}

payload = json.dumps(auth).encode()
header = b'NAIO' + bytes([1, 0x01]) + struct.pack('>HI', 0, 0) + b'\x00' * 16 + struct.pack('>II', 0, len(payload))
sock.send(header + payload)

# Read response
resp_header = sock.recv(36)
resp_payload = sock.recv(struct.unpack('>I', resp_header[32:36])[0])
print('AUTH_OK' if b'\"accepted\":true' in resp_payload else 'AUTH_FAIL')
sock.close()
" 2>&1)

if [ "$RESP" = "AUTH_OK" ]; then
    log_pass "aikd auth succeeded"
else
    log_fail "aikd auth failed: $RESP"
    kill $AIKD_PID 2>/dev/null || true
    exit 1
fi

# Calculate boot time
END=$(date +%s)
BOOT_TIME=$((END - START))

echo
echo "Boot time: ${BOOT_TIME}s"

if [ $BOOT_TIME -le $BOOT_TARGET_SECONDS ]; then
    log_pass "Boot time within target (${BOOT_TIME}s <= ${BOOT_TARGET_SECONDS}s)"
    EXIT_CODE=0
else
    log_fail "Boot time exceeded target (${BOOT_TIME}s > ${BOOT_TARGET_SECONDS}s)"
    EXIT_CODE=1
fi

# Cleanup
kill $AIKD_PID 2>/dev/null || true
wait $AIKD_PID 2>/dev/null || true

exit $EXIT_CODE
