# NeuralOS IPC Authentication & Authorization (auth.md)

Version: 1.0 — Last updated: 2026-08-30
Spec owner: NeuralOS Security team.

## 1. Design Goals

| Goal | Rationale |
|---|---|
| **Zero trust on the socket** | Even localhost connections must authenticate. The UDS provides no network-level isolation. |
| **No shared secrets baked in** | Capability tokens are path-based, root-owned files that can be rotated without daemon restart. |
| **Minimal surface area** | Each daemon only receives the capabilities it needs. There is no global "admin" token. |
| **Graceful degradation** | If a token expires or is revoked, the daemon falls back to safe mode (e.g., read-only config). |
| **Cross-platform** | Design works on Linux (SO_PEERCRED + file-based tokens) and is extensible to macOS/BSD. |

---

## 2. Capability Token Model

### 2.1 Token Files

Each daemon has a dedicated token file on the host filesystem:

| Daemon | Token File | Description |
|---|---|---|
| `aikd` | `/etc/neuralos/tokens/aikd.token` | LLM engine host — highest privilege, all capabilities. |
| `ai-shell` | `/etc/neuralos/tokens/ai-shell.token` | Natural language shell — can request inference, cannot load models. |
| `ai-sched` | `/etc/neuralos/tokens/ai-sched.token` | Scheduler — can adjust nice/priority, cannot execute tools. |
| `ai-fs` | `/etc/neuralos/tokens/ai-fs.token` | Semantic filesystem — can read/write user files (capped at 50 MB/s). |
| `ai-netd` | `/etc/neuralos/tokens/ai-netd.token` | Network daemon — can modify interfaces, cannot open raw sockets. |
| `ai-secmon` | `/etc/neuralos/tokens/ai-secmon.token` | Security monitor — can enforce MAC policies, can audit but not block by default. |
| `neural-desktop` | `/etc/neuralos/tokens/neural-desktop.token` | Wayland compositor — can manage windows, cannot access /etc. |

All token files are owned by `root:root` and mode `0440`. They contain a single
hex string (64 bytes = SHA-256 hash format) that the daemon reads at startup and
includes in its `AuthRequest.capability_token` field.

### 2.2 Token Format

Each file contains exactly one line:

```
a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2
```

This is the **hex-encoded SHA-256 hash** of the daemon's binary identity + compile
timestamp. The hash serves as both the capability token and an integrity check:
the daemon verifies that its own hash matches what's in the token file, and the
value is included in the `AuthRequest.capability_token` sent over the socket.

### 2.3 Token Verification Flow

When a daemon connects to `aikd.socket`:

1. Daemon reads its token file.
2. `aikd` validates that the token is **syntactically** valid (64 hex chars,
   256 bits, even-length string, no whitespace).
3. `aikd` checks that the token matches the daemon's own identity via
   `/usr/lib/aikd/verify-token-identity --token <token> --binary /usr/lib/<daemon>/<daemon-bin>`.
   This is optional but recommended for multi-binary deployments.
4. `aikd` compares the token against a **revocation list** kept in
   `/var/lib/neuralos/revoked-tokens.db` (SQLite, root-only).
5. If all checks pass, `aikd` sends back `AuthResponse(accepted=true)` and lists
   the capabilities granted for this token (see §6).
6. If any check fails, `aikd` sends `AuthResponse(accepted=false,
   error_message="<reason>)` and immediately closes the socket.

### 2.4 Token Rotation

- Tokens are rotated by root: `echo <new-hex> > /etc/neuralos/tokens/<name>.token`
- After rotation, the target daemon must be SIGHUP'd to reload its token.
- Rotated tokens are **immutable**: old tokens remain valid until explicitly
  revoked. This avoids race conditions during deployments.
- A daemon can check token freshness via an optional online check against a
  local file, but the system is designed to work fully offline.

---

## 3. Unix Domain Socket Peer Credentials

In addition to the file-based capability token, each connection carries the
peer's Unix credentials (uid, pid, pid_sender) via `SO_PEERCRED`. This provides a
baseline identity check without requiring the daemon to implement its own UID
mapping.

### 3.1 Peer Credential (kernel-provided)

When `aikd` accepts a connection on `/run/aikd/aikd.sock`:

```c
struct ucred {
    pid_t pid;        // process ID
    uid_t uid;        // user ID (effective)
    gid_t gid;        // group ID (effective)
};
```

The daemon uses this to:
- Confirm that the connecting process matches the expected user (e.g., user
  session `ai-shell@1000` should have uid=1000).
- Reject connections from `root` when connecting to user-level daemons
  (`ai-shell`, `ai-fs` user instances).
- Detect cross-UID attacks (one user's process impersonating another).

### 3.2 Credential Validation Rules

| Connection | Expected UID | Peer Credential Check |
|---|---|---|
| `aikd` | root | always accepted (no UID filtering). |
| `ai-shell` (user session) | `<connecting_uid>` must match connecting process's uid. |
| `ai-sched` (system) | root | always accepted. |
| `ai-fs` (user home) | `<connecting_uid>` must match connecting process's uid. |
| `ai-secmon` | root | always accepted. |
| `ai-netd` | root | always accepted. |
| `neural-desktop` | root (from graphical session) | accepted if DISPLAY/WAYLAND env vars present. |

If peer credential check fails, `aikd` rejects the handshake with
`AuthResponse(accepted=false, error_message="UID mismatch")`.

---

## 4. Authenticated Message Routing

Once authenticated, each connection is assigned a `connection_id` (UUID,
16 bytes, sent in `AuthResponse.connection_id`). This ID is echoed back in
every subsequent frame's `request_id` field (or as a dedicated field) so that
aikd can route responses correctly.

### 4.1 Per-Connection Capability Buckets

After auth, `aikd` grants a subset of capabilities to the connection. These
capabilities are checked on every incoming frame before dispatch:

| Capability | Allows |
|---|---|
| `run_inference` | Send `INFERENCE_REQUEST` frames. |
| `stream_tokens` | Receive `STREAM_TOKEN` frames. |
| `read_telemetry` | Receive `TELEMETRY` and `EVENT` frames. |
| `write_telemetry` | Not applicable — telemetry is aikd→subscriber only. |
| `enforce_security` | Accept `ALERT` frames; triggers `ai-secmon` enforcement actions. |
| `manage_config` | Send `CONFIG_REQUEST` frames. |
| `shutdown_daemon` | Send `CONTROL_REQUEST` with `ShutdownCmd`. |
| `reload_daemon` | Send `CONTROL_REQUEST` with `ReloadCmd`. |
| `admin` | All of the above + model swap without restart. |

Capabilities are **cumulative**: the `AuthResponse.granted_capabilities` field
lists what the connection may use. If a frame's required capability is not in
the list, the frame is silently dropped (logged at trace level).

### 4.2 Per-Daemon Capability Profiles

| Daemon | Required capabilities | Granted by default |
|---|---|---|
| `aikd` | `admin` | `admin` |
| `ai-shell` | `run_inference`, `read_telemetry` | `run_inference`, `read_telemetry` |
| `ai-sched` | `read_telemetry`, `manage_config` | `read_telemetry`, `manage_config` |
| `ai-fs` | `run_inference`, `read_telemetry` | `run_inference`, `read_telemetry` |
| `ai-netd` | `read_telemetry` | `read_telemetry` |
| `ai-secmon` | `enforce_security` | `enforce_security` |
| `neural-desktop` | `run_inference`, `read_telemetry`, `manage_config` | all three |

---

## 5. Token Revocation

Tokens can be revoked in two ways:

### 5.1 Manual Revocation

```bash
# Add a token to the revocation list (root only)
sqlite3 /var/lib/neuralos/revoked-tokens.db "INSERT OR IGNORE INTO tokens (token_hash) VALUES ('<hex>');"

# The next time the daemon connects, AuthResponse will have accepted=false.
```

### 5.2 Automatic Revocation

- On daemon package upgrade: the package manager auto-revokes the old binary's
  token and installs the new binary's token.
- On root-initiated emergency shutdown: all daemons' sockets are closed and
  their connections revoked immediately (via a control message sent to each
  daemon's control socket).

### 5.3 Revocation Check Frequency

- `aikd` checks the revocation list on **every** new connection.
- If a previously-valid token is now revoked, the connection is dropped and the
  daemon must re-auth (re-read token file, re-connect).

---

## 6. Per-Connection Capability Listing

On successful auth, `AuthResponse` includes `granted_capabilities`:

```
granted_capabilities: ["run_inference", "read_telemetry"]
```

These are the capabilities the connection may exercise. The `aikd` daemon checks
each incoming frame's required capability against this list. If the capability
is missing, the frame is dropped and logged:

```
TRACE "Dropped frame frame_type=INFERENCE_REQUEST from uid=1000 missing capability run_inference"
```

The granted capabilities can be customized per-connection via the
`capability_token` contents. For example, a test deployment might send a token
that grants `run_inference` + `shutdown_daemon` for automated test teardown.

---

## 7. Security Considerations

| Threat | Mitigation |
|---|---|
| Token file read by non-root | Token files are mode `0440` (`root:root`). Only root and the daemon process can read them. |
| Token replay (same token used from different host) | Token files are host-specific. The SHA-256 hash includes compile timestamp, so a token built on one host won't verify on another. |
| UID spoofing via `SO_PEERCRED` | UIDs are kernel-enforced and cannot be forged. However, daemons should not rely solely on peer credentials for authorization; the capability token is the primary auth mechanism. |
| Revocation window (between token revocation and daemon restart) | The revocation list is checked on every new connection. Existing connections are kept alive until they naturally close, but no new connections with the revoked token are allowed. |
| Token file exposure via side-channel | All token files are under `/etc/neuralos/tokens/` which is mounted `nosuid,nodev` via systemd. No executable binaries are placed there. |

---

## 8. CLI Reference (aikdctl)

The `aikdctl` utility provides token management:

```bash
# List all token files
aikdctl tokens list

# Rotate a token
aikdctl tokens rotate ai-shell

# Revoke a token (and immediately invalidate active connections)
aikdctl tokens revoke ai-secmon

# Validate a token against the running daemon
aikdctl tokens validate /run/aikd/aikd.sock /etc/neuralos/tokens/ai-shell.token
```