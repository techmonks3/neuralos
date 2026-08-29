# NeuralOS IPC Framing Protocol (aikd ↔ subsystems)

Version: 1.0 — Last updated: 2026-08-30
Spec owner: NeuralOS Architecture team.

## 1. Overview

All AI subsystems (ai-shell, ai-sched, ai-fs, ai-netd, ai-secmon, ai-syslogd,
neural-desktop) communicate through the **AI Kernel Daemon (aikd)** using two
transports:

| Transport | Path | Purpose |
|---|---|---|
| Unix domain socket (stream) | `/run/aikd/aikd.sock` | RPC, control, auth, small messages |
| Shared memory ring buffer | `/run/aikd/aikd.shm` | Zero-copy large payloads (logits, embeddings, batches) |

Both are created by aikd on startup (see `aikd.service` → `ExecStartPre`).

---

## 2. Binary Frame Header (Socket)

Every message on the Unix domain socket is a length-prefixed binary frame:

```
┌─────────────────────────────────────────────────────────────────┐
│  MAGIC (4) │ VER (1) │ TYPE (1) │ FLAGS (2) │ STREAM_ID (4)   │
│ ─────────────────────────────────────────────────────────────── │
│  REQUEST_ID (16, UUID) │ RESERVED (4) │ PAYLOAD_LEN (4)       │
│ ─────────────────────────────────────────────────────────────── │
│  PAYLOAD (PAYLOAD_LEN bytes)                                     │
└─────────────────────────────────────────────────────────────────┘
```

All multi-byte fields are **big-endian** (network byte order).

| Offset | Field | Size | Type | Description |
|---|---|---|---|---|
| 0 | `magic` | 4 bytes | `[4]u8` | `0x4E41494F` = ASCII `"NAIO"` (NeuralOS AI Overlay). Validates stream. |
| 4 | `version` | 1 byte | `u8` | Protocol version. Currently `1`. |
| 5 | `frame_type` | 1 byte | `u8` | Message type — see §3. |
| 6 | `flags` | 2 bytes | `u16` | Bitmask — see §4. |
| 8 | `stream_id` | 4 bytes | `u32` | Per-connection stream ID for multiplexing. `0` = control. |
| 12 | `request_id` | 16 bytes | `UUID` | Raw 128-bit UUID (no hyphens). Links request→response. All zeros for unsolicited frames. |
| 28 | `reserved` | 4 bytes | `u32` | `0`. Reserved for future use. |
| 32 | `payload_len` | 4 bytes | `u32` | Number of payload bytes following the header. |
| 36 | `payload` | `payload_len` | `[N]u8` | Schema-dependent serialized payload. |

**Total fixed header: 32 bytes.**

### Maximum sizes

- Max payload: **16 MiB** (16,777,216 bytes) per frame.
- If a payload exceeds 16 MiB, the sender must use the **shared memory path**
  and send a small SHM pointer frame instead (see §6).

### Why not Protobuf `frame` wrapper?

We deliberately use a **raw binary header** before the schema payload, not a
protobuf envelope. This allows zero-copy peeking (read only the 32-byte header
to dispatch the frame) and avoids a redundant length varint from Protobuf.

---

## 3. Frame Types

| Value | Name | Direction | Schema | Description |
|---|---|---|---|---|
| `0x01` | `HANDSHAKE` | ↔ bidirectional | `AuthRequest` / `AuthResponse` (protobuf) | Connection setup & auth. |
| `0x02` | `INFERENCE_REQUEST` | client → aikd | `InferenceRequest` (protobuf) | Request LLM inference. |
| `0x03` | `INFERENCE_RESPONSE` | aikd → client | `InferenceResponse` (protobuf) | Complete (non-streaming) reply. |
| `0x04` | `INFERENCE_CANCEL` | client → aikd | `InferenceCancel` (protobuf) | Abort an in-flight inference. |
| `0x05` | `STREAM_TOKEN` | aikd → client | Custom binary (§5) | Single token in a streaming reply. |
| `0x06` | `TELEMETRY` | aikd → subscriber | `TelemetryFrame` (Avro) | Continuous event stream. |
| `0x07` | `TELEMETRY_SUBSCRIBE` | client → aikd | `TelemetryRequest` (protobuf) | Subscribe/unsubscribe to topics. |
| `0x08` | `ALERT` | aikd → subscriber | `Alert` (Avro) | High-priority security/anomaly alert. |
| `0x09` | `CONFIG_REQUEST` | client → aikd | `ConfigRequest` (protobuf) | Change runtime parameter. |
| `0x0A` | `CONFIG_RESPONSE` | aikd → client | `ConfigResponse` (protobuf) | Config change acknowledgment. |
| `0x0B` | `CONTROL_REQUEST` | client → aikd | `ControlRequest` (protobuf) | Shutdown, reload, health check. |
| `0x0C` | `CONTROL_RESPONSE` | aikd → client | `ControlResponse` (protobuf) | Control command reply. |
| `0x0D` | `EVENT` | daemon → aikd | `SubsystemEvent` (Avro) | Lifecycle event (startup, reload, error). |
| `0x0E` | `SHM_PTR` | ↔ bidirectional | `SHMFrameRef` (protobuf) | Points to data in the shared-memory ring. |

---

## 4. Flags

Bitmask in the `flags` field of the header:

| Bit | Name | Meaning |
|---|---|---|
| 0 | `STREAM` | Frame is part of a multi-frame streaming sequence. |
| 1 | `NO_ACK` | No acknowledgment expected — fire-and-forget (used for `EVENT`, `TELEMETRY`). |
| 2 | `COMPRESSED` | Payload is gzip-compressed. |
| 3 | `URGENT` | High-priority — delivered before queued messages (used for `ALERT`, `SHUTDOWN`). |
| 4–15 | *reserved* | Set to `0`. |

---

## 5. STREAM_TOKEN Frame (Custom Binary)

For streaming inference (used by ai-shell for conversational NL→bash), aikd
sends `STREAM_TOKEN` frames with a compact 16-byte sub-header followed by
UTF-8 token text.

```
┌──────────────────────────────────────────┐
│ request_id (16B) │ token_index (4) │ fl │
├──────────────────────────────────────────┤
│ token_len (2) │ token_text (N bytes)    │
├──────────────────────────────────────────┤
│ logprob (4B f32, if HAS_LOGPROB)        │
├──────────────────────────────────────────┤
│ finish_len (1B) │ finish_reason (N)      │
└──────────────────────────────────────────┘
```

| Offset | Field | Size | Notes |
|---|---|---|---|
| 0 | `request_id` | 16 bytes | Raw UUID from the `INFERENCE_REQUEST`. |
| 16 | `token_index` | 4 bytes | Zero-based index in the stream. |
| 20 | `flags` | 1 byte | Bit 0 = `HAS_LOGPROB`, Bit 1 = `IS_FINAL`. |
| 21 | `token_len` | 2 bytes | Length of UTF-8 token text. |
| 23 | `token_text` | `token_len` bytes | The actual token delta. |
| 23+len | `logprob` | 4 bytes | IEEE 754 float, only if `HAS_LOGPROB`. |
| after | `finish_len` | 1 byte | Length of finish-reason string. |
| +1 | `finish_reason` | `finish_len` bytes | `"stop"`, `"length"`, `"tool_use"`, or `""`. |

If `IS_FINAL` is set, `token_text` may be empty and `finish_reason` is
populated. This marks the end of the stream.

---

## 6. Shared Memory Ring Protocol

For payloads exceeding 16 MiB, aikd exposes a shared memory region.

### 6.1 Layout

```
┌────────────────────────────────┐
│ SHM Control Block (1 MiB)      │
├────────────────────────────────┤
│ Ring Buffer (63 MiB)           │
└────────────────────────────────┘
```

### 6.2 Control Block

```c
struct shm_ctrl_block {
    uint32_t magic;              // 0x53484D43 ("SHMC")
    uint32_t version;             // 1
    uint64_t shm_size;            // total region size in bytes
    uint64_t ring_offset;         // offset where ring buffer starts
    uint64_t ring_size;           // ring buffer size
    atomic_uint64_t ring_write;   // producer writes index
    atomic_uint64_t ring_read;    // consumer reads index
    uint8_t  reserved[4055];     // padding to 4192 bytes per slot
};
```

### 6.3 Ring Slot (4096 bytes each)

```
┌────────────────────────────────────────────────┐
│ magic (4B "SHMF") │ type (1B) │ reserved (3B)│
├────────────────────────────────────────────────┤
│ size (4B) │ request_id (16B)                   │
├────────────────────────────────────────────────┤
│ CRC32 (4B) │ payload (4064B max)              │
└────────────────────────────────────────────────┘
```

- `type`: `0=TENSOR`, `1=EMBEDDING`, `2=BATCH`, `3=TEXT`.
- `request_id`: matches the originating `INFERENCE_REQUEST`.

### 6.4 SHM_PTR Frame

Instead of a socket payload, the sender writes data into an SHM slot and
sends a socket frame with `frame_type` = the real payload type and `flags` bit 4
set (`SHM_PTR`). The socket payload is the slot index (4 bytes) + slot magic (4B).

---

## 7. Multiplexing

- Each client opens **one** Unix domain socket connection per daemon instance.
- `stream_id = 0` is reserved for control frames (`HANDSHAKE`,
  `TELEMETRY_SUBSCRIBE`, `CONFIG_REQUEST`, `CONTROL_REQUEST`).
- For inference, the client assigns an ephemeral `stream_id > 0`.
- `request_id` (UUID) provides end-to-end correlation. It is the authoritative
  correlation mechanism; `stream_id` is an optimization for single-connection
  ordering.

### Stream State Machine

```
client                 aikd
  |     HANDSHAKE      |
  |<───────────────────|
  |  INFERENCE_REQUEST |
  | ──────────────────>|
  |  STREAM_TOKEN × N  |   (if stream=true)
  | <──────────────────|
  |  INFERENCE_RESPONSE|   (if stream=false)
  | <──────────────────|
```

---

## 8. Backpressure & Flow Control

- The socket uses `SO_SNDBUF`/`SO_RCVBUF` set to 64 KiB (aikd default).
- aikd maintains a global in-flight inference budget (default: 8 concurrent
  contexts per model). Excess `INFERENCE_REQUEST` frames are queued (max 128
  entries). If the queue is full, the socket is closed with `ECONNRESET`.
- Telemetry frames (`TELEMETRY`, `EVENT`, `ALERT`) are fire-and-forget; if the
  subscriber's socket buffer is full, they are silently dropped (traced).
- SHM ring slots are allocated with a mutex; if no slots are available, the
  caller falls back to socket transport with a `COMPRESSED` flag.

---

## 9. Error Handling

| Condition | Behavior |
|---|---|
| Invalid magic bytes | Connection closed with `EPROTO`. |
| Unknown `frame_type` | Frame skipped; a `CONTROL_RESPONSE` with error is sent. |
| Schema deserialization failure | Frame skipped; connection logged. |
| Unknown `request_id` on response | Logged at trace level; silently discarded. |
| Unauthorized frame type for this connection | `CONTROL_RESPONSE` with `AUTH_FAILED` reason sent. |

---

## 10. Wire Compatibility

- **Version 1** uses the header format in §2 and schemas in
  `ipc/schemas/proto/neuralos.proto` + `ipc/schemas/avro/`.
- **Backward compatibility**: new frame types use reserved range `0xF0–0xFF`.
- **Forward compatibility**: receivers MUST skip unknown `frame_type` values
  (after reading `payload_len` to correctly frame-skip).
- **Schema evolution**: protobuf fields use `reserved` for removed fields.
  Avro schemas are stored alongside a 4-byte xxhash32 writer fingerprint.