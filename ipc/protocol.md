# NeuralOS IPC Protocol Reference

Version: 1.0 — Last updated: 2026-08-30
Spec owner: NeuralOS Architecture team.

## 1. Introduction

The NeuralOS IPC (Inter-Process Communication) system defines the contract
between the AI Kernel Daemon (aikd) and all AI subsystem daemons.

All communication uses a **Unix domain socket** (`/run/aikd/aikd.sock`) with
binary framing and an optional **shared memory ring** for large payloads.

## 2. Protocol Layers

| Layer | Location | Content |
|---|---|---|
| **Transport** | Linux kernel | Unix domain socket + mmap'd ring buffer |
| **Framing** | `ipc/framing.md` | 32-byte header + variable-length payload |
| **Serialization** | `ipc/schemas/proto/neuralos.proto` (protobuf) and `ipc/schemas/avro/` (Avro) | Typed request/response messages |
| **Authentication** | `ipc/auth.md` | Capability tokens, peer credentials, revocation |

## 3. Key Protocols

### 3.1 Handshake

A new connection begins with an `AuthRequest` (protobuf, frame_type=0x01).

| Field | Required? | Description |
|---|---|---|
| `version` | Yes | Client protocol version (must match aikd's version). |
| `uid` | Yes | Unix UID of connecting process (kernel-provided). |
| `daemon_name` | Yes | Binary name (e.g., `ai-shell`). |
| `instance_id` | Yes | Instantiation string (e.g., `ai-shell@1000`). |
| `capability_token` | Yes | Hex-encoded SHA-256 token from `/etc/neuralos/tokens/<daemon>.token`. |
| `accepted_schemas` | No | List of message schema versions the client understands. |

If validation passes, aikd replies with `AuthResponse(accepted=true)` and
`connection_id` (UUID). If validation fails, `accepted=false` and
`error_message` is set.

### 3.2 Inference RPC

The core AI function: daemons ask aikd to run a language model.

#### 3.2.1 InferenceRequest (client → aikd, frame_type=0x02)

```json
{
  "request_id": "uuid-v4",
  "model": "neural-shell-3b-q4",
  "prompt_template": "translate-nl-to-bash",
  "template_vars": {"command": "show me files..."},
  "raw_prompt": "write a bash script to list .log files",
  "temperature": 0.7,
  "top_p": 0.9,
  "max_tokens": 2048,
  "stream": true,
  "tool_definitions": {}
}
```

**Notes:**
- `prompt_template` wins over `raw_prompt` if both are present.
- `tool_definitions` maps tool names to JSON schemas for function calling.

#### 3.2.2 InferenceResponse (non-streaming, frame_type=0x03)

| Field | Description |
|---|---|
| `request_id` | Echo of the original request. |
| `done` | Always true for non-streaming response. |
| `content` | Complete generated text. |
| `token_count` | Total tokens generated. |
| `finish_reason` | `"stop"`, `"length"`, or `"tool_use"`. |
| `tool_call` | If the model requested a tool call (see `InferenceRequest.tool_definitions`). |

#### 3.2.3 Streaming (frame_type=0x05)

Streaming sends `STREAM_TOKEN` frames with token deltas. Each token includes:

```json
{
  "request_id": "uuid-v4",
  "token_text": "bash",
  "token_index": 0,
  "logprob": -0.23,
  "finish_reason": "",
  "flags": {"HAS_LOGPROB": true, "IS_FINAL": false}
}
```

When `IS_FINAL` is set, `token_text` may be empty and `finish_reason` is
set to `"stop"`, `"length"`, or `"tool_use"`.

### 3.3 Telemetry

Daemons can subscribe to telemetry streams via `TelemetryRequest`
(frame_type=0x07). aikd replies with `TelemetryFrame` (Avro,
frame_type=0x06) containing time-series metrics.

#### 3.3.1 TelemetryFrame Schema

```json
{
  "timestamp_ns": 1722076800000000000,
  "topic": "cpu",
  "severity": "info",
  "source": "ai-sched",
  "tags": {"cpu_id": "0", "usage": "23.5"},
  "message": "CPU load increased to 34%",
  "payload": "...optional protobuf payload"
}
```

### 3.4 Alerts

High-priority security or anomaly alerts are sent via `Alert` (Avro,
frame_type=0x08). Format defined in `ipc/schemas/avro/alert.avsc`.

### 3.5 Config Management

Daemons may adjust runtime parameters via `ConfigRequest`
(frame_type=0x09). aikd replies with `ConfigResponse` (frame_type=0x0A).

### 3.6 Control / Lifecycle

`ControlRequest` (frame_type=0x0B) allows shutdown, reload, and health checks.
`ControlResponse` (frame_type=0x0C) provides results.

### 3.7 Subsystem Events

Daemons can emit `Event` (Avro, frame_type=0x0D) for audit and correlation.

### 3.8 Shared Memory

Large payloads (logits, embeddings, batch inputs) are passed via the
shared memory ring (`/run/aikd/aikd.shm`) using `SHMFrameRef`
(frame_type=0x0E). See `ipc/framing.md` §6.

## 4. Error Handling

| Condition | Behavior |
|---|---|
| Invalid magic bytes | Socket closed, `EPROTO`. |
| Unknown frame_type | Frame skipped, `CONTROL_RESPONSE` with error sent. |
| Schema deserialization failure | Frame dropped, logged at trace. |
| Unauthorized frame_type for this connection | `CONTROL_RESPONSE` with `AUTH_FAILED`. |

## 5. Message Ordering

- **Control frames** (`HANDSHAKE`, `TELEMETRY_SUBSCRIBE`, `CONFIG_REQUEST`)
  are processed in connection order.
- **Telemetry and Alerts** are fire-and-forget, may be reordered or dropped
  if subscriber buffer is full.
- **Inference requests** are handled with backpressure via a global in‑flight
  budget; excess requests queue and then return `ECONNRESET`.

## 6. Security

All security is enforced by `aikd`:

1. **Peer credential validation** (SO_PEERCRED) ensures the connecting process
   has the expected UID.
2. **Capability token verification** confirms the process is authorized to
   connect. See `ipc/auth.md` for token file format and revocation.
3. **Per-connection capability list** restricts which frame types a connection
   may send.
4. **Seccomp filters** in the ai‑subsystems provide additional sandboxing.

## 7. Wire Compatibility

Version `1.0` is backwards compatible with `0.9` and `0.8`:
- New frame types use the `0xF0–0xFF` reserved range.
- Receivers skip unknown types after reading the payload length.
- Schema evolution follows protobuf `reserved` keywords and Avro backward
  compatibility.