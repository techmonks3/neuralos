# NeuralOS

A next-generation, AI-native operating system built on top of a hardened Linux 6.x kernel.
AI is not a feature — it IS the shell, the scheduler, the file manager, and the interface.

## Architecture Overview

```
Layer 3: User Interface
  ├─ NeuralShell     (ai-shell)   — NL → bash
  └─ NeuralDesktop   (neural-desktop) — Wayland + AI overlay

Layer 2: AI System Services
  ├─ ai-sched        — ML-based CPU/GPU scheduler
  ├─ ai-fs           — Semantic FUSE filesystem
  ├─ ai-netd         — Intelligent network manager
  ├─ ai-secmon       — AI security monitor
  └─ ai-syslogd      — Contextual log engine

Layer 1: AI Runtime
  └─ aikd            — LLM engine host (daemon)

Layer 0: Unix Kernel (Linux 6.x)
  └─ Standard POSIX + eBPF hooks for telemetry
```

## Repository Layout

```
neuralos/
├── STRUCTURE.md          # Source tree layout
├── README.md             # This file
├── build/                # Nix build configuration
├── kernel/               # Linux 6.x kernel customizations
├── init/                 # Bootstrapping, initramfs, ISO assembly
├── systemd/              # systemd unit files
│   ├── units/            # .service / .target files
│   └── system.d/         # drop-in overrides
├── daemon/               # Source for each AI daemon
│   ├── aikd/             # LLM engine host
│   ├── ai-shell/         # Natural language shell
│   ├── ai-sched/         # ML scheduler
│   ├── ai-fs/            # Semantic filesystem
│   ├── ai-netd/          # Network manager
│   ├── ai-secmon/        # Security monitor
│   ├── ai-syslogd/       # Log engine
│   └── neural-desktop/   # Wayland compositor
├── ipc/                  # IPC protocol
│   ├── protocol.md       # Top-level reference
│   ├── framing.md        # Binary frame format
│   ├── auth.md           # Auth, tokens, capabilities
│   ├── schemas/
│   │   ├── proto/        # Protobuf contracts
│   │   └── avro/         # Avro schemas
├── ai/                   # Models, embeddings, runtime config
├── docs/                 # Long-form design docs
├── scripts/              # Operational scripts
└── tests/                # Integration tests
```

## Quick Start

```bash
# Build (Nix)
nix-build build/default.nix -A iso

# Or run individual daemons
cargo build --release --manifest-path daemon/aikd/Cargo.toml
cargo build --release --manifest-path daemon/ai-shell/Cargo.toml

# Install systemd units
sudo cp systemd/units/*.service systemd/units/*.target /etc/systemd/system/
sudo systemctl enable neural.target

# Start the stack
sudo systemctl start neural.target
```

## IPC Protocol Summary

All AI subsystems talk to `aikd` over:
- Unix domain socket: `/run/aikd/aikd.sock`
- Shared memory ring: `/run/aikd/aikd.shm` (for large payloads)

The 32-byte binary frame header is documented in [`ipc/framing.md`](ipc/framing.md).
Authentication uses capability tokens in `/etc/neuralos/tokens/` (see [`ipc/auth.md`](ipc/auth.md)).

## Subsystem Daemons

| Daemon | Language | Role |
|---|---|---|
| `aikd` | Rust | LLM engine host; central IPC hub |
| `ai-shell` | Rust | NL → bash translation (NeuralShell) |
| `ai-sched` | Rust | ML-based CPU/GPU scheduling |
| `ai-fs` | Python | FUSE overlay with semantic search |
| `ai-netd` | Rust | Network management + anomaly detection |
| `ai-secmon` | Rust | Security monitoring + dynamic MAC |
| `ai-syslogd` | Rust | Log classification + daily digests |
| `neural-desktop` | Rust | Wayland compositor + AI overlay |

## Design Principles

1. **AI-First, Not AI-Bolted-On** — Every system interaction is mediated or augmented by an embedded AI agent.
2. **Unix Philosophy Preserved** — Everything is still a file; pipes, POSIX compliance, composability intact.
3. **Privacy-First, Local-First** — All LLM inference is local; zero cloud dependency.
4. **Adaptive & Self-Healing** — The OS learns user behavior and self-corrects.

## License

- Kernel components: GPL-3.0-or-later
- Userspace daemons: Apache-2.0

## Status

This is a Phase 1 MVP implementation. See `STRUCTURE.md` for what's in the tree.

## License

- Kernel components: GPL-3.0-or-later
- Userspace daemons: Apache-2.0