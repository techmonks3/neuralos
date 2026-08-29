# NeuralOS Source Tree Structure

```
neuralos/
├── STRUCTURE.md                  # This file — tree + rationale
├── BUILD.md                      # Nix build entry, target graph
├── README.md                     # Quick-start / design summary
├── LICENSE                       # GPL-3.0-or-later (kernel) / Apache-2.0 (userspace)
├── .gitignore
│
├── build/                        # Nix + reproducible build artifacts
│   ├── default.nix               # Top-level Nix entry point
│   ├── flake.nix                 # Flake interface (optional)
│   ├── packages/                 # Reusable derivations per subsystem
│   ├── kernels/                  # Custom kernel config overlays
│   └── scripts/                  # ISO build, image gen, model packaging
│
├── kernel/                       # Linux 6.x kernel customizations
│   ├── config/                    # defconfig overlay (kernel 6.x)
│   ├── patches/                   # Out-of-tree patches (eBPF, eBPF-CO-RE hooks)
│   ├── Makefile                   # Kernel build wrapper
│   └── README.md
│
├── init/                         # Boot init & kernel bootstrapping
│   ├── initramfs/                 # Early userspace (aikd pre-load, model fetch)
│   ├── initrd/                    # ISO rootfs assembly (dracucpio, systemd-firstboot)
│   ├── boot/                      # Boot scripts, dracut modules, GRUB config
│   └── README.md
│
├── systemd/                      # systemd unit files + drop-ins
│   ├── units/                     # Installed unit files (.service/.target/.path/.socket)
│   ├── system.d/                  # system-wide drop-ins + drop-in directories
│   ├── neural.conf                # Global settings (paths, ports, security)
│   ├── neural.target              # Aggregate target pulled by neural-boot.service
│   ├── neural-ai.service          # Alias for aikd.service (compat)
│   └── README.md
│
├── daemon/                       # One directory per system daemon
│   ├── aikd/                     # AI kernel daemon (LLM engine host)
│   │   ├── src/                  # Rust source: engine host, shm ring, model mgr
│   │   ├── Cargo.toml
│   │   ├── models/               # GGUF model catalog + checksums
│   │   └── README.md
│   ├── ai-shell/                 # NeuralShell — NL → bash translation
│   │   ├── src/                  # Rust core + Python LLM bindings
│   │   ├── Cargo.toml
│   │   └── README.md
│   ├── ai-sched/                 # ML-based CPU/GPU scheduler
│   │   ├── src/                  # C kernel module + Python trainer + Rust control plane
│   │   ├── Cargo.toml
│   │   └── README.md
│   ├── ai-fs/                    # Semantic FUSE filesystem
│   │   ├── src/                  # Python FUSE bindings + C hot paths + hnswlib index
│   │   ├── Cargo.toml
│   │   └── README.md
│   ├── ai-netd/                  # Intelligent network manager
│   │   ├── src/                  # Go (netlink, eBPF) + Rust (anomaly detector)
│   │   ├── Cargo.toml
│   │   └── README.md
│   ├── ai-secmon/                # AI security monitor
│   │   ├── src/                  # Go (eBPF CO-RE) + Rust (policy engine)
│   │   ├── Cargo.toml
│   │   └── README.md
│   ├── ai-syslogd/               # Contextual log engine
│   │   ├── src/                  # Rust (journalctl ingest, classification, digest gen)
│   │   ├── Cargo.toml
│   │   └── README.md
│   └── neural-desktop/           # Wayland compositor + AI overlay
│       ├── src/                  # C++ (wlroots) + TypeScript (Electron overlay)
│       ├── Cargo.toml
│       └── README.md
│
├── ipc/                          # Inter-process communication protocol
│   ├── protocol.md               # Wire format: framing, multiplexing, versioning
│   ├── auth.md                   # Token + mTLS + capability model
│   ├── framing.md                # Binary frame layout (header + payload)
│   ├── examples/                 # Scenario walkthroughs (handshake, inference, alert)
│   ├── schemas/
│   │   ├── avro/                 # Avro IDL for log/telemetry streams
│   │   └── proto/                # Protobuf contracts for request/response RPCs
│   └── README.md
│
├── ai/                           # AI models, embeddings, runtime config
│   ├── models/                   # GGUF model registry (name → URL, sha256, quant)
│   ├── embeddings/               # nomic-embed-text / mxbai-embed-large local
│   ├── config/                   # aikd model defaults, prompts, safety policies
│   └── README.md
│
├── docs/                         # Long-form design documents
│   ├── architecture.md           # Layered architecture, data flow diagrams
│   ├── security-model.md         # Privilege, sandboxing, threat model
│   ├── performance-baseline.md   # Boot, latency, inference benchmarks
│   ├── ipc-protocol.md           # In-depth protocol reference
│   └── developer-sdk.md
│
├── scripts/                      # Operational scripts (dev, CI, model mgmt)
│   ├── dev-setup.sh              # Host prerequisites (Nix, Rust, kernel headers)
│   ├── model-fetch.sh            # Download + verify GGUF models
│   ├── gen-schemas.sh           # Avro/Protobuf codegen
│   └── lint.sh
│
└── tests/                        # Integration + unit tests
    ├── typescript/               # NeuralShell / NeuralAPI contract tests
    ├── python/                   # ai-fs semantic search, ai-sched model eval
    └── rust/                     # Daemon unit tests, IPC round-trip tests
```

## Rationale (why each directory exists)

| Directory | Purpose |
|---|---|
| `build/` | Reproducible, hermetic builds via Nix. Kernel, initramfs, and every daemon are built from pinned derivations so an ISO is bit-identical across machines. |
| `kernel/` | Custom kernel config + eBPF hooks. Kept separate from the distro kernel so we can rebase to Linux 6.x upstream without forking the whole tree. |
| `init/` | Bootstrapping: dracut modules that load `aikd` and models before the first user prompt, plus ISO assembly. |
| `systemd/` | One `.service`/`.target` per daemon with explicit socket units, security hardening, and `After=`/`Requires=` ordering. |
| `daemon/<name>/` | Self-contained crates — each daemon is its own binary with a clear boundary and a `README.md` describing its contract. |
| `ipc/` | A single source of truth for the wire protocol. Avro for streaming telemetry, Protobuf for request/response RPCs, plus prose docs and examples. |
| `ai/` | Models and runtime config live outside source control (downloaded at build time) but are cataloged here so the ISO has a deterministic model set. |
| `docs/` | Long-form design artifacts; the spec lives here so implementers don't have to infer intent from code. |
| `scripts/` | Operational glue: dev setup, model fetching, schema generation, linting. |
| `tests/` | Language-stratified tests matching the daemon languages (TS for the shell/API, Python for AI/ML, Rust for daemons). |

## Layer mapping to this tree

- **Layer 0 (Kernel)** → `kernel/`, `init/`, `systemd/system.d/`
- **Layer 1 (AI Runtime)** → `daemon/aikd/`, `ai/`, `ipc/`
- **Layer 2 (System Services)** → `daemon/ai-shell/`, `daemon/ai-sched/`, `daemon/ai-fs/`, `daemon/ai-netd/`, `daemon/ai-secmon/`, `daemon/ai-syslogd/`
- **Layer 3 (User Interface)** → `daemon/neural-desktop/`, `daemon/ai-shell/`, `docs/developer-sdk.md`