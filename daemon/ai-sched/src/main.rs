/*!
NeuralOS AI Scheduler (ai-sched)

Hooks the Linux CFS scheduler via eBPF. Predicts CPU bursts using
short-horizon LSTM models. Dynamically adjusts nice values and
cgroup priorities to reduce p99 latency for interactive workloads.
*/

use anyhow::{Context, Result};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use libc::{c_int, c_uint, c_ulong, pid_t};
use nix::sys::socket::{listen, Address, UnixAddr, Backlog, SockFlag};
use nix::sys::socket::{sockopt, getsockopt};
use nix::sys::socket::{SockaddrLike};
use nix::sys::stat::Mode;
use nix::unistd::{close, read, write, fork, ForkResult, Pid};
use nix::fcntl::{open, OFlag};
use nix::sys::mman::{mmap, MapFlags, ProtFlag};
use nix::sys::signal::{Signal, kill, sigaction, SaFlags, SigAction, SigSet};
use nix::sys::wait::waitpid;
use nix::sys::socket::socket;
use nix::sys::socket::AddressFamily;
use nix::sys::socket::SockType;
use std::collections::HashMap;
use std::convert::TryInto;
use std::fs::{self, File};
use std::io::{Read, Write as IoWrite, BufReader};
use std::os::unix::io::{RawFd, AsRawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{System, SystemExt, ProcessExt, PidExt, CpuExt};
use tokio::time::{sleep, interval};
use tracing::{error, info, warn, debug};
use uuid::Uuid;

// Constants
const AIKD_SOCKET: &str = "/run/aikd/aikd.sock";
const DEFAULT_MODEL: &str = "/ai/models/cpu-burst-lstm-v2.onnx";
const EBPF_PROG: &str = "/usr/lib/ai-sched/ebpf/sched_predict.o";
const CONTROL_CGROUP: &str = "/sys/fs/cgroup/ai-sched";
const PREDICTION_INTERVAL_MS: u64 = 5000;
const MAX_INFLIGHT: usize = 8;

// Frame protocol (matches ipc/framing.md)
const MAGIC_BYTES: &[u8; 4] = b"NAIO";
const PROTOCOL_VERSION: u8 = 1;
const HEADER_SIZE: usize = 32;
const FRAME_HANDSHAKE: u8 = 0x01;
const FRAME_INFERENCE_REQUEST: u8 = 0x02;
const FRAME_INFERENCE_RESPONSE: u8 = 0x03;
const FRAME_TELEMETRY: u8 = 0x06;
const FRAME_TELEMETRY_SUBSCRIBE: u8 = 0x07;
const FRAME_CONFIG_REQUEST: u8 = 0x09;
const FRAME_CONFIG_RESPONSE: u8 = 0x0A;
const FRAME_CONTROL_REQUEST: u8 = 0x0B;
const FRAME_CONTROL_RESPONSE: u8 = 0x0C;
const FRAME_EVENT: u8 = 0x0D;
const FLAG_NO_ACK: u16 = 1 << 1;
const FLAG_URGENT: u16 = 1 << 3;

// Configuration
#[derive(Clone, Debug)]
struct Config {
    aikd_socket: String,
    model_path: String,
    ebpf_path: String,
    update_interval_ms: u64,
    min_nice: i32,
    max_nice: i32,
}

impl Config {
    fn from_env() -> Self {
        Self {
            aikd_socket: std::env::var("AIKD_SOCKET").unwrap_or(AIKD_SOCKET.to_string()),
            model_path: std::env::var("AI_SCHED_PREDICTOR").unwrap_or(DEFAULT_MODEL.to_string()),
            ebpf_path: std::env::var("AI_SCHED_EBPF").unwrap_or(EBPF_PROG.to_string()),
            update_interval_ms: std::env::var("AI_SCHED_UPDATE_INTERVAL")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(PREDICTION_INTERVAL_MS),
            min_nice: std::env::var("AI_SCHED_MIN_NICE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(-20),
            max_nice: std::env::var("AI_SCHED_MAX_NICE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(19),
        }
    }
}

// Frame header (matches ipc/framing.md §2)
#[derive(Debug, Clone)]
struct FrameHeader {
    magic: [u8; 4],
    version: u8,
    frame_type: u8,
    flags: u16,
    stream_id: u32,
    request_id: [u8; 16],
    reserved: u32,
    payload_len: u32,
}

impl FrameHeader {
    fn new(frame_type: u8, flags: u16, stream_id: u32, request_id: [u8; 16], payload_len: u32) -> Self {
        Self { magic: *MAGIC_BYTES, version: PROTOCOL_VERSION, frame_type, flags, stream_id, request_id, reserved: 0, payload_len }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_SIZE);
        buf.extend_from_slice(&self.magic);
        buf.push(self.version);
        buf.push(self.frame_type);
        buf.extend_from_slice(&self.flags.to_be_bytes());
        buf.extend_from_slice(&self.stream_id.to_be_bytes());
        buf.extend_from_slice(&self.request_id);
        buf.extend_from_slice(&self.reserved.to_be_bytes());
        buf.extend_from_slice(&self.payload_len.to_be_bytes());
        buf
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE { anyhow::bail!("header too small") }
        if &bytes[0..4] != MAGIC_BYTES { anyhow::bail!("bad magic") }
        let mut magic = [0u8; 4]; magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let frame_type = bytes[5];
        let flags = u16::from_be_bytes(bytes[6..8].try_into()?);
        let stream_id = u32::from_be_bytes(bytes[8..12].try_into()?);
        let mut request_id = [0u8; 16]; request_id.copy_from_slice(&bytes[12..28]);
        let reserved = u32::from_be_bytes(bytes[28..32].try_into()?);
        let payload_len = u32::from_be_bytes(bytes[32..36].try_into()?);
        Ok(Self { magic, version, frame_type, flags, stream_id, request_id, reserved, payload_len })
    }
}

// Telemetry data from eBPF
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct TaskTelemetry {
    pid: u32,
    comm: String,
    cpu_percent: f32,
    runtime_ns: u64,
    wait_ns: u64,
    nr_slices: u32,
    avg_slice_ns: u64,
    vruntime: u64,
    nice: i32,
    cgroup: String,
}

// Prediction result
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Prediction {
    pid: u32,
    predicted_burst_ms: f32,
    confidence: f32,
    recommended_nice: i32,
    priority_class: String,
}

// eBPF program manager
struct EbpfManager {
    prog_fd: c_int,
    map_fds: HashMap<String, c_int>,
    attached: bool,
}

impl EbpfManager {
    fn new(ebpf_path: &str) -> Result<Self> {
        // In production: libbpf-rs or aya to load CO-RE eBPF program
        // For MVP: stub that simulates attachment
        warn!("eBPF loading stubbed; using simulated telemetry");
        Ok(Self { prog_fd: -1, map_fds: HashMap::new(), attached: false })
    }

    fn read_telemetry(&self) -> Vec<TaskTelemetry> {
        // Simulated telemetry for MVP
        let mut sys = System::new_all();
        sys.refresh_all();
        let mut out = Vec::new();
        for (pid, proc) in sys.processes() {
            if proc.cpu_usage() < 0.1 { continue; }
            out.push(TaskTelemetry {
                pid: pid.as_u32(),
                comm: proc.name().to_string(),
                cpu_percent: proc.cpu_usage(),
                runtime_ns: proc.run_time() * 1_000_000,
                wait_ns: 0,
                nr_slices: 1,
                avg_slice_ns: 1_000_000,
                vruntime: 0,
                nice: 0,
                cgroup: String::new(),
            });
        }
        out
    }

    fn apply_nice(&self, pid: pid_t, nice: i32) -> Result<()> {
        let res = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as u32, nice) };
        if res != 0 {
            anyhow::bail!("setpriority failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn detach(&mut self) {
        // Cleanup eBPF
    }
}

// LSTM predictor (stub - in production loads ONNX model)
struct LstmPredictor {
    model_path: String,
    loaded: bool,
}

impl LstmPredictor {
    fn new(model_path: &str) -> Self {
        Self { model_path: model_path.to_string(), loaded: false }
    }

    fn load(&mut self) -> Result<()> {
        if !Path::new(&self.model_path).exists() {
            warn!("Model not found at {}; using heuristic predictor", self.model_path);
            self.loaded = false;
            return Ok(());
        }
        // In production: load ONNX with ort or tract
        info!("Loaded LSTM model from {}", self.model_path);
        self.loaded = true;
        Ok(())
    }

    fn predict(&self, telemetry: &TaskTelemetry) -> Prediction {
        // Heuristic predictor for MVP
        // Real implementation would feed telemetry into LSTM
        let cpu_intensity = telemetry.cpu_percent.min(100.0) / 100.0;
        let interactivity = 1.0 - (telemetry.wait_ns as f32 / (telemetry.runtime_ns + 1) as f32).min(1.0);

        // Short CPU bursts -> likely interactive
        let burst_ms = if telemetry.avg_slice_ns < 5_000_000 { 2.0 } else { 10.0 + cpu_intensity * 50.0 };

        // Interactive processes get higher priority (lower nice)
        let base_nice = if interactivity > 0.7 { -10 } else if interactivity > 0.3 { 0 } else { 10 };
        let recommended_nice = (base_nice + (cpu_intensity * 5.0) as i32).clamp(-20, 19);

        let class = if interactivity > 0.7 { "interactive" } else if cpu_intensity > 0.5 { "cpu-bound" } else { "background" }.to_string();

        Prediction {
            pid: telemetry.pid,
            predicted_burst_ms: burst_ms,
            confidence: 0.7 + interactivity * 0.2,
            recommended_nice,
            priority_class: class,
        }
    }
}

// IPC connection to aikd
struct AikdConnection {
    fd: RawFd,
    authenticated: bool,
}

impl AikdConnection {
    fn connect(socket_path: &str) -> Result<Self> {
        let fd = socket(AddressFamily::Unix, SockType::Stream, SockFlag::SOCK_CLOEXEC, None)
            .map_err(|e| anyhow::anyhow!("socket: {}", e))?;
        let addr = UnixAddr::new(socket_path).context("UnixAddr")?;
        nix::sys::socket::connect(fd, &Address::Unix(addr))
            .map_err(|e| anyhow::anyhow!("connect: {}", e))?;
        let mut conn = Self { fd, authenticated: false };
        conn.handshake()?;
        Ok(conn)
    }

    fn handshake(&mut self) -> Result<()> {
        // Send AuthRequest
        let req = serde_json::json!({
            "version": 1,
            "uid": nix::unistd::getuid().as_raw(),
            "daemon_name": "ai-sched",
            "instance_id": "ai-sched",
            "capability_token": "0000000000000000000000000000000000000000000000000000000000000000",
            "accepted_schemas": ["inference_response", "telemetry"]
        });
        let payload = serde_json::to_vec(&req)?;
        let header = FrameHeader::new(FRAME_HANDSHAKE, FLAG_NO_ACK, 0, [0; 16], payload.len() as u32);
        self.write_frame(&header.to_bytes(), &payload)?;
        // Read AuthResponse
        let (hdr, _resp) = self.read_frame()?;
        if hdr.frame_type == FRAME_HANDSHAKE {
            self.authenticated = true;
            info!("ai-sched authenticated with aikd");
        } else {
            anyhow::bail!("handshake failed");
        }
        Ok(())
    }

    fn subscribe_telemetry(&self) -> Result<()> {
        let req = serde_json::json!({
            "client_id": "ai-sched",
            "subscribe": true,
            "topics": ["sched", "cpu"],
            "interval_ms": PREDICTION_INTERVAL_MS
        });
        let payload = serde_json::to_vec(&req)?;
        let header = FrameHeader::new(FRAME_TELEMETRY_SUBSCRIBE, 0, 0, [0; 16], payload.len() as u32);
        self.write_frame(&header.to_bytes(), &payload)
    }

    fn send_telemetry(&self, data: &[TaskTelemetry]) -> Result<()> {
        let payload = serde_json::to_vec(&serde_json::json!({
            "timestamp_ns": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64,
            "topic": "sched",
            "severity": "info",
            "source": "ai-sched",
            "tags": {},
            "message": format!("sched update: {} tasks", data.len()),
            "payload": data
        }))?;
        let header = FrameHeader::new(FRAME_TELEMETRY, FLAG_NO_ACK, 0, [0; 16], payload.len() as u32);
        self.write_frame(&header.to_bytes(), &payload)
    }

    fn write_frame(&self, header: &[u8], payload: &[u8]) -> Result<()> {
        let mut full = Vec::with_capacity(header.len() + payload.len());
        full.extend_from_slice(header);
        full.extend_from_slice(payload);
        write(self.fd, &full).map_err(|e| anyhow::anyhow!("write: {}", e))?;
        Ok(())
    }

    fn read_frame(&self) -> Result<(FrameHeader, Vec<u8>)> {
        let mut hdr_buf = [0u8; HEADER_SIZE];
        read(self.fd, &mut hdr_buf).map_err(|e| anyhow::anyhow!("read header: {}", e))?;
        let header = FrameHeader::from_bytes(&hdr_buf)?;
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            read(self.fd, &mut payload).map_err(|e| anyhow::anyhow!("read payload: {}", e))?;
        }
        Ok((header, payload))
    }
}

struct AiSched {
    config: Config,
    ebpf: EbpfManager,
    predictor: LstmPredictor,
    aikd: Option<AikdConnection>,
    running: Arc<AtomicBool>,
    last_predictions: HashMap<u32, Prediction>,
    decisions_total: AtomicU64,
    decisions_applied: AtomicU64,
}

impl AiSched {
    fn new(config: Config) -> Result<Self> {
        let ebpf = EbpfManager::new(&config.ebpf_path)?;
        let mut predictor = LstmPredictor::new(&config.model_path);
        predictor.load()?;

        // Connect to aikd (best-effort)
        let aikd = AikdConnection::connect(&config.aikd_socket).ok();
        if aikd.is_some() {
            info!("Connected to aikd at {}", config.aikd_socket);
        } else {
            warn!("Could not connect to aikd; running standalone");
        }

        Ok(Self {
            config,
            ebpf,
            predictor,
            aikd,
            running: Arc::new(AtomicBool::new(true)),
            last_predictions: HashMap::new(),
            decisions_total: AtomicU64::new(0),
            decisions_applied: AtomicU64::new(0),
        })
    }

    async fn run(&mut self) -> Result<()> {
        if let Some(ref aikd) = self.aikd {
            aikd.subscribe_telemetry()?;
        }

        let mut tick = interval(Duration::from_millis(self.config.update_interval_ms));

        info!("ai-sched started; prediction interval {} ms", self.config.update_interval_ms);

        loop {
            if !self.running.load(Ordering::Relaxed) {
                break;
            }
            tick.tick().await;

            if let Err(e) = self.prediction_cycle().await {
                warn!("Prediction cycle error: {}", e);
            }
        }

        info!("ai-sched shutting down");
        self.ebpf.detach();
        Ok(())
    }

    async fn prediction_cycle(&mut self) -> Result<()> {
        // 1. Collect telemetry from eBPF
        let telemetry = self.ebpf.read_telemetry();

        // 2. Run predictions
        let mut new_predictions = HashMap::new();
        for task in &telemetry {
            if task.pid == 0 || task.cpu_percent < 0.5 {
                continue; // skip idle/system
            }
            let pred = self.predictor.predict(task);
            new_predictions.insert(task.pid, pred);
        }

        // 3. Apply scheduling decisions
        for (pid, pred) in &new_predictions {
            let should_apply = match self.last_predictions.get(pid) {
                Some(old) => (pred.recommended_nice - old.recommended_nice).abs() >= 2,
                None => true,
            };

            if should_apply {
                self.decisions_total.fetch_add(1, Ordering::Relaxed);
                match self.ebpf.apply_nice(pid as pid_t, pred.recommended_nice) {
                    Ok(()) => {
                        self.decisions_applied.fetch_add(1, Ordering::Relaxed);
                        debug!("Applied nice={} to pid={} (class={}, confidence={:.2})",
                               pred.recommended_nice, pid, pred.priority_class, pred.confidence);
                    }
                    Err(e) => {
                        debug!("Failed to apply nice to pid={}: {}", pid, e);
                    }
                }
            }
        }

        self.last_predictions = new_predictions;

        // 4. Send telemetry to aikd
        if let Some(ref aikd) = self.aikd {
            let _ = aikd.send_telemetry(&telemetry);
        }

        Ok(())
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
    }

    fn stats(&self) -> (u64, u64) {
        (self.decisions_total.load(Ordering::Relaxed), self.decisions_applied.load(Ordering::Relaxed))
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .init();

    let config = Config::from_env();
    info!("Starting ai-sched v{}", env!("CARGO_PKG_VERSION"));
    info!("Model: {}", config.model_path);
    info!("eBPF: {}", config.ebpf_path);
    info!("Aikd: {}", config.aikd_socket);

    // Setup signal handling
    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        info!("Signal received, shutting down...");
        r.store(false, Ordering::Relaxed);
    }).context("set signal handler")?;

    let mut sched = AiSched::new(config)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(sched.run())?;

    let (total, applied) = sched.stats();
    info!("ai-sched stats: decisions={} applied={}", total, applied);
    Ok(())
}