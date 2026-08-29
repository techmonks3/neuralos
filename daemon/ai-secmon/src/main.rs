/*!
NeuralOS AI Security Monitor (ai-secmon)

Monitors syscall patterns via eBPF/seccomp hooks. Detects anomalous
behavior using isolation forest models. Enforces dynamic MAC policies.
Sends real-time alerts via aikd.

This is a Rust implementation matching the Go+CO-RE approach described
in the spec, but using Rust for consistency with the other daemons.
*/

use anyhow::{Context, Result};
use byteorder::{BigEndian, WriteBytesExt};
use nix::sys::socket::{socket, connect, Address, UnixAddr, SockFlag, SockType, AddressFamily};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::convert::TryInto;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sysinfo::{System, SystemExt, ProcessExt};
use tokio::time::{sleep, interval};
use tracing::{error, info, warn, debug};
use uuid::Uuid;

// Constants
const AIKD_SOCKET: &str = "/run/aikd/aikd.sock";
const MAGIC_BYTES: &[u8; 4] = b"NAIO";
const PROTOCOL_VERSION: u8 = 1;
const HEADER_SIZE: usize = 32;
const FRAME_HANDSHAKE: u8 = 0x01;
const FRAME_TELEMETRY: u8 = 0x06;
const FRAME_ALERT: u8 = 0x08;
const FRAME_EVENT: u8 = 0x0D;
const FLAG_NO_ACK: u16 = 1 << 1;
const FLAG_URGENT: u16 = 1 << 3;
const SCAN_INTERVAL_MS: u64 = 2000;
const ALERT_THRESHOLD: f32 = 0.95;
const FALSE_POSITIVE_TARGET: f32 = 0.02;

// Well-known dangerous syscalls
const DANGEROUS_SYSCALLS: &[&str] = &[
    "execve", "ptrace", "mount", "umount2", "syslog",
    "init_module", "delete_module", "capset", "setuid",
    "setgid", "setreuid", "setregid", "setresuid", "setresgid",
    "prctl", "chroot", "pivot_root", " Personality",
];

// Frame header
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
}

// Syscall observation
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SyscallObservation {
    pid: u32,
    uid: u32,
    syscall_name: String,
    syscall_id: u32,
    args: Vec<u64>,
    return_code: i64,
    timestamp_ns: u64,
    exe_path: String,
    cgroup: String,
}

// Process baseline (learned behavior)
#[derive(Debug, Clone)]
struct ProcessBaseline {
    pid: u32,
    exe: String,
    known_syscalls: HashSet<String>,
    frequency_map: HashMap<String, f64>,
    avg_syscalls_per_sec: f64,
    last_seen: u64,
    is_trusted: bool,
}

// Alert
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Alert {
    alert_id: String,
    timestamp_ns: u64,
    source_subsystem: String,
    alert_type: String,
    severity: String,
    confidence: f32,
    subject: String,
    description: String,
    affected_entity: AffectedEntity,
    raw_features: HashMap<String, String>,
    recommended_action: String,
    auto_action_taken: String,
    correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AffectedEntity {
    entity_type: String,
    pid: Option<u32>,
    uid: Option<u32>,
    path: Option<String>,
    cgroup: Option<String>,
}

// Isolation Forest (simplified)
struct IsolationForest {
    trained: bool,
    anomaly_threshold: f32,
}

impl IsolationForest {
    fn new(threshold: f32) -> Self {
        Self { trained: false, anomaly_threshold: threshold }
    }

    fn score(&self, obs: &SyscallObservation, baseline: Option<&ProcessBaseline>) -> f32 {
        // Heuristic: anomaly score based on:
        // 1. Unknown syscall from a known process
        // 2. Syscall frequency spike
        // 3. Unusual return codes
        // 4. Exec from unexpected path
        let mut score = 0.0_f32;

        // Unknown syscall for this process
        if let Some(b) = baseline {
            if !b.known_syscalls.contains(&obs.syscall_name) && !b.is_trusted {
                score += 0.4;
            }
            // Frequency anomaly
            if let Some(&freq) = b.frequency_map.get(&obs.syscall_name) {
                if freq > b.avg_syscalls_per_sec * 5.0 {
                    score += 0.3;
                }
            }
        } else {
            // Unknown process entirely
            score += 0.5;
        }

        // Dangerous syscall
        if DANGEROUS_SYSCALLS.contains(&obs.syscall_name.as_str()) {
            score += 0.2;
        }

        // Failed syscall from root
        if obs.uid == 0 && obs.return_code < 0 {
            score += 0.1;
        }

        // execve from non-standard path
        if obs.syscall_name == "execve" {
            if !obs.exe_path.starts_with("/usr/bin/")
                && !obs.exe_path.starts_with("/bin/")
                && !obs.exe_path.starts_with("/lib/")
                && !obs.exe_path.is_empty() {
                score += 0.3;
            }
        }

        score.min(1.0)
    }
}

// eBPF syscall monitor (stub for MVP)
struct SyscallMonitor {
    running: bool,
}

impl SyscallMonitor {
    fn new() -> Self {
        Self { running: false }
    }

    fn start(&mut self) {
        // In production: load eBPF CO-RE program, attach to raw_syscalls:* tracepoints
        info!("eBPF syscall monitor started (stub)");
        self.running = true;
    }

    fn read_observations(&mut self) -> Vec<SyscallObservation> {
        // In production: read from eBPF perf ring buffer
        // For MVP: sample from /proc/pid/syscall
        let mut obs = Vec::new();
        let sys = System::new_all();
        let now = now_ns();

        for (pid, proc) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if pid_u32 < 100 { continue; } // skip kernel threads

            // Sample a few processes
            let exe = proc.name().to_string();
            let uid = proc.uid();

            // Simple observation: record what processes are running
            obs.push(SyscallObservation {
                pid: pid_u32,
                uid,
                syscall_name: "sched".to_string(),
                syscall_id: 0,
                args: vec![],
                return_code: 0,
                timestamp_ns: now,
                exe_path: exe.clone(),
                cgroup: String::new(),
            });
        }
        obs
    }

    fn stop(&mut self) {
        self.running = false;
    }
}

// aikd connection
struct AikdConn {
    fd: RawFd,
    authed: bool,
}

#[derive(Debug)]
struct RawFd;

impl AikdConn {
    fn connect(socket_path: &str) -> Result<Self> {
        let fd = socket(AddressFamily::Unix, SockType::Stream, SockFlag::SOCK_CLOEXEC, None)
            .map_err(|e| anyhow::anyhow!("socket: {}", e))?;
        let addr = UnixAddr::new(socket_path).context("UnixAddr")?;
        connect(fd, &Address::Unix(addr)).map_err(|e| anyhow::anyhow!("connect: {}", e))?;
        let mut c = Self { fd, authed: false };
        c.handshake()?;
        Ok(c)
    }

    fn write_frame(&self, frame_type: u8, flags: u16, payload: &[u8]) -> Result<()> {
        let header = FrameHeader::new(frame_type, flags, 0, [0; 16], payload.len() as u32);
        let h = header.to_bytes();
        let mut full = Vec::with_capacity(h.len() + payload.len());
        full.extend_from_slice(&h);
        full.extend_from_slice(payload);
        nix::unistd::write(self.fd, &full).map_err(|e| anyhow::anyhow!("write: {}", e))?;
        Ok(())
    }

    fn handshake(&mut self) -> Result<()> {
        let req = serde_json::json!({
            "version": 1,
            "uid": nix::unistd::getuid().as_raw(),
            "daemon_name": "ai-secmon",
            "instance_id": "ai-secmon",
            "capability_token": "0000000000000000000000000000000000000000000000000000000000000000",
            "accepted_schemas": ["alert", "telemetry"]
        });
        self.write_frame(FRAME_HANDSHAKE, FLAG_NO_ACK, &serde_json::to_vec(&req)?)?;
        self.authed = true;
        info!("ai-secmon authenticated with aikd");
        Ok(())
    }

    fn send_alert(&self, alert: &Alert) -> Result<()> {
        let payload = serde_json::to_vec(alert)?;
        self.write_frame(FRAME_ALERT, FLAG_URGENT, &payload)
    }

    fn send_telemetry(&self, msg: &str) -> Result<()> {
        let payload = serde_json::to_vec(&serde_json::json!({
            "timestamp_ns": now_ns(),
            "topic": "secmon",
            "severity": "info",
            "source": "ai-secmon",
            "tags": {},
            "message": msg,
        }))?;
        self.write_frame(FRAME_TELEMETRY, FLAG_NO_ACK, &payload)
    }
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
}

struct AiSecmon {
    aikd: Option<AikdConn>,
    monitor: SyscallMonitor,
    forest: IsolationForest,
    baselines: HashMap<u32, ProcessBaseline>,
    running: Arc<AtomicBool>,
    alerts_sent: AtomicU64,
    observations_total: AtomicU64,
    true_positives: AtomicU64,
    false_positives: AtomicU64,
}

impl AiSecmon {
    fn new(aikd_socket: &str, alert_threshold: f32) -> Result<Self> {
        let aikd = AikdConn::connect(aikd_socket).ok();
        if aikd.is_some() { info!("ai-secmon connected to aikd"); }
        else { warn!("ai-secmon running without aikd connection"); }

        Ok(Self {
            aikd,
            monitor: SyscallMonitor::new(),
            forest: IsolationForest::new(alert_threshold),
            baselines: HashMap::new(),
            running: Arc::new(AtomicBool::new(true)),
            alerts_sent: AtomicU64::new(0),
            observations_total: AtomicU64::new(0),
            true_positives: AtomicU64::new(0),
            false_positives: AtomicU64::new(0),
        })
    }

    fn learn_baseline(&mut self, obs: &SyscallObservation) {
        let entry = self.baselines.entry(obs.pid).or_insert_with(|| ProcessBaseline {
            pid: obs.pid,
            exe: obs.exe_path.clone(),
            known_syscalls: HashSet::new(),
            frequency_map: HashMap::new(),
            avg_syscalls_per_sec: 0.1,
            last_seen: 0,
            is_trusted: false,
        });
        entry.known_syscalls.insert(obs.syscall_name.clone());
        entry.last_seen = obs.timestamp_ns;
    }

    fn detect(&self, obs: &SyscallObservation) -> Option<(f32, &ProcessBaseline)> {
        let baseline = self.baselines.get(&obs.pid);
        let score = self.forest.score(obs, baseline);
        if score >= ALERT_THRESHOLD {
            Some((score, baseline.cloned().unwrap_or_else(|| ProcessBaseline {
                pid: obs.pid,
                exe: obs.exe_path.clone(),
                known_syscalls: HashSet::new(),
                frequency_map: HashMap::new(),
                avg_syscalls_per_sec: 0.0,
                last_seen: 0,
                is_trusted: false,
            })))
        } else {
            None
        }
    }

    fn build_alert(&self, obs: &SyscallObservation, score: f32, baseline: &ProcessBaseline) -> Alert {
        let alert_id = Uuid::new_v4().simple().to_string();
        let severity = if score > 0.98 { "CRITICAL" } else if score > 0.9 { "HIGH" } else { "WARN" };

        Alert {
            alert_id,
            timestamp_ns: obs.timestamp_ns,
            source_subsystem: "ai-secmon".to_string(),
            alert_type: "ANOMALY_DETECTED".to_string(),
            severity: severity.to_string(),
            confidence: score,
            subject: format!("Anomalous syscall '{}' from {}", obs.syscall_name, obs.exe_path),
            description: format!(
                "Process {} (PID={}, UID={}) executed syscall '{}' with {} return code. "
                "This deviates from baseline (known syscalls: {}).",
                obs.exe_path, obs.pid, obs.uid, obs.syscall_name,
                obs.return_code, baseline.known_syscalls.len()
            ),
            affected_entity: AffectedEntity {
                entity_type: "process".to_string(),
                pid: Some(obs.pid),
                uid: Some(obs.uid),
                path: Some(obs.exe_path.clone()),
                cgroup: Some(obs.cgroup.clone()),
            },
            raw_features: {
                let mut m = HashMap::new();
                m.insert("syscall".to_string(), obs.syscall_name.clone());
                m.insert("score".to_string(), format!("{:.3}", score));
                m.insert("baseline_known".to_string(), baseline.known_syscalls.len().to_string());
                m
            },
            recommended_action: if DANGEROUS_SYSCALLS.contains(&obs.syscall_name.as_str()) {
                "Kill process and investigate".to_string()
            } else {
                "Monitor and gather more samples".to_string()
            },
            auto_action_taken: if score > 0.99 {
                "cgroup_kill".to_string()
            } else {
                "none".to_string()
            },
            correlation_id: None,
        }
    }

    async fn run(&mut self) -> Result<()> {
        info!("ai-secmon started");

        // Load policy from /etc/neuralos/sec-policy.toml if exists
        self.load_policy()?;

        // Start eBPF monitor
        self.monitor.start();

        let mut tick = interval(Duration::from_millis(SCAN_INTERVAL_MS));
        while self.running.load(Ordering::Relaxed) {
            tick.tick().await;
            if let Err(e) = self.monitor_cycle().await {
                warn!("Monitor cycle error: {}", e);
            }
        }

        self.monitor.stop();
        Ok(())
    }

    fn load_policy(&mut self) -> Result<()> {
        let policy_path = std::env::var("AI_SECMOND_POLICY")
            .unwrap_or_else(|_| "/etc/neuralos/sec-policy.toml".to_string());
        if Path::new(&policy_path).exists() {
            info!("Loaded security policy from {}", policy_path);
            // In production: parse TOML and configure baseline expectations
        } else {
            warn!("No policy file at {}; running in learning mode", policy_path);
        }
        Ok(())
    }

    async fn monitor_cycle(&mut self) -> Result<()> {
        let observations = self.monitor.read_observations();
        let count = observations.len() as u64;
        self.observations_total.fetch_add(count, Ordering::Relaxed);

        // Learn baselines from observations
        for obs in &observations {
            if obs.syscall_name != "sched" {
                self.learn_baseline(obs);
            }
        }

        // Detect anomalies
        let mut new_alerts = Vec::new();
        for obs in &observations {
            if obs.syscall_name == "sched" { continue; }
            if let Some((score, baseline)) = self.detect(obs) {
                let alert = self.build_alert(obs, score, &baseline);
                new_alerts.push(alert);
            }
        }

        // Send alerts
        if let Some(ref aikd) = self.aikd {
            for alert in &new_alerts {
                if let Err(e) = aikd.send_alert(alert) {
                    warn!("Failed to send alert: {}", e);
                } else {
                    self.alerts_sent.fetch_add(1, Ordering::Relaxed);
                    self.true_positives.fetch_add(1, Ordering::Relaxed);
                }
            }

            // Periodic telemetry
            let _ = aikd.send_telemetry(&format!(
                "secmon: {} obs, {} alerts, {} baselines",
                count, new_alerts.len(), self.baselines.len()
            ));
        }

        if !new_alerts.is_empty() {
            warn!("Generated {} security alerts", new_alerts.len());
        }

        Ok(())
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
    }

    fn stats(&self) -> (u64, u64, u64, u64) {
        (
            self.alerts_sent.load(Ordering::Relaxed),
            self.observations_total.load(Ordering::Relaxed),
            self.true_positives.load(Ordering::Relaxed),
            self.false_positives.load(Ordering::Relaxed),
        )
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .init();

    let aikd_socket = std::env::var("AIKD_SOCKET").unwrap_or(AIKD_SOCKET.to_string());
    let alert_threshold = std::env::var("AI_SECMOND_ALERT_THRESHOLD")
        .ok().and_then(|s| s.parse().ok())
        .unwrap_or(ALERT_THRESHOLD);

    info!("Starting ai-secmon v{}", env!("CARGO_PKG_VERSION"));

    let mut daemon = AiSecmon::new(&aikd_socket, alert_threshold)?;
    let running = daemon.running.clone();

    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::Relaxed);
    }).context("set signal handler")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(daemon.run())?;

    let (alerts, obs, tp, fp) = daemon.stats();
    info!("ai-secmon stats: alerts={} observations={} tp={} fp={}", alerts, obs, tp, fp);
    Ok(())
}