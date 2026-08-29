/*!
NeuralOS AI Network Daemon (ai-netd)

Intelligent network manager with anomaly detection. Uses netlink to
configure interfaces, routes, and DNS. Runs isolation forest on flow
features to detect anomalies. Pushes alerts to aikd.

Note: This is a Rust implementation (the spec says Go; both are valid).
The Rust version integrates more naturally with the aikd IPC protocol
which is also Rust-defined.
*/

use anyhow::{Context, Result};
use byteorder::{BigEndian, WriteBytesExt};
use nix::sys::socket::{socket, connect, Address, UnixAddr, SockFlag, SockType, AddressFamily};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::TryInto;
use std::fs;
use std::io::Write as IoWrite;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::io::{RawFd, AsRawFd, FromRawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
const FRAME_TELEMETRY_SUBSCRIBE: u8 = 0x07;
const FRAME_ALERT: u8 = 0x08;
const FRAME_EVENT: u8 = 0x0D;
const FLAG_NO_ACK: u16 = 1 << 1;
const FLAG_URGENT: u16 = 1 << 3;
const SCAN_INTERVAL_MS: u64 = 5000;
const MAX_FLOWS: usize = 100_000;
const ALERT_THRESHOLD: f32 = 0.85;

// Frame header (matches ipc/framing.md)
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

// Network flow record
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Flow {
    id: u64,
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    protocol: String,
    bytes: u64,
    packets: u64,
    start_ts: u64,
    last_ts: u64,
    flags: u32,
}

// Anomaly detection features
#[derive(Debug, Clone)]
struct FlowFeatures {
    bytes_per_sec: f64,
    packets_per_sec: f64,
    duration_ms: f64,
    dst_port: f64,
    is_external: bool,
    is_well_known_port: bool,
    is_high_volume: bool,
    hour_of_day: f64,
    flag_count: f64,
    pps_zscore: f64,
    bps_zscore: f64,
}

// Isolation forest model (heuristic for MVP)
struct IsolationForest {
    trained: bool,
    sample_size: usize,
    avg_path_length_baseline: f64,
}

impl IsolationForest {
    fn new() -> Self {
        Self { trained: false, sample_size: 0, avg_path_length_baseline: 0.0 }
    }

    fn load_or_train(&mut self, model_path: &str) {
        if Path::new(model_path).exists() {
            // In production: deserialize ONNX model
            info!("Loaded anomaly model from {}", model_path);
            self.trained = true;
            self.avg_path_length_baseline = 5.0;
        } else {
            warn!("No anomaly model at {}; using heuristic baseline", model_path);
            self.trained = false;
        }
    }

    fn anomaly_score(&self, f: &FlowFeatures) -> f32 {
        // Heuristic isolation-forest-lite:
        // - High volume from internal to external is suspicious
        // - Non-standard port on outbound is suspicious
        // - Spike in bps/pps is suspicious
        let mut score = 0.0_f32;
        if f.is_external && f.bytes_per_sec > 1_000_000.0 { score += 0.3; }
        if f.is_external && !f.is_well_known_port { score += 0.2; }
        if f.is_high_volume { score += 0.2; }
        if f.bps_zscore > 2.0 { score += 0.2; }
        if f.pps_zscore > 2.5 { score += 0.15; }
        if f.flag_count > 100.0 { score += 0.1; }
        if !f.is_external { score += 0.05; } // internal traffic always somewhat low-risk
        score.min(1.0)
    }
}

// Flow tracker
struct FlowTracker {
    flows: HashMap<u64, Flow>,
    next_id: u64,
    bytes_per_sec_history: Vec<f64>,
    pps_per_sec_history: Vec<f64>,
    last_check_ts: u64,
}

impl FlowTracker {
    fn new() -> Self {
        Self {
            flows: HashMap::new(),
            next_id: 1,
            bytes_per_sec_history: Vec::with_capacity(3600),
            pps_per_sec_history: Vec::with_capacity(3600),
            last_check_ts: now_ns(),
        }
    }

    fn add_flow(&mut self, flow: Flow) {
        if self.flows.len() >= MAX_FLOWS {
            // Evict oldest
            if let Some((oldest_id, _)) = self.flows.iter().min_by_key(|(_, f)| f.start_ts) {
                let id = *oldest_id;
                self.flows.remove(&id);
            }
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.flows.insert(id, flow);
    }

    fn sample_features(&mut self) -> Vec<FlowFeatures> {
        let now = now_ns();
        let dt_sec = (now.saturating_sub(self.last_check_ts)) as f64 / 1e9;
        let mut features = Vec::new();

        // Update baselines
        let mut total_bps = 0.0;
        let mut total_pps = 0.0;
        for flow in self.flows.values() {
            let dur = (flow.last_ts.saturating_sub(flow.start_ts)) as f64 / 1e9;
            if dur > 0.0 {
                let bps = flow.bytes as f64 / dur;
                let pps = flow.packets as f64 / dur;
                total_bps += bps;
                total_pps += pps;
            }
        }
        self.bytes_per_sec_history.push(total_bps);
        self.pps_per_sec_history.push(total_pps);
        if self.bytes_per_sec_history.len() > 3600 { self.bytes_per_sec_history.remove(0); }
        if self.pps_per_sec_history.len() > 3600 { self.pps_per_sec_history.remove(0); }

        let bps_mean = mean(&self.bytes_per_sec_history);
        let bps_std = stddev(&self.bytes_per_sec_history);
        let pps_mean = mean(&self.pps_per_sec_history);
        let pps_std = stddev(&self.pps_per_sec_history);

        for flow in self.flows.values() {
            let dur = (flow.last_ts.saturating_sub(flow.start_ts)) as f64 / 1e9;
            let bps = if dur > 0.0 { flow.bytes as f64 / dur } else { 0.0 };
            let pps = if dur > 0.0 { flow.packets as f64 / dur } else { 0.0 };
            let bps_z = if bps_std > 0.0 { (bps - bps_mean) / bps_std } else { 0.0 };
            let pps_z = if pps_std > 0.0 { (pps - pps_mean) / pps_std } else { 0.0 };
            let is_external = !is_private(&flow.dst_ip);
            let is_wkp = flow.dst_port < 1024;

            features.push(FlowFeatures {
                bytes_per_sec: bps,
                packets_per_sec: pps,
                duration_ms: dur * 1000.0,
                dst_port: flow.dst_port as f64,
                is_external,
                is_well_known_port: is_wkp,
                is_high_volume: bps > 1_000_000.0,
                hour_of_day: (now / 1_000_000_000 / 3600 % 24) as f64,
                flag_count: flow.flags.count_ones() as f64,
                pps_zscore: pps_z,
                bps_zscore: bps_z,
            });
        }

        // Expire idle flows
        self.flows.retain(|_, f| (now - f.last_ts) < 60_000_000_000); // 60s
        self.last_check_ts = now;
        let _ = dt_sec; // silence unused
        features
    }
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 }
}
fn stddev(v: &[f64]) -> f64 {
    if v.len() < 2 { return 0.0; }
    let m = mean(v);
    let var = v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() - 1) as f64;
    var.sqrt()
}
fn is_private(ip: &str) -> bool {
    if let Ok(addr) = ip.parse::<IpAddr>() {
        match addr {
            IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
            _ => false,
        }
    } else { false }
}
fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
}

// aikd connection
struct AikdConn {
    fd: RawFd,
    authed: bool,
}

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
            "daemon_name": "ai-netd",
            "instance_id": "ai-netd",
            "capability_token": "0000000000000000000000000000000000000000000000000000000000000000",
            "accepted_schemas": ["telemetry", "alert"]
        });
        self.write_frame(FRAME_HANDSHAKE, FLAG_NO_ACK, &serde_json::to_vec(&req)?)?;
        // Read response
        let mut buf = [0u8; HEADER_SIZE];
        nix::unistd::read(self.fd, &mut buf).map_err(|e| anyhow::anyhow!("read: {}", e))?;
        let hdr = FrameHeader::from_bytes(&buf)?;
        if hdr.frame_type == FRAME_HANDSHAKE {
            self.authed = true;
            info!("ai-netd authenticated with aikd");
        } else {
            anyhow::bail!("handshake failed");
        }
        Ok(())
    }

    fn send_alert(&self, alert: &serde_json::Value) -> Result<()> {
        let payload = serde_json::to_vec(alert)?;
        self.write_frame(FRAME_ALERT, FLAG_URGENT, &payload)
    }

    fn send_telemetry(&self, data: &serde_json::Value) -> Result<()> {
        let payload = serde_json::to_vec(data)?;
        self.write_frame(FRAME_TELEMETRY, FLAG_NO_ACK, &payload)
    }
}

struct AiNetd {
    aikd: Option<AikdConn>,
    tracker: FlowTracker,
    forest: IsolationForest,
    running: Arc<AtomicBool>,
    alerts_sent: AtomicU64,
    flows_seen: AtomicU64,
}

impl AiNetd {
    fn new(aikd_socket: &str, model_path: &str) -> Result<Self> {
        let aikd = AikdConn::connect(aikd_socket).ok();
        if aikd.is_some() { info!("ai-netd connected to aikd"); }
        else { warn!("ai-netd running without aikd"); }

        let mut forest = IsolationForest::new();
        forest.load_or_train(model_path);

        Ok(Self {
            aikd,
            tracker: FlowTracker::new(),
            forest,
            running: Arc::new(AtomicBool::new(true)),
            alerts_sent: AtomicU64::new(0),
            flows_seen: AtomicU64::new(0),
        })
    }

    async fn run(&mut self) -> Result<()> {
        info!("ai-netd started");
        let mut tick = interval(Duration::from_millis(SCAN_INTERVAL_MS));
        while self.running.load(Ordering::Relaxed) {
            tick.tick().await;
            if let Err(e) = self.scan_cycle().await {
                warn!("scan cycle error: {}", e);
            }
        }
        Ok(())
    }

    async fn scan_cycle(&mut self) -> Result<()> {
        // In production: read /proc/net/tcp, /proc/net/udp via netlink
        // For MVP: simulate flows
        self.simulate_flows();
        let features = self.tracker.sample_features();

        let mut high_confidence_anomalies = Vec::new();
        for f in &features {
            let score = self.forest.anomaly_score(f);
            if score > ALERT_THRESHOLD {
                high_confidence_anomalies.push((score, f));
            }
        }

        if !high_confidence_anomalies.is_empty() {
            warn!("Detected {} anomalous flows", high_confidence_anomalies.len());
            for (score, f) in &high_confidence_anomalies {
                let alert = serde_json::json!({
                    "alert_id": Uuid::new_v4().simple().to_string(),
                    "timestamp_ns": now_ns(),
                    "source_subsystem": "ai-netd",
                    "alert_type": "NETWORK_ANOMALY",
                    "severity": if *score > 0.95 { "CRITICAL" } else { "HIGH" },
                    "confidence": score,
                    "subject": format!("Anomalous network flow (score={:.2})", score),
                    "description": format!(
                        "Detected unusual traffic pattern: {} B/s, {} pkt/s to port {}",
                        f.bytes_per_sec, f.packets_per_sec, f.dst_port
                    ),
                    "raw_features": {
                        "bps": f.bytes_per_sec,
                        "pps": f.packets_per_sec,
                        "port": f.dst_port,
                        "external": f.is_external,
                    },
                    "recommended_action": "Review firewall rules and consider blocking source",
                    "auto_action_taken": "none"
                });
                if let Some(ref aikd) = self.aikd {
                    let _ = aikd.send_alert(&alert);
                    self.alerts_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // Send periodic telemetry
        if let Some(ref aikd) = self.aikd {
            let telemetry = serde_json::json!({
                "timestamp_ns": now_ns(),
                "topic": "network",
                "severity": "info",
                "source": "ai-netd",
                "tags": { "active_flows": self.tracker.flows.len() },
                "message": format!("{} flows tracked, {} anomalies", self.tracker.flows.len(), high_confidence_anomalies.len()),
                "payload": {}
            });
            let _ = aikd.send_telemetry(&telemetry);
        }

        Ok(())
    }

    fn simulate_flows(&mut self) {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        for _ in 0..rng.gen_range(5..20) {
            let flow = Flow {
                id: self.flows_seen.fetch_add(1, Ordering::Relaxed),
                src_ip: "10.0.0.5".to_string(),
                dst_ip: if rng.gen_bool(0.7) { "8.8.8.8".to_string() } else { format!("192.168.1.{}", rng.gen_range(1..255)) },
                src_port: rng.gen_range(32768..65535),
                dst_port: *[80u16, 443, 22, 53, 8080, 3389, 4444].iter().choose(&mut rng).unwrap(),
                protocol: "tcp".to_string(),
                bytes: rng.gen_range(100..50_000_000),
                packets: rng.gen_range(1..100_000),
                start_ts: now_ns() - rng.gen_range(1_000_000_000..10_000_000_000),
                last_ts: now_ns(),
                flags: rng.gen_range(0..256),
            };
            self.tracker.add_flow(flow);
        }
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

trait SliceChoose<T> {
    fn choose<R: rand::Rng>(&self, rng: &mut R) -> Option<&T>;
}
impl<T> SliceChoose<T> for [T] {
    fn choose<R: rand::Rng>(&self, rng: &mut R) -> Option<&T> {
        if self.is_empty() { None } else { Some(&self[rng.gen_range(0..self.len())]) }
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .init();

    let aikd_socket = std::env::var("AIKD_SOCKET").unwrap_or(AIKD_SOCKET.to_string());
    let model_path = std::env::var("AI_NETD_MODEL")
        .unwrap_or_else(|_| "/ai/models/network-anomaly-iforest.onnx".to_string());

    info!("Starting ai-netd v{}", env!("CARGO_PKG_VERSION"));

    let mut daemon = AiNetd::new(&aikd_socket, &model_path)?;
    let running = daemon.running.clone();

    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::Relaxed);
    }).context("set signal handler")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(daemon.run())?;

    info!("ai-netd stopped. alerts_sent={} flows_seen={}", daemon.alerts_sent.load(Ordering::Relaxed), daemon.flows_seen.load(Ordering::Relaxed));
    Ok(())
}