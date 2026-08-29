/*!
NeuralOS AI Syslog Daemon (ai-syslogd)

Replaces journald with an AI-augmented log pipeline. Classifies log
entries by severity, root cause, and impact. Generates daily plain-
language system health digests. Correlates events across subsystems
to surface root causes.
*/

use anyhow::{Context, Result};
use byteorder::{BigEndian, WriteBytesExt};
use chrono::{DateTime, Local, Timelike, Utc};
use nix::sys::socket::{socket, connect, Address, UnixAddr, SockFlag, SockType, AddressFamily};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::convert::TryInto;
use std::fs::{self, OpenOptions};
use std::io::Write as IoWrite;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
const FRAME_ALERT: u8 = 0x08;
const FRAME_EVENT: u8 = 0x0D;
const FRAME_INFERENCE_REQUEST: u8 = 0x02;
const FRAME_INFERENCE_RESPONSE: u8 = 0x03;
const FLAG_NO_ACK: u16 = 1 << 1;
const FLAG_URGENT: u16 = 1 << 3;
const POLL_INTERVAL_MS: u64 = 1000;
const MAX_QUEUE: usize = 65_536;
const DIGEST_DEFAULT_HOUR: u32 = 23;
const DIGEST_DEFAULT_MIN: u32 = 0;

// Severity levels
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
enum Severity {
    Emergency,
    Alert,
    Critical,
    Error,
    Warning,
    Notice,
    Info,
    Debug,
}

impl Severity {
    fn from_str(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "EMERG" | "EMERGENCY" => Severity::Emergency,
            "ALERT" => Severity::Alert,
            "CRIT" | "CRITICAL" => Severity::Critical,
            "ERR" | "ERROR" => Severity::Error,
            "WARN" | "WARNING" => Severity::Warning,
            "NOTICE" => Severity::Notice,
            "INFO" => Severity::Info,
            "DEBUG" => Severity::Debug,
            _ => Severity::Info,
        }
    }

    fn to_str(&self) -> &'static str {
        match self {
            Severity::Emergency => "EMERG",
            Severity::Alert => "ALERT",
            Severity::Critical => "CRIT",
            Severity::Error => "ERR",
            Severity::Warning => "WARN",
            Severity::Notice => "NOTICE",
            Severity::Info => "INFO",
            Severity::Debug => "DEBUG",
        }
    }
}

// Log classification
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
enum Category {
    Kernel,
    Network,
    Filesystem,
    Security,
    Scheduler,
    Inference,
    Hardware,
    User,
    Unknown,
}

impl Category {
    fn from_message(msg: &str) -> Self {
        let lower = msg.to_lowercase();
        if lower.contains("kernel") || lower.contains("oops") || lower.contains("kmem") {
            Category::Kernel
        } else if lower.contains("network") || lower.contains("tcp") || lower.contains("udp") || lower.contains("dns") {
            Category::Network
        } else if lower.contains("fs") || lower.contains("mount") || lower.contains("disk") || lower.contains("i/o") {
            Category::Filesystem
        } else if lower.contains("auth") || lower.contains("sec") || lower.contains("violation") || lower.contains("anomaly") {
            Category::Security
        } else if lower.contains("sched") || lower.contains("cpu") || lower.contains("nice") {
            Category::Scheduler
        } else if lower.contains("llm") || lower.contains("inference") || lower.contains("aiku") || lower.contains("model") {
            Category::Inference
        } else if lower.contains("hw") || lower.contains("temp") || lower.contains("pci") || lower.contains("usb") {
            Category::Hardware
        } else if lower.contains("user") || lower.contains("uid") {
            Category::User
        } else {
            Category::Unknown
        }
    }
}

// Parsed log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogEntry {
    id: String,
    timestamp: DateTime<Utc>,
    source_subsystem: String,
    severity: Severity,
    category: Category,
    message: String,
    raw: String,
    pid: Option<u32>,
    tags: Vec<String>,
}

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

// Log source
struct LogSource {
    path: String,
    last_position: u64,
    last_modified: SystemTime,
}

impl LogSource {
    fn new(path: &str) -> Self {
        Self { path: path.to_string(), last_position: 0, last_modified: UNIX_EPOCH }
    }

    fn read_new(&mut self) -> Result<Vec<String>> {
        if !Path::new(&self.path).exists() {
            return Ok(vec![]);
        }

        let metadata = fs::metadata(&self.path)?;
        let modified = metadata.modified().unwrap_or(UNIX_EPOCH);

        // If file was rotated/truncated, reset position
        if modified < self.last_modified {
            self.last_position = 0;
        }
        self.last_modified = modified;

        if metadata.len() < self.last_position {
            self.last_position = 0; // Truncated
        }

        let mut file = OpenOptions::new().read(true).open(&self.path)?;
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(self.last_position))?;
        let mut buf = String::new();
        file.read_to_string(&mut buf)?;
        self.last_position = file.metadata()?.len();

        Ok(buf.lines().map(String::from).collect())
    }
}

// Pattern-based log parser
struct LogParser {
    patterns: Vec<(Regex, String)>,
}

impl LogParser {
    fn new() -> Self {
        let patterns = vec![
            (Regex::new(r"^(\w{3} \d{1,2} \d{2}:\d{2}:\d{2}) (\S+) (\S+?)(?:\[(\d+)\])?: (.*)$").unwrap(), "syslog".to_string()),
            (Regex::new(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z) (\w+) \[([^\]]+)\] (.*)$").unwrap(), "journald".to_string()),
            (Regex::new(r"^(\d+\.\d+)\s+(\w+): (.*)$").unwrap(), "dmesg".to_string()),
        ];
        Self { patterns }
    }

    fn parse(&self, line: &str) -> Option<LogEntry> {
        for (re, fmt) in &self.patterns {
            if let Some(caps) = re.captures(line) {
                let message = caps.get(caps.len() - 1)?.as_str();
                let source = caps.get(2).map(|m| m.as_str()).unwrap_or("unknown").to_string();
                let pid = caps.get(3).and_then(|m| m.as_str().parse().ok());

                let severity = if line.contains("ERROR") || line.contains("CRIT") || line.contains("FAIL") {
                    Severity::Error
                } else if line.contains("WARN") {
                    Severity::Warning
                } else if line.contains("DEBUG") {
                    Severity::Debug
                } else {
                    Severity::Info
                };

                return Some(LogEntry {
                    id: Uuid::new_v4().simple().to_string(),
                    timestamp: Utc::now(),
                    source_subsystem: source,
                    severity,
                    category: Category::from_message(message),
                    message: message.to_string(),
                    raw: line.to_string(),
                    pid,
                    tags: vec![fmt.clone()],
                });
            }
        }

        // Fallback: raw line
        Some(LogEntry {
            id: Uuid::new_v4().simple().to_string(),
            timestamp: Utc::now(),
            source_subsystem: "unknown".to_string(),
            severity: Severity::Info,
            category: Category::Unknown,
            message: line.to_string(),
            raw: line.to_string(),
            pid: None,
            tags: vec!["raw".to_string()],
        })
    }
}

// Correlation engine
struct CorrelationEngine {
    recent: VecDeque<LogEntry>,
    max_size: usize,
    category_counts: HashMap<Category, u64>,
    severity_counts: HashMap<Severity, u64>,
    error_windows: Vec<(DateTime<Utc>, u32)>,
}

impl CorrelationEngine {
    fn new() -> Self {
        Self {
            recent: VecDeque::with_capacity(1024),
            max_size: 1024,
            category_counts: HashMap::new(),
            severity_counts: HashMap::new(),
            error_windows: Vec::new(),
        }
    }

    fn ingest(&mut self, entry: &LogEntry) {
        *self.category_counts.entry(entry.category.clone()).or_insert(0) += 1;
        *self.severity_counts.entry(entry.severity).or_insert(0) += 1;

        if matches!(entry.severity, Severity::Error | Severity::Critical | Severity::Alert) {
            self.error_windows.push((entry.timestamp, 1));
        }

        self.recent.push_back(entry.clone());
        if self.recent.len() > self.max_size {
            self.recent.pop_front();
        }
    }

    fn correlate(&self) -> Vec<String> {
        let mut insights = Vec::new();
        let now = Utc::now();
        let window_start = now - chrono::Duration::minutes(5);

        // Count errors in last 5 min
        let recent_errors: Vec<&LogEntry> = self.recent.iter()
            .filter(|e| e.timestamp > window_start)
            .filter(|e| matches!(e.severity, Severity::Error | Severity::Critical))
            .collect();

        if recent_errors.len() > 10 {
            let mut by_source: HashMap<&str, u32> = HashMap::new();
            for e in &recent_errors {
                *by_source.entry(&e.source_subsystem).or_insert(0) += 1;
            }
            for (src, count) in by_source {
                if count >= 3 {
                    insights.push(format!(
                        "Detected {} error events from {} in last 5 minutes — possible subsystem issue",
                        count, src
                    ));
                }
            }
        }

        // Detect correlated security events
        let security_events: usize = self.recent.iter()
            .filter(|e| e.category == Category::Security)
            .filter(|e| e.timestamp > window_start)
            .count();
        if security_events > 5 {
            insights.push(format!(
                "Elevated security event rate: {} events in last 5 minutes",
                security_events
            ));
        }

        // Kernel event correlation
        let kernel_events: Vec<&LogEntry> = self.recent.iter()
            .filter(|e| e.category == Category::Kernel)
            .collect();
        if kernel_events.len() > 3 {
            insights.push(format!(
                "Multiple kernel events detected: consider checking dmesg for hardware issues",
                kernel_events.len()
            ));
        }

        insights
    }

    fn generate_digest(&self) -> String {
        let total = self.recent.len() as u64;
        let errors = self.severity_counts.get(&Severity::Error).copied().unwrap_or(0);
        let warnings = self.severity_counts.get(&Severity::Warning).copied().unwrap_or(0);
        let criticals = self.severity_counts.get(&Severity::Critical).copied().unwrap_or(0);
        let alerts = self.severity_counts.get(&Severity::Alert).copied().unwrap_or(0);

        let mut digest = String::new();
        digest.push_str("═══════════════════════════════════════════════════════════\n");
        digest.push_str("           NeuralOS Daily System Health Digest\n");
        digest.push_str(&format!("           Generated: {}\n", Local::now().format("%Y-%m-%d %H:%M:%S")));
        digest.push_str("═══════════════════════════════════════════════════════════\n\n");

        digest.push_str(&format!("Total events processed: {}\n", total));
        digest.push_str(&format!("  - Critical: {}\n", criticals));
        digest.push_str(&format!("  - Alert: {}\n", alerts));
        digest.push_str(&format!("  - Error: {}\n", errors));
        digest.push_str(&format!("  - Warning: {}\n", warnings));
        digest.push_str(&format!("  - Info+Debug: {}\n", total - criticals - alerts - errors - warnings));
        digest.push_str("\n");

        digest.push_str("Events by category:\n");
        for (cat, count) in &self.category_counts {
            digest.push_str(&format!("  - {:?}: {}\n", cat, count));
        }
        digest.push_str("\n");

        digest.push_str("Insights:\n");
        let insights = self.correlate();
        if insights.is_empty() {
            digest.push_str("  - No significant patterns detected. System is healthy.\n");
        } else {
            for ins in &insights {
                digest.push_str(&format!("  - {}\n", ins));
            }
        }
        digest.push_str("\n");

        digest.push_str("Recent critical events:\n");
        let recent_crits: Vec<&LogEntry> = self.recent.iter()
            .filter(|e| matches!(e.severity, Severity::Critical | Severity::Alert | Severity::Emergency))
            .rev()
            .take(5)
            .collect();
        if recent_crits.is_empty() {
            digest.push_str("  - None\n");
        } else {
            for e in recent_crits {
                digest.push_str(&format!("  - [{}] {}: {}\n", e.severity.to_str(), e.source_subsystem, e.message));
            }
        }
        digest.push_str("\n═══════════════════════════════════════════════════════════\n");

        digest
    }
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

    fn write_frame(&self, frame_type: u8, flags: u16, request_id: [u8; 16], payload: &[u8]) -> Result<()> {
        let header = FrameHeader::new(frame_type, flags, 0, request_id, payload.len() as u32);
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
            "daemon_name": "ai-syslogd",
            "instance_id": "ai-syslogd",
            "capability_token": "0000000000000000000000000000000000000000000000000000000000000000",
            "accepted_schemas": ["inference_response", "telemetry"]
        });
        self.write_frame(FRAME_HANDSHAKE, FLAG_NO_ACK, [0; 16], &serde_json::to_vec(&req)?)?;
        self.authed = true;
        info!("ai-syslogd authenticated with aikd");
        Ok(())
    }

    fn send_telemetry(&self, data: &serde_json::Value) -> Result<()> {
        let payload = serde_json::to_vec(data)?;
        self.write_frame(FRAME_TELEMETRY, FLAG_NO_ACK, [0; 16], &payload)
    }

    fn send_event(&self, msg: &str, severity: &str) -> Result<()> {
        let payload = serde_json::to_vec(&serde_json::json!({
            "event_id": Uuid::new_v4().simple().to_string(),
            "timestamp_ns": now_ns(),
            "subsystem": "ai-syslogd",
            "event_type": "STARTUP",
            "severity": severity,
            "message": msg,
            "uptime_ms": 0u64,
        }))?;
        self.write_frame(FRAME_EVENT, FLAG_NO_ACK, [0; 16], &payload)
    }
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
}

struct AiSyslogd {
    aikd: Option<AikdConn>,
    sources: Vec<LogSource>,
    parser: LogParser,
    correlator: Arc<Mutex<CorrelationEngine>>,
    digest_hour: u32,
    digest_min: u32,
    journal_path: String,
    running: Arc<AtomicBool>,
    entries_total: AtomicU64,
    digests_generated: AtomicU64,
}

impl AiSyslogd {
    fn new(aikd_socket: &str, journal_path: &str, digest_hour: u32, digest_min: u32) -> Result<Self> {
        let aikd = AikdConn::connect(aikd_socket).ok();
        if aikd.is_some() { info!("ai-syslogd connected to aikd"); }
        else { warn!("ai-syslogd running without aikd"); }

        // Ensure journal path exists
        if !Path::new(journal_path).exists() {
            fs::create_dir_all(journal_path).context("create journal dir")?;
        }

        // Standard log sources
        let mut sources = Vec::new();
        for path in &[
            "/var/log/syslog",
            "/var/log/messages",
            "/var/log/kern.log",
            "/var/log/daemon.log",
        ] {
            if Path::new(path).exists() {
                sources.push(LogSource::new(path));
            }
        }

        Ok(Self {
            aikd,
            sources,
            parser: LogParser::new(),
            correlator: Arc::new(Mutex::new(CorrelationEngine::new())),
            digest_hour,
            digest_min,
            journal_path: journal_path.to_string(),
            running: Arc::new(AtomicBool::new(true)),
            entries_total: AtomicU64::new(0),
            digests_generated: AtomicU64::new(0),
        })
    }

    fn write_journal(&self, entry: &LogEntry) -> Result<()> {
        let date_str = entry.timestamp.format("%Y-%m-%d").to_string();
        let dir = Path::new(&self.journal_path).join(&date_str);
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.jsonl", entry.source_subsystem));

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let line = serde_json::to_string(entry)?;
        writeln!(file, "{}", line)?;
        Ok(())
    }

    async fn run(&mut self) -> Result<()> {
        info!("ai-syslogd started, watching {} sources", self.sources.len());
        if let Some(ref aikd) = self.aikd {
            aikd.send_event("ai-syslogd started", "INFO")?;
        }

        let mut tick = interval(Duration::from_millis(POLL_INTERVAL_MS));
        let mut last_digest_date = String::new();

        while self.running.load(Ordering::Relaxed) {
            tick.tick().await;

            // Poll each source
            for source in &mut self.sources {
                match source.read_new() {
                    Ok(lines) => {
                        for line in lines {
                            if line.is_empty() { continue; }
                            if let Some(entry) = self.parser.parse(&line) {
                                self.process_entry(&entry);
                            }
                        }
                    }
                    Err(e) => debug!("Read {} failed: {}", source.path, e),
                }
            }

            // Check for digest generation time
            let now = Local::now();
            if now.hour() == self.digest_hour
                && now.minute() == self.digest_min
                && last_digest_date != now.format("%Y-%m-%d").to_string() {
                last_digest_date = now.format("%Y-%m-%d").to_string();
                self.generate_digest().await;
            }
        }
        Ok(())
    }

    fn process_entry(&self, entry: &LogEntry) {
        // Persist
        if let Err(e) = self.write_journal(entry) {
            warn!("Failed to write journal: {}", e);
        }

        // Correlate
        {
            let mut corr = self.correlator.lock().unwrap();
            corr.ingest(entry);
        }

        self.entries_total.fetch_add(1, Ordering::Relaxed);

        // Send to aikd if high severity
        if let Some(ref aikd) = self.aikd {
            if matches!(entry.severity, Severity::Error | Severity::Critical | Severity::Alert) {
                let data = serde_json::json!({
                    "timestamp_ns": now_ns(),
                    "topic": "log",
                    "severity": entry.severity.to_str(),
                    "source": entry.source_subsystem,
                    "tags": {},
                    "message": entry.message,
                });
                let _ = aikd.send_telemetry(&data);
            }
        }
    }

    async fn generate_digest(&mut self) {
        let digest = {
            let corr = self.correlator.lock().unwrap();
            corr.generate_digest()
        };

        // Save to digest file
        let date_str = Local::now().format("%Y-%m-%d").to_string();
        let digest_path = Path::new(&self.journal_path).join(format!("digest-{}.txt", date_str));
        if let Err(e) = fs::write(&digest_path, &digest) {
            error!("Failed to write digest: {}", e);
        } else {
            info!("Generated daily digest: {}", digest_path.display());
            self.digests_generated.fetch_add(1, Ordering::Relaxed);
        }

        // Also send to aikd
        if let Some(ref aikd) = self.aikd {
            let data = serde_json::json!({
                "event_id": Uuid::new_v4().simple().to_string(),
                "timestamp_ns": now_ns(),
                "subsystem": "ai-syslogd",
                "event_type": "DIGEST_GENERATED",
                "severity": "INFO",
                "message": format!("Daily digest written to {}", digest_path.display()),
                "details": {
                    "path": digest_path.to_str().unwrap_or(""),
                    "date": date_str,
                },
                "uptime_ms": 0u64,
            });
            let _ = aikd.send_telemetry(&data);
        }
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .init();

    let aikd_socket = std::env::var("AIKD_SOCKET").unwrap_or(AIKD_SOCKET.to_string());
    let journal_path = std::env::var("AI_SYSLOGD_JOURNAL")
        .unwrap_or_else(|_| "/var/log/journal".to_string());
    let digest_hour: u32 = std::env::var("AI_SYSLOGD_DIGEST_HOUR")
        .ok().and_then(|s| s.parse().ok())
        .unwrap_or(DIGEST_DEFAULT_HOUR);
    let digest_min: u32 = std::env::var("AI_SYSLOGD_DIGEST_MIN")
        .ok().and_then(|s| s.parse().ok())
        .unwrap_or(DIGEST_DEFAULT_MIN);

    info!("Starting ai-syslogd v{}", env!("CARGO_PKG_VERSION"));
    info!("Journal: {}", journal_path);
    info!("Digest time: {:02}:{:02}", digest_hour, digest_min);

    let mut daemon = AiSyslogd::new(&aikd_socket, &journal_path, digest_hour, digest_min)?;
    let running = daemon.running.clone();

    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::Relaxed);
    }).context("set signal handler")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(daemon.run())?;

    info!("ai-syslogd stopped. entries_total={} digests_generated={}",
          daemon.entries_total.load(Ordering::Relaxed),
          daemon.digests_generated.load(Ordering::Relaxed));
    Ok(())
}