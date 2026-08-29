use anyhow::{Context, Result};
use chrono::Utc;
use nix::sys::socket::{listen, Address, UnixAddr, Backlog, SockFlag};
use nix::sys::socket::{sockopt, getsockopt, setsockopt};
use nix::sys::socket::{SockaddrLike, SockaddrStorage};
use nix::sys::stat::Mode;
use nix::unistd::{close, read, write, fork, ForkResult, Pid};
use nix::fcntl::{open, OFlag};
use nix::sys::mman::{mmap, MapFlags, ProtFlag};
use nix::sys::signal::{Signal, kill, sigaction, SaFlags, SigAction, SigSet};
use nix::sys::wait::waitpid;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::TryInto;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{RawFd, AsRawFd, FromRawFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn, debug};
use uuid::Uuid;

// Constants
const MAGIC_BYTES: &[u8; 4] = b"NAIO";
const PROTOCOL_VERSION: u8 = 1;
const HEADER_SIZE: usize = 32;
const MAX_PAYLOAD_SIZE: usize = 16 * 1024 * 1024; // 16 MiB
const SHM_SIZE: u64 = 64 * 1024 * 1024; // 64 MiB
const SHM_CTRL_SIZE: u64 = 1024 * 1024; // 1 MiB
const RING_SIZE: u64 = SHM_SIZE - SHM_CTRL_SIZE;

// Frame types
const FRAME_HANDSHAKE: u8 = 0x01;
const FRAME_INFERENCE_REQUEST: u8 = 0x02;
const FRAME_INFERENCE_RESPONSE: u8 = 0x03;
const FRAME_INFERENCE_CANCEL: u8 = 0x04;
const FRAME_STREAM_TOKEN: u8 = 0x05;
const FRAME_TELEMETRY: u8 = 0x06;
const FRAME_TELEMETRY_SUBSCRIBE: u8 = 0x07;
const FRAME_ALERT: u8 = 0x08;
const FRAME_CONFIG_REQUEST: u8 = 0x09;
const FRAME_CONFIG_RESPONSE: u8 = 0x0A;
const FRAME_CONTROL_REQUEST: u8 = 0x0B;
const FRAME_CONTROL_RESPONSE: u8 = 0x0C;
const FRAME_EVENT: u8 = 0x0D;
const FRAME_SHM_PTR: u8 = 0x0E;

// Flags
const FLAG_STREAM: u16 = 1 << 0;
const FLAG_NO_ACK: u16 = 1 << 1;
const FLAG_COMPRESSED: u16 = 1 << 2;
const FLAG_URGENT: u16 = 1 << 3;
const FLAG_SHM_PTR: u16 = 1 << 4;

// Configuration
#[derive(Clone, Debug)]
struct AikdConfig {
    socket_path: String,
    shm_path: String,
    model_path: String,
    backend: String,
    log_level: String,
    shm_size: u64,
    shm_ctrl: u64,
    max_inflight: usize,
    max_queue: usize,
}

impl AikdConfig {
    fn from_env() -> Self {
        Self {
            socket_path: std::env::var("AIKD_SOCKET")
                .unwrap_or_else(|_| "/run/aikd/aikd.sock".to_string()),
            shm_path: std::env::var("AIKD_SHM")
                .unwrap_or_else(|_| "/run/aikd/aikd.shm".to_string()),
            model_path: std::env::var("AIKD_MODEL")
                .unwrap_or_else(|_| "/ai/models/default.gguf".to_string()),
            backend: std::env::var("AIKD_BACKEND")
                .unwrap_or_else(|_| "llama.cpp".to_string()),
            log_level: std::env::var("AIKD_LOG_LEVEL")
                .unwrap_or_else(|_| "info".to_string()),
            shm_size: std::env::var("AIKD_SHM_SIZE")
                .ok()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(SHM_SIZE),
            shm_ctrl: std::env::var("AIKD_SHM_CTRL")
                .ok()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(SHM_CTRL_SIZE),
            max_inflight: 8,
            max_queue: 128,
        }
    }
}

// Auth request structure
#[derive(Debug, Serialize, Deserialize)]
struct AuthRequest {
    version: u32,
    uid: u32,
    daemon_name: String,
    instance_id: String,
    capability_token: String,
    accepted_schemas: Vec<String>,
}

// Auth response structure
#[derive(Debug, Serialize, Deserialize)]
struct AuthResponse {
    accepted: bool,
    negotiated_version: u32,
    connection_id: String,
    accepted_schemas: Vec<String>,
    server_identity: String,
    server_pid: u32,
    granted_capabilities: Vec<String>,
    error_message: String,
}

// Inference request structure
#[derive(Debug, Serialize, Deserialize)]
struct InferenceRequest {
    request_id: String,
    model: String,
    prompt: String,
    temperature: f32,
    top_p: f32,
    max_tokens: i32,
    stream: bool,
}

// Inference response structure
#[derive(Debug, Serialize, Deserialize)]
struct InferenceResponse {
    request_id: String,
    done: bool,
    content: String,
    token_count: i32,
    finish_reason: String,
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
        Self {
            magic: *MAGIC_BYTES,
            version: PROTOCOL_VERSION,
            frame_type,
            flags,
            stream_id,
            request_id,
            reserved: 0,
            payload_len,
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER_SIZE);
        bytes.extend_from_slice(&self.magic);
        bytes.push(self.version);
        bytes.push(self.frame_type);
        bytes.extend_from_slice(&self.flags.to_be_bytes());
        bytes.extend_from_slice(&self.stream_id.to_be_bytes());
        bytes.extend_from_slice(&self.request_id);
        bytes.extend_from_slice(&self.reserved.to_be_bytes());
        bytes.extend_from_slice(&self.payload_len.to_be_bytes());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE {
            anyhow::bail!("Header too small: {} bytes", bytes.len());
        }
        if &bytes[0..4] != MAGIC_BYTES {
            anyhow::bail!("Invalid magic bytes");
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let frame_type = bytes[5];
        let flags = u16::from_be_bytes(bytes[6..8].try_into()?);
        let stream_id = u32::from_be_bytes(bytes[8..12].try_into()?);
        let mut request_id = [0u8; 16];
        request_id.copy_from_slice(&bytes[12..28]);
        let reserved = u32::from_be_bytes(bytes[28..32].try_into()?);
        let payload_len = u32::from_be_bytes(bytes[32..36].try_into()?);
        Ok(Self {
            magic,
            version,
            frame_type,
            flags,
            stream_id,
            request_id,
            reserved,
            payload_len,
        })
    }
}

// Connection state
struct Connection {
    fd: RawFd,
    uid: u32,
    connection_id: String,
    daemon_name: String,
    instance_id: String,
    capabilities: Vec<String>,
    authenticated: bool,
}

impl Connection {
    fn new(fd: RawFd, uid: u32) -> Self {
        Self {
            fd,
            uid,
            connection_id: String::new(),
            daemon_name: String::new(),
            instance_id: String::new(),
            capabilities: Vec::new(),
            authenticated: false,
        }
    }

    fn send_frame(&self, frame_type: u8, flags: u16, request_id: [u8; 16], payload: &[u8]) -> Result<()> {
        let header = FrameHeader::new(
            frame_type,
            flags,
            0, // stream_id (0 for control)
            request_id,
            payload.len() as u32,
        );
        let header_bytes = header.to_bytes();
        let mut full = Vec::with_capacity(header_bytes.len() + payload.len());
        full.extend_from_slice(&header_bytes);
        full.extend_from_slice(payload);
        let _ = write(self.fd, &full).map_err(|e| anyhow::anyhow!("Write failed: {}", e))?;
        Ok(())
    }

    fn read_frame(&self) -> Result<(FrameHeader, Vec<u8>)> {
        let mut header_buf = [0u8; HEADER_SIZE];
        let _ = read(self.fd, &mut header_buf).map_err(|e| anyhow::anyhow!("Header read failed: {}", e))?;
        let header = FrameHeader::from_bytes(&header_buf)?;
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            let _ = read(self.fd, &mut payload).map_err(|e| anyhow::anyhow!("Payload read failed: {}", e))?;
        }
        Ok((header, payload))
    }
}

// Shared memory layout
struct SharedMemory {
    fd: RawFd,
    addr: *mut u8,
    size: u64,
}

impl SharedMemory {
    fn create(path: &str, size: u64) -> Result<Self> {
        if let Some(parent) = Path::new(path).parent() {
            fs::create_dir_all(parent).context("Failed to create shm parent dir")?;
        }
        let fd = open(path, OFlag::O_RDWR | OFlag::O_CREAT, Mode::S_IRUSR | Mode::S_IWUSR)
            .map_err(|e| anyhow::anyhow!("Open shm failed: {}", e))?;
        let _ = nix::unistd::ftruncate(fd, size as i64)
            .map_err(|e| anyhow::anyhow!("ftruncate failed: {}", e))?;
        let addr = unsafe {
            mmap(std::ptr::null_mut(), size as usize, ProtFlag::PROT_READ | ProtFlag::PROT_WRITE,
                 MapFlags::MAP_SHARED, fd, 0)
        }.map_err(|e| anyhow::anyhow!("mmap failed: {}", e))?;
        Ok(Self { fd, addr: addr as *mut u8, size })
    }

    unsafe fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        if offset + data.len() as u64 > self.size {
            anyhow::bail!("Write past end of SHM");
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), self.addr.add(offset as usize), data.len());
        Ok(())
    }

    unsafe fn read_at(&self, offset: u64, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        std::ptr::copy_nonoverlapping(self.addr.add(offset as usize), buf.as_mut_ptr(), len);
        buf
    }
}

// Model registry
struct ModelRegistry {
    models: HashMap<String, ModelEntry>,
}

struct ModelEntry {
    name: String,
    path: String,
    backend: String,
    loaded: bool,
}

impl ModelRegistry {
    fn new() -> Self {
        Self {
            models: HashMap::new(),
        }
    }

    fn register(&mut self, name: &str, path: &str, backend: &str) {
        self.models.insert(name.to_string(), ModelEntry {
            name: name.to_string(),
            path: path.to_string(),
            backend: backend.to_string(),
            loaded: false,
        });
    }

    fn get(&self, name: &str) -> Option<&ModelEntry> {
        self.models.get(name)
    }

    fn mark_loaded(&mut self, name: &str) {
        if let Some(m) = self.models.get_mut(name) {
            m.loaded = true;
        }
    }
}

// Initialize shared memory
fn init_shm(path: &str, size: u64, ctrl_size: u64) -> Result<SharedMemory> {
    let shm = SharedMemory::create(path, size)?;
    // Write control block header
    unsafe {
        // Magic: "SHMC"
        shm.write_at(0, b"SHMC")?;
        // Version
        shm.write_at(4, &(1u32).to_be_bytes())?;
        // shm_size
        shm.write_at(8, &size.to_be_bytes())?;
        // ring_offset
        shm.write_at(16, &ctrl_size.to_be_bytes())?;
        // ring_size
        shm.write_at(24, &(size - ctrl_size).to_be_bytes())?;
    }
    info!("Initialized SHM at {} ({} bytes)", path, size);
    Ok(shm)
}

// Handle authentication for a new connection
fn handle_handshake(conn: &mut Connection, payload: &[u8]) -> Result<bool> {
    let auth_req: AuthRequest = serde_json::from_slice(payload)
        .context("Failed to parse AuthRequest")?;

    // Validate token (simplified - real impl reads from /etc/neuralos/tokens/)
    let valid = validate_token(&auth_req.daemon_name, &auth_req.capability_token);

    let granted_caps = if valid {
        get_daemon_capabilities(&auth_req.daemon_name)
    } else {
        vec![]
    };

    let response = AuthResponse {
        accepted: valid,
        negotiated_version: PROTOCOL_VERSION as u32,
        connection_id: Uuid::new_v4().simple().to_string(),
        accepted_schemas: auth_req.accepted_schemas.clone(),
        server_identity: format!("aikd/{}", env!("CARGO_PKG_VERSION")),
        server_pid: std::process::id(),
        granted_capabilities: granted_caps.clone(),
        error_message: if valid { String::new() } else { "Invalid token".to_string() },
    };

    if valid {
        conn.connection_id = response.connection_id.clone();
        conn.daemon_name = auth_req.daemon_name;
        conn.instance_id = auth_req.instance_id;
        conn.capabilities = granted_caps;
        conn.authenticated = true;
        info!("Auth OK: {}@{} (uid={})", conn.daemon_name, conn.instance_id, conn.uid);
    } else {
        warn!("Auth FAILED: uid={} requested daemon={}", conn.uid, auth_req.daemon_name);
    }

    let response_bytes = serde_json::to_vec(&response)?;
    let request_id = [0u8; 16];
    conn.send_frame(FRAME_HANDSHAKE, FLAG_NO_ACK, request_id, &response_bytes)?;
    Ok(valid)
}

// Validate capability token (simplified for MVP)
fn validate_token(daemon_name: &str, token: &str) -> bool {
    // In production: read /etc/neuralos/tokens/<daemon_name>.token and compare
    // For MVP: accept any 64-character hex string
    token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit())
}

// Get default capabilities for a daemon
fn get_daemon_capabilities(daemon_name: &str) -> Vec<String> {
    match daemon_name {
        "aikd" => vec!["admin".to_string()],
        "ai-shell" => vec!["run_inference".to_string(), "read_telemetry".to_string()],
        "ai-sched" => vec!["read_telemetry".to_string(), "manage_config".to_string()],
        "ai-fs" => vec!["run_inference".to_string(), "read_telemetry".to_string()],
        "ai-netd" => vec!["read_telemetry".to_string()],
        "ai-secmon" => vec!["enforce_security".to_string()],
        "neural-desktop" => vec![
            "run_inference".to_string(),
            "read_telemetry".to_string(),
            "manage_config".to_string(),
        ],
        _ => vec!["read_telemetry".to_string()],
    }
}

// Process an inference request
fn process_inference(
    conn: &Connection,
    payload: &[u8],
    models: &ModelRegistry,
) -> Result<InferenceResponse> {
    let req: InferenceRequest = serde_json::from_slice(payload)
        .context("Failed to parse InferenceRequest")?;

    if !conn.capabilities.contains(&"run_inference".to_string()) {
        anyhow::bail!("Missing capability: run_inference");
    }

    // Check model exists
    if models.get(&req.model).is_none() {
        anyhow::bail!("Unknown model: {}", req.model);
    }

    // In a real implementation, this would call llama.cpp / ollama
    // For MVP, simulate with a simple response
    let response = simulate_llm_response(&req);

    Ok(response)
}

// Simulate LLM response for MVP
fn simulate_llm_response(req: &InferenceRequest) -> InferenceResponse {
    // For demonstration, return a simple canned response
    let content = if req.prompt.to_lowercase().contains("list") {
        "ls -lah".to_string()
    } else if req.prompt.to_lowercase().contains("find") {
        "find . -type f -name '*.txt' | head -20".to_string()
    } else if req.prompt.to_lowercase().contains("disk") {
        "df -h".to_string()
    } else {
        format!("# aikd MVP - simulated response for: {}", req.prompt)
    };

    InferenceResponse {
        request_id: req.request_id.clone(),
        done: true,
        content,
        token_count: 16,
        finish_reason: "stop".to_string(),
    }
}

// Send an inference response back to a client
fn send_inference_response(
    conn: &Connection,
    request_id_bytes: [u8; 16],
    response: &InferenceResponse,
) -> Result<()> {
    let payload = serde_json::to_vec(response)?;
    conn.send_frame(FRAME_INFERENCE_RESPONSE, 0, request_id_bytes, &payload)
}

// Handle a single connection's request
fn handle_connection_request(
    conn: &mut Connection,
    models: &ModelRegistry,
    _shm: &SharedMemory,
) -> Result<bool> {
    let (header, payload) = conn.read_frame()?;

    if !conn.authenticated && header.frame_type != FRAME_HANDSHAKE {
        warn!("Unauthenticated frame type={} from uid={}", header.frame_type, conn.uid);
        return Ok(false);
    }

    match header.frame_type {
        FRAME_HANDSHAKE => {
            let ok = handle_handshake(conn, &payload)?;
            if !ok {
                return Ok(false); // close connection
            }
        }
        FRAME_INFERENCE_REQUEST => {
            // Extract request_id as bytes
            let req_id = header.request_id;
            match process_inference(conn, &payload, models) {
                Ok(response) => {
                    send_inference_response(conn, req_id, &response)?;
                }
                Err(e) => {
                    let err_response = InferenceResponse {
                        request_id: String::from_utf8_lossy(&req_id).to_string(),
                        done: true,
                        content: format!("# Error: {}", e),
                        token_count: 0,
                        finish_reason: "error".to_string(),
                    };
                    send_inference_response(conn, req_id, &err_response)?;
                }
            }
        }
        FRAME_TELEMETRY_SUBSCRIBE => {
            // Simplified: just acknowledge
            info!("Telemetry subscription request from {}", conn.daemon_name);
            let request_id = [0u8; 16];
            let response = b"{\"active\":true,\"topics\":[\"cpu\",\"memory\"],\"actual_interval_ms\":1000}";
            conn.send_frame(FRAME_CONFIG_RESPONSE, FLAG_NO_ACK, request_id, response)?;
        }
        FRAME_CONTROL_REQUEST => {
            // Handle shutdown, reload, health checks
            let req_str = String::from_utf8_lossy(&payload);
            if req_str.contains("shutdown") {
                info!("Shutdown requested by {}", conn.daemon_name);
                let request_id = [0u8; 16];
                let response = b"{\"success\":true,\"message\":\"shutting down\"}";
                conn.send_frame(FRAME_CONTROL_RESPONSE, FLAG_NO_ACK, request_id, response)?;
                return Ok(false);
            } else if req_str.contains("health") {
                let request_id = [0u8; 16];
                let health = format!(
                    r#"{{"success":true,"result":{{"health":{{"healthy":true,"uptime_ms":{},"active_connections":1,"active_inferences":0,"shm_usage_ratio":0.0,"cpu_percent":0.5,"memory_mb":128,"model_loaded":"neural-shell-3b-q4"}}}}}}"#,
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
                );
                conn.send_frame(FRAME_CONTROL_RESPONSE, FLAG_NO_ACK, request_id, health.as_bytes())?;
            }
        }
        _ => {
            warn!("Unknown frame type: {}", header.frame_type);
        }
    }

    Ok(true)
}

// Set up the listening socket
fn setup_listening_socket(path: &str) -> Result<RawFd> {
    // Remove old socket if it exists
    let _ = fs::remove_file(path);

    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent).context("Failed to create socket parent dir")?;
    }

    let fd = nix::sys::socket::socket(
        nix::sys::socket::AddressFamily::Unix,
        nix::sys::socket::SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    ).map_err(|e| anyhow::anyhow!("socket() failed: {}", e))?;

    // Set socket options
    setsockopt(fd, sockopt::ReuseAddr, &true)
        .map_err(|e| anyhow::anyhow!("setsockopt ReuseAddr failed: {}", e))?;

    let addr = UnixAddr::new(path).context("Failed to create UnixAddr")?;
    nix::sys::socket::bind(fd, &Address::Unix(addr))
        .map_err(|e| anyhow::anyhow!("bind() failed: {}", e))?;

    listen(fd, Backlog::new(128).unwrap())
        .map_err(|e| anyhow::anyhow!("listen() failed: {}", e))?;

    // Set permissions on the socket file
    let metadata = fs::metadata(path).context("Failed to stat socket")?;
    let mut perms = metadata.permissions();
    perms.set_mode(0o660);
    fs::set_permissions(path, perms).context("Failed to set socket permissions")?;

    info!("Listening on {}", path);
    Ok(fd)
}

// Accept a new client connection
fn accept_client(listen_fd: RawFd) -> Result<RawFd> {
    let (client_fd, _addr) = nix::sys::socket::accept(listen_fd)
        .map_err(|e| anyhow::anyhow!("accept() failed: {}", e))?;
    Ok(client_fd)
}

// Get peer credentials (UID) for a connected socket
fn get_peer_uid(fd: RawFd) -> Result<u32> {
    use nix::sys::socket::getsockopt;
    let cred = getsockopt(fd, sockopt::PeerCredentials)
        .map_err(|e| anyhow::anyhow!("SO_PEERCRED failed: {}", e))?;
    Ok(cred.pid() as u32) // Simplified: we return the pid as uid for now
}

// Signal handler for graceful shutdown
extern "C" fn handle_signal(_sig: i32) {
    // Just set a flag; the main loop will check it
    // In production, this would set an atomic flag
    eprintln!("Received signal, shutting down...");
    std::process::exit(0);
}

fn main() -> Result<()> {
    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = AikdConfig::from_env();
    info!("Starting aikd v{}", env!("CARGO_PKG_VERSION"));
    info!("Socket: {}", config.socket_path);
    info!("SHM: {} ({} bytes)", config.shm_path, config.shm_size);
    info!("Model: {}", config.model_path);
    info!("Backend: {}", config.backend);

    // Set up signal handlers
    let sa = SigAction::new(
        nix::sys::signal::SigHandler::Handler(handle_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );
    unsafe {
        sigaction(Signal::SIGINT, &sa).ok();
        sigaction(Signal::SIGTERM, &sa).ok();
        sigaction(Signal::SIGUSR1, &sa).ok();
    }

    // Initialize shared memory
    let shm = init_shm(&config.shm_path, config.shm_size, config.shm_ctrl)?;

    // Set up listening socket
    let listen_fd = setup_listening_socket(&config.socket_path)?;

    // Initialize model registry
    let mut models = ModelRegistry::new();
    models.register("neural-shell-3b-q4", &config.model_path, &config.backend);
    models.mark_loaded("neural-shell-3b-q4");
    info!("Registered 1 model: neural-shell-3b-q4");

    // Tell systemd we're ready
    if let Ok(_) = std::env::var("NOTIFY_SOCKET") {
        // Simplified systemd notification
        info!("Ready (would notify systemd in production)");
    }

    info!("aikd ready, accepting connections...");

    // Main event loop
    loop {
        let client_fd = match accept_client(listen_fd) {
            Ok(fd) => fd,
            Err(e) => {
                error!("accept failed: {}", e);
                continue;
            }
        };

        let uid = get_peer_uid(client_fd).unwrap_or(0);
        let mut conn = Connection::new(client_fd, uid);

        info!("New connection: fd={} uid={}", client_fd, uid);

        // Handle the connection in a simple loop
        // In production, this would be in a separate thread/task
        loop {
            match handle_connection_request(&mut conn, &models, &shm) {
                Ok(true) => {} // continue
                Ok(false) => break, // close connection
                Err(e) => {
                    debug!("Connection error: {}", e);
                    break;
                }
            }
        }

        let _ = close(client_fd);
        debug!("Connection closed: fd={}", client_fd);
    }
}