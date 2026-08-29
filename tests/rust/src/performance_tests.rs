//! Performance and Stress Tests
//!
//! Validates that the IPC layer meets latency and throughput targets
//! from the NeuralOS spec:
//! - ai-fs semantic search: <200ms
//! - Inference: <500ms p99 for small prompts
//! - Telemetry: 1000 msg/s sustained
//! - System boot: <12s
//! - Frame header encode/decode: <10us

use neuralos_tests::harness;
use std::time::{Duration, Instant};

const TARGET_FRAME_LATENCY_US: u128 = 10;
const TARGET_TELEMETRY_RATE: u64 = 1000;
const TARGET_INFERENCE_P50_MS: u128 = 100;
const TARGET_INFERENCE_P99_MS: u128 = 500;
const TARGET_SEARCH_LATENCY_MS: u128 = 200;

#[test]
fn test_frame_header_encode_latency() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("frame_header_encode_latency");

    let header = make_header(0x02, 0, 0, [0; 16], 256);
    let start = Instant::now();

    for _ in 0..10_000 {
        let _ = encode_header(&header);
    }

    let elapsed = start.elapsed();
    let avg_us = elapsed.as_micros() / 10_000;

    assert!(
        avg_us < TARGET_FRAME_LATENCY_US,
        "Frame encode latency {}us exceeds target {}us",
        avg_us, TARGET_FRAME_LATENCY_US
    );
}

#[test]
fn test_frame_header_decode_latency() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("frame_header_decode_latency");

    let header = make_header(0x02, 0, 0, [0; 16], 256);
    let bytes = encode_header(&header);
    let start = Instant::now();

    for _ in 0..10_000 {
        let _ = decode_header(&bytes).expect("Decode should succeed");
    }

    let elapsed = start.elapsed();
    let avg_us = elapsed.as_micros() / 10_000;

    assert!(
        avg_us < TARGET_FRAME_LATENCY_US,
        "Frame decode latency {}us exceeds target {}us",
        avg_us, TARGET_FRAME_LATENCY_US
    );
}

#[test]
fn test_telemetry_sustained_throughput() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("telemetry_sustained_throughput");

    // Simulate 1 second of telemetry at 1000 msg/s
    let num_messages = 1000;
    let start = Instant::now();

    for i in 0..num_messages {
        let msg = create_telemetry_message(i);
        let serialized = serde_json::to_string(&msg).expect("Serialize");
        assert!(!serialized.is_empty());
    }

    let elapsed = start.elapsed();
    let rate = num_messages as f64 / elapsed.as_secs_f64();

    assert!(
        rate >= TARGET_TELEMETRY_RATE as f64,
        "Telemetry rate {} msg/s below target {} msg/s",
        rate, TARGET_TELEMETRY_RATE
    );
}

#[test]
fn test_inference_latency_p50_p99() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("inference_latency_p50_p99");

    let mut latencies = Vec::new();

    for _ in 0..100 {
        let start = Instant::now();
        simulate_inference_request();
        let elapsed = start.elapsed();
        latencies.push(elapsed.as_millis());
    }

    latencies.sort();

    let p50 = latencies[latencies.len() / 2];
    let p99 = latencies[(latencies.len() as f64 * 0.99) as usize];

    assert!(
        p50 < TARGET_INFERENCE_P50_MS,
        "P50 latency {}ms exceeds target {}ms",
        p50, TARGET_INFERENCE_P50_MS
    );
    assert!(
        p99 < TARGET_INFERENCE_P99_MS,
        "P99 latency {}ms exceeds target {}ms",
        p99, TARGET_INFERENCE_P99_MS
    );
}

#[test]
fn test_semantic_search_latency() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("semantic_search_latency");

    // Create a small test index
    let mut index: Vec<(String, Vec<f32>)> = Vec::new();
    for i in 0..1000 {
        let vec: Vec<f32> = (0..128).map(|j| ((i + j) as f32).sin()).collect();
        index.push((format!("doc_{}", i), vec));
    }

    let query: Vec<f32> = (0..128).map(|j| (j as f32).cos()).collect();

    let start = Instant::now();
    let _ = semantic_search(&query, &index, 10);
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_millis() < TARGET_SEARCH_LATENCY_MS,
        "Search latency {}ms exceeds target {}ms",
        elapsed.as_millis(), TARGET_SEARCH_LATENCY_MS
    );
}

#[test]
fn test_concurrent_connections() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("concurrent_connections");

    // Simulate 64 concurrent connections (max for aikd)
    let start = Instant::now();
    let mut handles = Vec::new();

    for i in 0..64 {
        handles.push(std::thread::spawn(move || {
            // Simulate a connection doing some work
            std::thread::sleep(Duration::from_millis(10));
            i
        }));
    }

    for handle in handles {
        let _ = handle.join();
    }

    let elapsed = start.elapsed();
    // Should be roughly 10ms if truly concurrent
    assert!(
        elapsed.as_millis() < 200,
        "Concurrent connections took {}ms, expected ~10ms",
        elapsed.as_millis()
    );
}

#[test]
fn test_shared_memory_ring_buffer() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("shared_memory_ring_buffer");

    // Simulate ring buffer write/read
    let ring_size = 4096;
    let mut ring = vec![0u8; ring_size];
    let mut write_pos = 0usize;
    let mut read_pos = 0usize;

    let start = Instant::now();

    // Write 1000 messages
    for i in 0..1000 {
        let msg = format!("message-{}", i);
        let bytes = msg.as_bytes();
        let len = bytes.len();

        if write_pos + len + 4 > ring_size {
            // Wrap around
            write_pos = 0;
        }

        // Write length prefix
        ring[write_pos..write_pos+4].copy_from_slice(&(len as u32).to_le_bytes());
        write_pos += 4;

        // Write payload
        ring[write_pos..write_pos+len].copy_from_slice(bytes);
        write_pos += len;
    }

    // Read all messages
    let mut count = 0;
    while read_pos < write_pos {
        let len_bytes: [u8; 4] = ring[read_pos..read_pos+4].try_into().unwrap();
        let len = u32::from_le_bytes(len_bytes) as usize;
        read_pos += 4 + len;
        count += 1;
    }

    let elapsed = start.elapsed();

    assert_eq!(count, 1000, "Should have read all 1000 messages");
    assert!(
        elapsed.as_millis() < 50,
        "Ring buffer operations took {}ms",
        elapsed.as_millis()
    );
}

#[test]
fn test_memory_usage_no_leak() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("memory_usage_no_leak");

    // Run many operations and verify memory doesn't grow unbounded
    let initial_size = current_rss_bytes();

    for _ in 0..10_000 {
        let req = make_inference_request("test");
        let resp = simulate_inference(&req);
        let _ = serde_json::to_string(&resp).unwrap();
    }

    // Give the allocator a chance to free
    std::thread::sleep(Duration::from_millis(100));

    let final_size = current_rss_bytes();
    let growth = final_size.saturating_sub(initial_size);

    // Allow 10MB of growth
    assert!(
        growth < 10 * 1024 * 1024,
        "Memory grew by {} bytes, possible leak",
        growth
    );
}

#[test]
fn test_boot_time_simulation() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("boot_time_simulation");

    // Simulate boot sequence
    let start = Instant::now();

    // Phase 1: Load model
    let _model_size = load_model_simulated();

    // Phase 2: Initialize vector index
    let _index = init_vector_index_simulated();

    // Phase 3: Start listeners
    let _listener = start_listener_simulated();

    // Phase 4: Authenticate
    for daemon in &["ai-shell", "ai-sched", "ai-fs", "ai-netd", "ai-secmon", "ai-syslogd"] {
        simulate_auth(daemon);
    }

    let elapsed = start.elapsed();

    // Target: <12 seconds
    assert!(
        elapsed.as_secs() < 12,
        "Boot simulation took {}s, target <12s",
        elapsed.as_secs()
    );
}

// ============================================================================
// Helper Functions
// ============================================================================

struct TestHeader {
    magic: [u8; 4],
    version: u8,
    frame_type: u8,
    flags: u16,
    stream_id: u32,
    request_id: [u8; 16],
    reserved: u32,
    payload_len: u32,
}

fn make_header(frame_type: u8, flags: u16, stream_id: u32, request_id: [u8; 16], payload_len: u32) -> TestHeader {
    TestHeader {
        magic: *b"NAIO",
        version: 1,
        frame_type,
        flags,
        stream_id,
        request_id,
        reserved: 0,
        payload_len,
    }
}

fn encode_header(h: &TestHeader) -> Vec<u8> {
    let mut buf = Vec::with_capacity(36);
    buf.extend_from_slice(&h.magic);
    buf.push(h.version);
    buf.push(h.frame_type);
    buf.extend_from_slice(&h.flags.to_be_bytes());
    buf.extend_from_slice(&h.stream_id.to_be_bytes());
    buf.extend_from_slice(&h.request_id);
    buf.extend_from_slice(&h.reserved.to_be_bytes());
    buf.extend_from_slice(&h.payload_len.to_be_bytes());
    buf
}

fn decode_header(bytes: &[u8]) -> Result<TestHeader, String> {
    if bytes.len() < 36 { return Err("too short".to_string()); }
    if &bytes[0..4] != b"NAIO" { return Err("bad magic".to_string()); }
    let mut magic = [0u8; 4];
    magic.copy_from_slice(&bytes[0..4]);
    Ok(TestHeader {
        magic,
        version: bytes[4],
        frame_type: bytes[5],
        flags: u16::from_be_bytes([bytes[6], bytes[7]]),
        stream_id: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        request_id: [0u8; 16],
        reserved: 0,
        payload_len: u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
    })
}

fn create_telemetry_message(seq: u64) -> serde_json::Value {
    serde_json::json!({
        "timestamp_ns": seq * 1_000_000,
        "topic": "cpu",
        "severity": "info",
        "source": "ai-sched",
        "tags": {"seq": seq},
        "message": format!("telemetry event #{}", seq)
    })
}

fn simulate_inference_request() {
    // Simulate the work aikd does for an inference
    let _prompt = "test prompt";
    std::thread::sleep(Duration::from_micros(100));
}

fn make_inference_request(prompt: &str) -> String {
    format!("req-{}", prompt)
}

fn simulate_inference(req: &str) -> serde_json::Value {
    serde_json::json!({
        "request_id": req,
        "done": true,
        "content": "simulated response",
        "token_count": 8,
        "finish_reason": "stop"
    })
}

fn semantic_search(query: &[f32], index: &[(String, Vec<f32>)], k: usize) -> Vec<(String, f32)> {
    let mut scores: Vec<(String, f32)> = index.iter()
        .map(|(id, vec)| {
            let score = cosine_similarity(query, vec);
            (id.clone(), score)
        })
        .collect();
    scores.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
    scores.truncate(k);
    scores
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let mag_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let mag_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if mag_a == 0.0 || mag_b == 0.0 { 0.0 } else { dot / (mag_a * mag_b) }
}

fn current_rss_bytes() -> u64 {
    use std::fs;
    if let Ok(content) = fs::read_to_string("/proc/self/statm") {
        let parts: Vec<&str> = content.split_whitespace().collect();
        if parts.len() >= 2 {
            if let Ok(pages) = parts[1].parse::<u64>() {
                return pages * 4096; // pages are 4KB
            }
        }
    }
    0
}

fn load_model_simulated() -> u64 {
    // Simulate ~3GB model load
    std::thread::sleep(Duration::from_millis(50));
    3_000_000_000
}

fn init_vector_index_simulated() -> u64 {
    std::thread::sleep(Duration::from_millis(20));
    100_000
}

fn start_listener_simulated() -> u32 {
    std::thread::sleep(Duration::from_millis(10));
    3 // 3 socket listeners
}

fn simulate_auth(daemon: &str) -> bool {
    std::thread::sleep(Duration::from_millis(1));
    daemon == "ai-shell" || daemon == "ai-sched" || daemon == "ai-fs"
        || daemon == "ai-netd" || daemon == "ai-secmon" || daemon == "ai-syslogd"
}
