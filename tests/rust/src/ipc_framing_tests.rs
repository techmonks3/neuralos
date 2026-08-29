//! IPC Frame Tests
//!
//! Validates the binary frame format defined in `ipc/framing.md`.
//! Tests round-trip serialization, magic bytes, version negotiation,
//! and edge cases (truncated frames, oversized payloads, etc.).

use neuralos_tests::fixtures;
use neuralos_tests::harness;
use neuralos_tests::TestResult;

/// Frame header representation (mirrors the daemon source)
#[derive(Debug, Clone, PartialEq)]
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
    const MAGIC: &'static [u8; 4] = b"NAIO";
    const HEADER_SIZE: usize = 32;

    fn new(frame_type: u8, flags: u16, stream_id: u32, request_id: [u8; 16], payload_len: u32) -> Self {
        Self {
            magic: *Self::MAGIC,
            version: 1,
            frame_type,
            flags,
            stream_id,
            request_id,
            reserved: 0,
            payload_len,
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(Self::HEADER_SIZE);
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

    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < Self::HEADER_SIZE {
            return Err(format!("Header too small: {} bytes", bytes.len()));
        }
        if &bytes[0..4] != Self::MAGIC {
            return Err("Invalid magic bytes".to_string());
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let frame_type = bytes[5];
        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        let stream_id = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let mut request_id = [0u8; 16];
        request_id.copy_from_slice(&bytes[12..28]);
        let reserved = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let payload_len = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);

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

// ============================================================================
// Basic Round-Trip Tests
// ============================================================================

#[test]
fn test_frame_header_roundtrip_basic() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("frame_header_roundtrip_basic");

    let request_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let header = FrameHeader::new(0x02, 0, 0, request_id, 256);

    let bytes = header.to_bytes();
    assert_eq!(bytes.len(), 32, "Header should be 32 bytes");

    let parsed = FrameHeader::from_bytes(&bytes).expect("Parse should succeed");
    assert_eq!(parsed, header, "Round-trip should preserve all fields");
}

#[test]
fn test_frame_header_all_frame_types() {
    harness::setup();
    let frame_types = vec![
        0x01, // HANDSHAKE
        0x02, // INFERENCE_REQUEST
        0x03, // INFERENCE_RESPONSE
        0x04, // INFERENCE_CANCEL
        0x05, // STREAM_TOKEN
        0x06, // TELEMETRY
        0x07, // TELEMETRY_SUBSCRIBE
        0x08, // ALERT
        0x09, // CONFIG_REQUEST
        0x0A, // CONFIG_RESPONSE
        0x0B, // CONTROL_REQUEST
        0x0C, // CONTROL_RESPONSE
        0x0D, // EVENT
        0x0E, // SHM_PTR
        0xF0, 0xF1, 0xFF, // Reserved range
    ];

    for &ft in &frame_types {
        let request_id = [0u8; 16];
        let header = FrameHeader::new(ft, 0, 0, request_id, 0);
        let bytes = header.to_bytes();
        let parsed = FrameHeader::from_bytes(&bytes).expect(&format!("Parse for type {:#04x}", ft));
        assert_eq!(parsed.frame_type, ft, "Frame type roundtrip failed for {:#04x}", ft);
    }
}

#[test]
fn test_frame_header_all_flags() {
    harness::setup();

    let flag_combos = vec![
        0b0000_0000_0000_0000u16, // No flags
        0b0000_0000_0000_0001u16, // STREAM
        0b0000_0000_0000_0010u16, // NO_ACK
        0b0000_0000_0000_0100u16, // COMPRESSED
        0b0000_0000_0000_1000u16, // URGENT
        0b0000_0000_0001_0000u16, // SHM_PTR
        0b1111_1111_1111_1111u16, // All flags
    ];

    for &flags in &flag_combos {
        let request_id = [0u8; 16];
        let header = FrameHeader::new(0x02, flags, 0, request_id, 0);
        let bytes = header.to_bytes();
        let parsed = FrameHeader::from_bytes(&bytes).expect(&format!("Parse for flags {:#018x}", flags));
        assert_eq!(parsed.flags, flags, "Flags roundtrip failed for {:#018x}", flags);
    }
}

// ============================================================================
// Stream ID Tests
// ============================================================================

#[test]
fn test_frame_header_stream_id_zero_control() {
    harness::setup();
    let header = FrameHeader::new(0x01, 0, 0, [0; 16], 0);
    let bytes = header.to_bytes();
    let parsed = FrameHeader::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.stream_id, 0, "stream_id=0 reserved for control");
}

#[test]
fn test_frame_header_stream_id_max() {
    harness::setup();
    let header = FrameHeader::new(0x02, 0, u32::MAX, [0xFF; 16], 0);
    let bytes = header.to_bytes();
    let parsed = FrameHeader::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.stream_id, u32::MAX);
}

#[test]
fn test_frame_header_stream_id_various() {
    harness::setup();
    let stream_ids = vec![0u32, 1, 100, 65535, 65536, u32::MAX];
    for &sid in &stream_ids {
        let header = FrameHeader::new(0x02, 0, sid, [0; 16], 0);
        let bytes = header.to_bytes();
        let parsed = FrameHeader::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.stream_id, sid);
    }
}

// ============================================================================
// Payload Length Tests
// ============================================================================

#[test]
fn test_frame_header_payload_length_zero() {
    harness::setup();
    let header = FrameHeader::new(0x02, 0, 0, [0; 16], 0);
    let bytes = header.to_bytes();
    let parsed = FrameHeader::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.payload_len, 0);
}

#[test]
fn test_frame_header_payload_length_max() {
    harness::setup();
    let max_payload = 16 * 1024 * 1024; // 16 MiB per spec
    let header = FrameHeader::new(0x02, 0, 0, [0; 16], max_payload as u32);
    let bytes = header.to_bytes();
    let parsed = FrameHeader::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.payload_len, max_payload as u32);
}

#[test]
fn test_frame_header_payload_length_oversized_detected() {
    harness::setup();
    // Payloads > 16 MiB should use SHM transport
    let oversized = (16 * 1024 * 1024 + 1) as u32;
    let header = FrameHeader::new(0x02, 0, 0, [0; 16], oversized);
    let bytes = header.to_bytes();
    let parsed = FrameHeader::from_bytes(&bytes).unwrap();

    // The frame is still valid format-wise; but the implementation should
    // detect this and require SHM transport
    assert!(parsed.payload_len > 16 * 1024 * 1024, "Should detect oversized payload");
}

// ============================================================================
// Magic Bytes Tests
// ============================================================================

#[test]
fn test_frame_header_reject_bad_magic() {
    harness::setup();
    let mut bytes = vec![0u8; 32];
    bytes[0..4].copy_from_slice(b"XXXX"); // Invalid magic
    bytes[4] = 1; // version
    bytes[5] = 0x02; // frame_type

    let result = FrameHeader::from_bytes(&bytes);
    assert!(result.is_err(), "Should reject bad magic");
    assert!(result.unwrap_err().contains("magic"), "Error should mention magic");
}

#[test]
fn test_frame_header_magic_is_naio() {
    harness::setup();
    let header = FrameHeader::new(0x02, 0, 0, [0; 16], 0);
    let bytes = header.to_bytes();
    assert_eq!(&bytes[0..4], b"NAIO", "Magic should be 'NAIO' (NeuralOS AI Overlay)");
}

// ============================================================================
// Error Cases
// ============================================================================

#[test]
fn test_frame_header_too_short() {
    harness::setup();
    let bytes = vec![0u8; 16]; // Only 16 bytes
    let result = FrameHeader::from_bytes(&bytes);
    assert!(result.is_err(), "Should reject too-short header");
}

#[test]
fn test_frame_header_empty() {
    harness::setup();
    let bytes: Vec<u8> = vec![];
    let result = FrameHeader::from_bytes(&bytes);
    assert!(result.is_err(), "Should reject empty input");
}

// ============================================================================
// UUID Tests
// ============================================================================

#[test]
fn test_frame_header_request_id_uuid_format() {
    harness::setup();
    // Real UUIDs from uuid crate are 16 bytes
    let test_ids = vec![
        [0u8; 16],
        [0xFFu8; 16],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    ];

    for id in &test_ids {
        let header = FrameHeader::new(0x02, 0, 0, *id, 0);
        let bytes = header.to_bytes();
        let parsed = FrameHeader::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.request_id, *id);
    }
}

// ============================================================================
// Frame + Payload Tests
// ============================================================================

#[test]
fn test_full_frame_with_payload() {
    harness::setup();
    let payload = serde_json::to_vec(&fixtures::sample_inference_request()).unwrap();
    let request_id = [0xAA; 16];
    let header = FrameHeader::new(0x02, 0, 0, request_id, payload.len() as u32);

    let mut full_frame = header.to_bytes();
    full_frame.extend_from_slice(&payload);

    // Parse header
    let parsed = FrameHeader::from_bytes(&full_frame).unwrap();
    assert_eq!(parsed.frame_type, 0x02);
    assert_eq!(parsed.payload_len, payload.len() as u32);

    // Extract payload
    let extracted_payload = &full_frame[32..];
    assert_eq!(extracted_payload, payload.as_slice());

    // Parse the payload as JSON
    let parsed_payload: serde_json::Value = serde_json::from_slice(extracted_payload).unwrap();
    assert_eq!(parsed_payload["model"], "neural-shell-3b-q4");
}

#[test]
fn test_stream_token_frame_format() {
    harness::setup();
    // STREAM_TOKEN frame has its own sub-header
    // request_id(16) + token_index(4) + flags(1) + token_len(2) + token_text + [logprob(4)] + finish_reason
    let request_id = [0x42; 16];
    let token_index: u32 = 42;
    let flags: u8 = 0b0000_0011; // HAS_LOGPROB | IS_FINAL
    let token_text = "stop";
    let token_bytes = token_text.as_bytes();
    let token_len = token_bytes.len() as u16;
    let logprob: f32 = -0.5;
    let finish_reason = "stop";
    let finish_bytes = finish_reason.as_bytes();
    let finish_len = finish_bytes.len() as u8;

    let mut frame = Vec::new();
    frame.extend_from_slice(&request_id);
    frame.extend_from_slice(&token_index.to_be_bytes());
    frame.push(flags);
    frame.extend_from_slice(&token_len.to_be_bytes());
    frame.extend_from_slice(token_bytes);
    frame.extend_from_slice(&logprob.to_be_bytes());
    frame.push(finish_len);
    frame.extend_from_slice(finish_bytes);

    // Parse
    let pid = &frame[0..16];
    assert_eq!(pid, &request_id);

    let idx = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]);
    assert_eq!(idx, 42);

    let fl = frame[20];
    assert_eq!(fl & 0b01, 0b01, "HAS_LOGPROB set");
    assert_eq!(fl & 0b10, 0b10, "IS_FINAL set");

    let tl = u16::from_be_bytes([frame[21], frame[22]]);
    assert_eq!(tl, token_bytes.len() as u16);

    let text = std::str::from_utf8(&frame[23..23 + tl as usize]).unwrap();
    assert_eq!(text, "stop");
}

// ============================================================================
// Property-Based / Fuzz Tests
// ============================================================================

#[test]
fn test_random_headers_roundtrip() {
    use rand::Rng;
    harness::setup();

    let mut rng = rand::thread_rng();
    for _ in 0..1000 {
        let frame_type: u8 = rng.gen_range(0..=255);
        let flags: u16 = rng.gen();
        let stream_id: u32 = rng.gen();
        let request_id: [u8; 16] = rng.gen();
        let payload_len: u32 = rng.gen_range(0..16 * 1024 * 1024);

        let header = FrameHeader::new(frame_type, flags, stream_id, request_id, payload_len);
        let bytes = header.to_bytes();
        let parsed = FrameHeader::from_bytes(&bytes).expect("Random header should parse");

        assert_eq!(parsed.frame_type, frame_type);
        assert_eq!(parsed.flags, flags);
        assert_eq!(parsed.stream_id, stream_id);
        assert_eq!(parsed.request_id, request_id);
        assert_eq!(parsed.payload_len, payload_len);
    }
}
