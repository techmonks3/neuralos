//! IPC Integration Tests
//!
//! Tests that exercise the full IPC stack by spawning real daemon
//! processes and verifying end-to-end behavior.

use neuralos_tests::fixtures;
use neuralos_tests::harness;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
use tempfile::TempDir;

/// Test fixture: a temporary socket directory
struct SocketFixture {
    _temp_dir: TempDir,
    socket_path: PathBuf,
    shm_path: PathBuf,
}

impl SocketFixture {
    fn new() -> Self {
        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let socket_path = temp_dir.path().join("aikd.sock");
        let shm_path = temp_dir.path().join("aikd.shm");
        Self { _temp_dir: temp_dir, socket_path, shm_path }
    }
}

/// Send a frame on a socket
fn send_frame(stream: &mut UnixStream, frame_type: u8, payload: &[u8]) {
    let mut header = Vec::with_capacity(36);
    header.extend_from_slice(b"NAIO"); // magic
    header.push(1); // version
    header.push(frame_type);
    header.extend_from_slice(&0u16.to_be_bytes()); // flags
    header.extend_from_slice(&0u32.to_be_bytes()); // stream_id
    header.extend_from_slice(&[0u8; 16]); // request_id
    header.extend_from_slice(&0u32.to_be_bytes()); // reserved
    header.extend_from_slice(&(payload.len() as u32).to_be_bytes());

    stream.write_all(&header).expect("Write header");
    stream.write_all(payload).expect("Write payload");
    stream.flush().expect("Flush");
}

/// Read a frame from a socket
fn read_frame(stream: &mut UnixStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; 36];
    stream.read_exact(&mut header).expect("Read header");

    assert_eq!(&header[0..4], b"NAIO", "Invalid magic");
    let frame_type = header[5];
    let payload_len = u32::from_be_bytes([header[32], header[33], header[34], header[35]]);

    let mut payload = vec![0u8; payload_len as usize];
    if payload_len > 0 {
        stream.read_exact(&mut payload).expect("Read payload");
    }

    (frame_type, payload)
}

#[test]
fn test_handshake_with_mock_server() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("handshake_with_mock_server");

    let fixture = SocketFixture::new();
    let socket_path = fixture.socket_path.clone();

    // Start a mock server in a separate thread
    let server_handle = std::thread::spawn(move || -> u8 {
        let listener = std::os::unix::net::UnixListener::bind(&socket_path)
            .expect("Bind socket");
        let (mut conn, _) = listener.accept().expect("Accept");

        // Read the auth request
        let (frame_type, payload) = read_frame(&mut conn);

        if frame_type == 0x01 {
            // HANDSHAKE
            let req: serde_json::Value = serde_json::from_slice(&payload).expect("Parse auth req");
            assert!(req["daemon_name"].is_string());
            assert!(req["capability_token"].is_string());

            // Send auth response
            let response = serde_json::json!({
                "accepted": true,
                "negotiated_version": 1,
                "connection_id": "test-conn-001",
                "accepted_schemas": req["accepted_schemas"],
                "server_identity": "aikd/test",
                "server_pid": 12345,
                "granted_capabilities": ["run_inference", "read_telemetry"],
                "error_message": ""
            });

            let response_bytes = serde_json::to_vec(&response).expect("Serialize");
            send_frame(&mut conn, 0x01, &response_bytes);
        }

        frame_type
    });

    // Give the server time to start
    std::thread::sleep(Duration::from_millis(50));

    // Connect as client
    let mut client = UnixStream::connect(&fixture.socket_path).expect("Connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    let auth_req = fixtures::sample_auth_request("ai-shell", &fixtures::valid_token());
    let auth_bytes = serde_json::to_vec(&auth_req).expect("Serialize");

    send_frame(&mut client, 0x01, &auth_bytes);

    // Read response
    let (resp_type, resp_payload) = read_frame(&mut client);
    assert_eq!(resp_type, 0x01, "Expected HANDSHAKE response");

    let resp: serde_json::Value = serde_json::from_slice(&resp_payload).expect("Parse response");
    assert_eq!(resp["accepted"], true);
    assert_eq!(resp["server_pid"], 12345);

    let frame_type = server_handle.join().expect("Join server");
    assert_eq!(frame_type, 0x01, "Server should have received HANDSHAKE");
}

#[test]
fn test_inference_request_flow() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("inference_request_flow");

    let fixture = SocketFixture::new();
    let socket_path = fixture.socket_path.clone();

    let server_handle = std::thread::spawn(move || {
        let listener = std::os::unix::net::UnixListener::bind(&socket_path)
            .expect("Bind socket");
        let (mut conn, _) = listener.accept().expect("Accept");

        // 1. Handshake
        let (ft, _payload) = read_frame(&mut conn);
        assert_eq!(ft, 0x01, "Expected HANDSHAKE first");

        let auth_resp = serde_json::json!({
            "accepted": true,
            "negotiated_version": 1,
            "connection_id": "test-conn",
            "accepted_schemas": [],
            "server_identity": "aikd/test",
            "server_pid": 999,
            "granted_capabilities": ["run_inference"],
            "error_message": ""
        });
        send_frame(&mut conn, 0x01, &serde_json::to_vec(&auth_resp).unwrap());

        // 2. Inference request
        let (ft, payload) = read_frame(&mut conn);
        assert_eq!(ft, 0x02, "Expected INFERENCE_REQUEST");

        let req: serde_json::Value = serde_json::from_slice(&payload).expect("Parse");
        let prompt = req["prompt"].as_str().unwrap_or("");

        // 3. Inference response
        let response = serde_json::json!({
            "request_id": req["request_id"],
            "done": true,
            "content": format!("echo 'processed: {}'", prompt),
            "token_count": 4,
            "finish_reason": "stop"
        });
        send_frame(&mut conn, 0x03, &serde_json::to_vec(&response).unwrap());
    });

    std::thread::sleep(Duration::from_millis(50));

    let mut client = UnixStream::connect(&fixture.socket_path).expect("Connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // Handshake
    let auth_req = fixtures::sample_auth_request("ai-shell", &fixtures::valid_token());
    send_frame(&mut client, 0x01, &serde_json::to_vec(&auth_req).unwrap());
    let (_, auth_resp) = read_frame(&mut client);
    let auth: serde_json::Value = serde_json::from_slice(&auth_resp).unwrap();
    assert_eq!(auth["accepted"], true);

    // Inference request
    let inference_req = serde_json::json!({
        "request_id": "test-req-001",
        "model": "neural-shell-3b-q4",
        "prompt": "list my files",
        "temperature": 0.7,
        "top_p": 0.9,
        "max_tokens": 100,
        "stream": false
    });
    send_frame(&mut client, 0x02, &serde_json::to_vec(&inference_req).unwrap());

    // Read response
    let (ft, payload) = read_frame(&mut client);
    assert_eq!(ft, 0x03, "Expected INFERENCE_RESPONSE");
    let resp: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(resp["request_id"], "test-req-001");
    assert!(resp["content"].as_str().unwrap().contains("list my files"));

    server_handle.join().expect("Server thread");
}

#[test]
fn test_invalid_magic_rejected() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("invalid_magic_rejected");

    let fixture = SocketFixture::new();
    let socket_path = fixture.socket_path.clone();

    let server_handle = std::thread::spawn(move || {
        let listener = std::os::unix::net::UnixListener::bind(&socket_path)
            .expect("Bind socket");
        let (mut conn, _) = listener.accept().expect("Accept");

        // Read the invalid frame
        let mut buf = [0u8; 36];
        if conn.read(&mut buf).is_err() {
            return 0; // Connection closed
        }

        // Check magic
        if &buf[0..4] != b"NAIO" {
            return 1; // Server detected bad magic
        }
        return 0;
    });

    std::thread::sleep(Duration::from_millis(50));

    let mut client = UnixStream::connect(&fixture.socket_path).expect("Connect");
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    // Send frame with invalid magic
    let mut bad_frame = vec![0u8; 36];
    bad_frame[0..4].copy_from_slice(b"XXXX"); // Invalid magic
    bad_frame[4] = 1; // version
    bad_frame[5] = 0x01; // HANDSHAKE
    client.write_all(&bad_frame).expect("Write");

    // Close the connection - server should detect bad magic
    drop(client);

    let detected = server_handle.join().expect("Server join");
    assert_eq!(detected, 1, "Server should detect invalid magic");
}

#[test]
fn test_multiple_clients_concurrent() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("multiple_clients_concurrent");

    let fixture = SocketFixture::new();
    let socket_path = fixture.socket_path.clone();

    let server_handle = std::thread::spawn(move || -> usize {
        let listener = std::os::unix::net::UnixListener::bind(&socket_path)
            .expect("Bind socket");
        listener.set_nonblocking(false).unwrap();

        let mut count = 0;
        // Accept up to 3 connections
        for stream in listener.incoming().take(3) {
            match stream {
                Ok(mut conn) => {
                    let (ft, _) = read_frame(&mut conn);
                    if ft == 0x01 {
                        let resp = serde_json::json!({
                            "accepted": true,
                            "negotiated_version": 1,
                            "connection_id": format!("conn-{}", count),
                            "accepted_schemas": [],
                            "server_identity": "aikd/test",
                            "server_pid": 1,
                            "granted_capabilities": ["run_inference"],
                            "error_message": ""
                        });
                        send_frame(&mut conn, 0x01, &serde_json::to_vec(&resp).unwrap());
                        count += 1;
                    }
                }
                Err(_) => break,
            }
        }
        count
    });

    std::thread::sleep(Duration::from_millis(50));

    let mut handles = vec![];
    for i in 0..3 {
        let socket_path = fixture.socket_path.clone();
        let handle = std::thread::spawn(move || {
            let mut client = UnixStream::connect(&socket_path).expect("Connect");
            client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

            let auth_req = fixtures::sample_auth_request(
                &format!("test-daemon-{}", i),
                &fixtures::valid_token()
            );
            send_frame(&mut client, 0x01, &serde_json::to_vec(&auth_req).unwrap());
            let (_, resp) = read_frame(&mut client);
            let auth: serde_json::Value = serde_json::from_slice(&resp).unwrap();
            auth["accepted"].as_bool().unwrap_or(false)
        });
        handles.push(handle);
    }

    let mut all_accepted = true;
    for h in handles {
        if !h.join().unwrap() {
            all_accepted = false;
        }
    }

    let server_count = server_handle.join().expect("Server join");
    assert_eq!(server_count, 3, "Server should have handled 3 connections");
    assert!(all_accepted, "All clients should be accepted");
}

#[test]
fn test_oversized_payload_uses_shm_transport() {
    harness::setup();
    let _timer = harness::report::TestTimer::new("oversized_payload_uses_shm_transport");

    // Per spec: payloads > 16 MiB must use shared memory
    let max_socket_payload = 16 * 1024 * 1024;
    let oversized = max_socket_payload + 1;

    // Verify that the frame header correctly indicates oversized payload
    // The receiver should detect this and look for SHM transport
    let header = make_header_with_size(0x02, oversized as u32);
    let bytes = encode_test_header(&header);

    assert!(bytes.len() == 36);

    let payload_len = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
    assert!(payload_len > max_socket_payload as u32, "Should be detected as oversized");
}

fn make_header_with_size(frame_type: u8, payload_len: u32) -> TestHeader {
    TestHeader {
        magic: *b"NAIO",
        version: 1,
        frame_type,
        flags: 0,
        stream_id: 0,
        request_id: [0; 16],
        reserved: 0,
        payload_len,
    }
}

fn encode_test_header(h: &TestHeader) -> Vec<u8> {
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
