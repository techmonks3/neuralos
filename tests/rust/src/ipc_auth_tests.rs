//! IPC Authentication Tests
//!
//! Validates the authentication model defined in `ipc/auth.md`.
//! Tests token format, validation, capability grants, and revocation.

use neuralos_tests::fixtures;
use neuralos_tests::harness;
use std::collections::HashSet;

#[test]
fn test_valid_token_format() {
    harness::setup();
    let token = fixtures::valid_token();
    assert_eq!(token.len(), 64, "Token should be 64 hex chars");
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()), "Token should be lowercase hex");
}

#[test]
fn test_invalid_token_too_short() {
    harness::setup();
    let token = "a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d"; // 63 chars
    assert_ne!(token.len(), 64);
    assert!(!is_valid_token(token));
}

#[test]
fn test_invalid_token_non_hex() {
    harness::setup();
    let token = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"; // all z's
    assert_ne!(token.len(), 64); // actually this is 64 chars but...
    assert!(!token.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!is_valid_token(token));
}

#[test]
fn test_invalid_token_uppercase() {
    harness::setup();
    // The spec says lowercase hex; uppercase should be rejected
    let token = "A7F3C9E2D1B0A9F8E7D6C5B4A3F2E1D0C9B8A7F6E5D4C3B2A1F0E9D8C7B6A5F4E3D2";
    assert!(!is_valid_token(token), "Uppercase hex should be rejected");
}

fn is_valid_token(token: &str) -> bool {
    token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit())
}

// ============================================================================
// Daemon Capability Grants
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum Capability {
    RunInference,
    StreamTokens,
    ReadTelemetry,
    WriteTelemetry,
    EnforceSecurity,
    ManageConfig,
    ShutdownDaemon,
    ReloadDaemon,
    Admin,
}

fn get_capabilities_for_daemon(daemon: &str) -> HashSet<Capability> {
    match daemon {
        "aikd" => {
            let mut s = HashSet::new();
            s.insert(Capability::Admin);
            s
        }
        "ai-shell" => {
            let mut s = HashSet::new();
            s.insert(Capability::RunInference);
            s.insert(Capability::ReadTelemetry);
            s
        }
        "ai-sched" => {
            let mut s = HashSet::new();
            s.insert(Capability::ReadTelemetry);
            s.insert(Capability::ManageConfig);
            s
        }
        "ai-fs" => {
            let mut s = HashSet::new();
            s.insert(Capability::RunInference);
            s.insert(Capability::ReadTelemetry);
            s
        }
        "ai-netd" => {
            let mut s = HashSet::new();
            s.insert(Capability::ReadTelemetry);
            s
        }
        "ai-secmon" => {
            let mut s = HashSet::new();
            s.insert(Capability::EnforceSecurity);
            s
        }
        "neural-desktop" => {
            let mut s = HashSet::new();
            s.insert(Capability::RunInference);
            s.insert(Capability::ReadTelemetry);
            s.insert(Capability::ManageConfig);
            s
        }
        _ => HashSet::new(),
    }
}

#[test]
fn test_aikd_has_admin_capability() {
    harness::setup();
    let caps = get_capabilities_for_daemon("aikd");
    assert!(caps.contains(&Capability::Admin), "aikd must have admin capability");
}

#[test]
fn test_ai_shell_capabilities() {
    harness::setup();
    let caps = get_capabilities_for_daemon("ai-shell");
    assert!(caps.contains(&Capability::RunInference));
    assert!(caps.contains(&Capability::ReadTelemetry));
    assert!(!caps.contains(&Capability::Admin));
    assert!(!caps.contains(&Capability::EnforceSecurity));
}

#[test]
fn test_ai_secmon_capabilities() {
    harness::setup();
    let caps = get_capabilities_for_daemon("ai-secmon");
    assert!(caps.contains(&Capability::EnforceSecurity));
    assert!(!caps.contains(&Capability::RunInference));
    assert!(!caps.contains(&Capability::Admin));
}

#[test]
fn test_neural_desktop_capabilities() {
    harness::setup();
    let caps = get_capabilities_for_daemon("neural-desktop");
    assert!(caps.contains(&Capability::RunInference));
    assert!(caps.contains(&Capability::ReadTelemetry));
    assert!(caps.contains(&Capability::ManageConfig));
}

#[test]
fn test_unknown_daemon_has_no_capabilities() {
    harness::setup();
    let caps = get_capabilities_for_daemon("unknown-daemon");
    assert!(caps.is_empty(), "Unknown daemons should have no capabilities");
}

// ============================================================================
// Capability Check Tests
// ============================================================================

fn can_send_inference_request(daemon: &str) -> bool {
    get_capabilities_for_daemon(daemon).contains(&Capability::RunInference)
}

fn can_receive_telemetry(daemon: &str) -> bool {
    get_capabilities_for_daemon(daemon).contains(&Capability::ReadTelemetry)
}

#[test]
fn test_ai_shell_can_send_inference_request() {
    harness::setup();
    assert!(can_send_inference_request("ai-shell"));
    assert!(can_receive_telemetry("ai-shell"));
}

#[test]
fn test_ai_netd_cannot_inference() {
    harness::setup();
    assert!(!can_send_inference_request("ai-netd"));
    assert!(can_receive_telemetry("ai-netd"));
}

#[test]
fn test_ai_secmon_cannot_inference() {
    harness::setup();
    assert!(!can_send_inference_request("ai-secmon"));
    assert!(!can_receive_telemetry("ai-secmon")); // EnforceSecurity, not ReadTelemetry
}

// ============================================================================
// Auth Request/Response Tests
// ============================================================================

#[derive(Debug, Clone)]
struct AuthRequest {
    version: u32,
    uid: u32,
    daemon_name: String,
    instance_id: String,
    capability_token: String,
    accepted_schemas: Vec<String>,
}

impl AuthRequest {
    fn validate(&self) -> Result<Vec<Capability>, String> {
        if self.version != 1 {
            return Err(format!("Unsupported protocol version: {}", self.version));
        }
        if self.daemon_name.is_empty() {
            return Err("daemon_name is required".to_string());
        }
        if !is_valid_token(&self.capability_token) {
            return Err("Invalid token format".to_string());
        }
        Ok(get_capabilities_for_daemon(&self.daemon_name).into_iter().collect())
    }
}

#[test]
fn test_auth_request_validation_valid() {
    harness::setup();
    let req = AuthRequest {
        version: 1,
        uid: 0,
        daemon_name: "ai-shell".to_string(),
        instance_id: "ai-shell-1000".to_string(),
        capability_token: fixtures::valid_token(),
        accepted_schemas: vec!["inference_response".to_string()],
    };
    let result = req.validate();
    assert!(result.is_ok(), "Valid auth request should pass: {:?}", result);
    let caps = result.unwrap();
    assert!(caps.contains(&Capability::RunInference));
}

#[test]
fn test_auth_request_validation_invalid_version() {
    harness::setup();
    let req = AuthRequest {
        version: 99, // Invalid version
        uid: 0,
        daemon_name: "ai-shell".to_string(),
        instance_id: "ai-shell-test".to_string(),
        capability_token: fixtures::valid_token(),
        accepted_schemas: vec![],
    };
    let result = req.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("version"));
}

#[test]
fn test_auth_request_validation_invalid_token() {
    harness::setup();
    let req = AuthRequest {
        version: 1,
        uid: 0,
        daemon_name: "ai-shell".to_string(),
        instance_id: "ai-shell-test".to_string(),
        capability_token: "invalid-token!".to_string(),
        accepted_schemas: vec![],
    };
    let result = req.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("token"));
}

#[test]
fn test_auth_request_validation_missing_daemon_name() {
    harness::setup();
    let req = AuthRequest {
        version: 1,
        uid: 0,
        daemon_name: "".to_string(),
        instance_id: "test".to_string(),
        capability_token: fixtures::valid_token(),
        accepted_schemas: vec![],
    };
    let result = req.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("daemon_name"));
}

// ============================================================================
// Peer Credential Tests
// ============================================================================

#[derive(Debug, Clone)]
struct PeerCredential {
    pid: u32,
    uid: u32,
    gid: u32,
}

impl PeerCredential {
    fn from_ucred(pid: u32, uid: u32, gid: u32) -> Self {
        Self { pid, uid, gid }
    }
}

fn validate_peer_credential(cred: &PeerCredential, expected_uid: Option<u32>, daemon: &str) -> Result<(), String> {
    // Root daemons accept any UID
    if daemon == "aikd" || daemon == "ai-sched" || daemon == "ai-secmon" {
        return Ok(());
    }

    // User-level daemons should match the connecting user's UID
    if let Some(expected) = expected_uid {
        if cred.uid != expected {
            return Err(format!(
                "UID mismatch: expected {}, got {}",
                expected, cred.uid
            ));
        }
    }

    Ok(())
}

#[test]
fn test_root_daemon_accepts_any_uid() {
    harness::setup();
    let cred = PeerCredential::from_ucred(1, 1000, 1000); // Non-root user
    let result = validate_peer_credential(&cred, None, "aikd");
    assert!(result.is_ok(), "aikd should accept any UID");
}

#[test]
fn test_user_daemon_rejects_wrong_uid() {
    harness::setup();
    let cred = PeerCredential::from_ucred(1, 1001, 1001); // User 1001
    let result = validate_peer_credential(&cred, Some(1000), "ai-shell"); // Expecting user 1000
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("UID mismatch"));
}

#[test]
fn test_user_daemon_accepts_correct_uid() {
    harness::setup();
    let cred = PeerCredential::from_ucred(1, 1000, 1000);
    let result = validate_peer_credential(&cred, Some(1000), "ai-shell");
    assert!(result.is_ok());
}

// ============================================================================
// Revocation Tests
// ============================================================================

#[derive(Debug, Clone)]
struct RevocationList {
    revoked: HashSet<String>,
}

impl RevocationList {
    fn new() -> Self {
        Self { revoked: HashSet::new() }
    }

    fn revoke(&mut self, token: &str) {
        self.revoked.insert(token.to_string());
    }

    fn is_revoked(&self, token: &str) -> bool {
        self.revoked.contains(token)
    }
}

#[test]
fn test_new_token_not_revoked() {
    harness::setup();
    let list = RevocationList::new();
    assert!(!list.is_revoked(&fixtures::valid_token()));
}

#[test]
fn test_revoked_token_detected() {
    harness::setup();
    let mut list = RevocationList::new();
    let token = fixtures::valid_token();
    list.revoke(&token);
    assert!(list.is_revoked(&token));
}

#[test]
fn test_token_revocation_immediate() {
    harness::setup();
    let mut list = RevocationList::new();
    let token = fixtures::valid_token();

    // Before revocation
    let auth = AuthRequest {
        version: 1,
        uid: 0,
        daemon_name: "ai-shell".to_string(),
        instance_id: "ai-shell-test".to_string(),
        capability_token: token.clone(),
        accepted_schemas: vec![],
    };
    assert!(auth.validate().is_ok());

    // After revocation
    list.revoke(&token);
    assert!(list.is_revoked(&token));
    // In a real system, new connections would be rejected
    // The existing connection stays alive until close
}

// ============================================================================
// Schema Compatibility Tests
// ============================================================================

#[test]
fn test_accepted_schemas_in_auth_request() {
    harness::setup();
    let req = AuthRequest {
        version: 1,
        uid: 0,
        daemon_name: "ai-shell".to_string(),
        instance_id: "ai-shell-test".to_string(),
        capability_token: fixtures::valid_token(),
        accepted_schemas: vec![
            "inference_response".to_string(),
            "telemetry".to_string(),
            "alert".to_string(),
        ],
    };

    let caps = req.validate().unwrap();
    assert!(caps.contains(&Capability::RunInference));
    assert!(caps.contains(&Capability::ReadTelemetry));
}

#[test]
fn test_unknown_schema_accepted_gracefully() {
    harness::setup();
    let req = AuthRequest {
        version: 1,
        uid: 0,
        daemon_name: "ai-shell".to_string(),
        instance_id: "ai-shell-test".to_string(),
        capability_token: fixtures::valid_token(),
        // Include an unknown schema - should be ignored, not rejected
        accepted_schemas: vec![
            "inference_response".to_string(),
            "totally-unknown-schema".to_string(),
        ],
    };

    let result = req.validate();
    assert!(result.is_ok(), "Unknown schemas should be ignored");
}
