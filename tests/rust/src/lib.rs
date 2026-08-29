//! NeuralOS Test Suite - Main Library
//!
//! Provides shared test utilities and helpers for all test modules.

pub mod fixtures;
pub mod harness;
pub mod report;

use std::path::PathBuf;

/// Test environment configuration
#[derive(Debug, Clone)]
pub struct TestEnv {
    pub socket_path: PathBuf,
    pub shm_path: PathBuf,
    pub journal_path: PathBuf,
    pub models_dir: PathBuf,
    pub tokens_dir: PathBuf,
    pub test_timeout_secs: u64,
}

impl Default for TestEnv {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/aikd/aikd.sock"),
            shm_path: PathBuf::from("/run/aikd/aikd.shm"),
            journal_path: PathBuf::from("/var/log/journal"),
            models_dir: PathBuf::from("/ai/models"),
            tokens_dir: PathBuf::from("/etc/neuralos/tokens"),
            test_timeout_secs: 30,
        }
    }
}

impl TestEnv {
    /// Create a test environment with temporary paths
    pub fn new_temp() -> tempfile::TempDir {
        tempfile::tempdir().expect("Failed to create temp dir")
    }

    /// Get the test fixtures directory
    pub fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
    }

    /// Get a test token for a specific daemon
    pub fn test_token(daemon: &str) -> PathBuf {
        Self::fixtures_dir()
            .join("tokens")
            .join(format!("{}.token", daemon))
    }
}

/// Test result type
pub type TestResult<T = ()> = Result<T, TestError>;

#[derive(Debug)]
pub enum TestError {
    Timeout(String),
    IoError(std::io::Error),
    ProtocolError(String),
    AssertionFailed(String),
    SetupError(String),
    TeardownError(String),
}

impl std::fmt::Display for TestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TestError::Timeout(s) => write!(f, "Test timeout: {}", s),
            TestError::IoError(e) => write!(f, "IO error: {}", e),
            TestError::ProtocolError(s) => write!(f, "Protocol error: {}", s),
            TestError::AssertionFailed(s) => write!(f, "Assertion failed: {}", s),
            TestError::SetupError(s) => write!(f, "Setup error: {}", s),
            TestError::TeardownError(s) => write!(f, "Teardown error: {}", s),
        }
    }
}

impl From<std::io::Error> for TestError {
    fn from(e: std::io::Error) -> Self {
        TestError::IoError(e)
    }
}

/// Test assertion helpers
#[macro_export]
macro_rules! assert_frame_type {
    ($header:expr, $expected:expr) => {
        assert_eq!(
            $header.frame_type, $expected,
            "Frame type mismatch: expected {:#04x}, got {:#04x}",
            $expected, $header.frame_type
        );
    };
    ($header:expr, $expected:expr, $($arg:tt)*) => {
        assert_eq!(
            $header.frame_type, $expected,
            "Frame type mismatch: expected {:#04x}, got {:#04x}: {}",
            $expected, $header.frame_type, format_args!($($arg)*)
        );
    };
}

#[macro_export]
macro_rules! assert_valid_frame {
    ($header:expr) => {
        assert_eq!(&$header.magic, b"NAIO", "Invalid magic bytes");
        assert_eq!($header.version, 1, "Unsupported protocol version");
        assert!(
            $header.payload_len <= 16 * 1024 * 1024,
            "Payload too large: {} bytes",
            $header.payload_len
        );
    };
}

/// Test fixture helpers
pub mod fixtures {
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Create a temporary test token file
    pub fn create_test_token(daemon: &str) -> (TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let token_path = temp.path().join(format!("{}.token", daemon));
        let token = "a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2";
        fs::write(&token_path, token).unwrap();
        (temp, token_path)
    }

    /// Create a valid capability token
    pub fn valid_token() -> String {
        "a7f3c9e2d1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2".to_string()
    }

    /// Create an invalid capability token
    pub fn invalid_token() -> String {
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".to_string()
    }

    /// Sample inference request payload
    pub fn sample_inference_request() -> serde_json::Value {
        serde_json::json!({
            "request_id": "test-request-001",
            "model": "neural-shell-3b-q4",
            "prompt": "list all files modified in the last week",
            "temperature": 0.7,
            "top_p": 0.9,
            "max_tokens": 2048,
            "stream": false
        })
    }

    /// Sample auth request payload
    pub fn sample_auth_request(daemon: &str, token: &str) -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "uid": 0,
            "daemon_name": daemon,
            "instance_id": format!("{}-test", daemon),
            "capability_token": token,
            "accepted_schemas": ["inference_response", "telemetry", "alert"]
        })
    }
}

/// Test harness setup/teardown
pub mod harness {
    use super::*;
    use std::sync::Once;
    use tracing_subscriber::{fmt, EnvFilter};

    static INIT: Once = Once::new();

    /// Initialize test environment (called once per test run)
    pub fn init_test_env() {
        INIT.call_once(|| {
            fmt()
                .with_env_filter(
                    EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| EnvFilter::new("debug,neuralos=trace")),
                )
                .with_target(true)
                .with_thread_ids(true)
                .with_file(true)
                .with_line_number(true)
                .try_init()
                .ok();
        });
    }

    /// Test setup hook
    pub fn setup() {
        init_test_env();
    }

    /// Test teardown hook
    pub fn teardown() {
        // Cleanup happens automatically via TempDir drops
    }
}

/// Test reporting utilities
pub mod report {
    use serde::Serialize;
    use std::time::{Duration, Instant};

    #[derive(Debug, Serialize)]
    pub struct TestReport {
        pub name: String,
        pub duration: Duration,
        pub passed: bool,
        pub assertions: usize,
        pub failures: Vec<String>,
    }

    pub struct TestTimer {
        name: String,
        start: Instant,
    }

    impl TestTimer {
        pub fn new(name: &str) -> Self {
            Self {
                name: name.to_string(),
                start: Instant::now(),
            }
        }

        pub fn elapsed(&self) -> Duration {
            self.start.elapsed()
        }
    }

    impl Drop for TestTimer {
        fn drop(&mut self) {
            tracing::info!(
                test = %self.name,
                duration_ms = self.start.elapsed().as_millis(),
                "Test completed"
            );
        }
    }
}
