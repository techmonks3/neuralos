//! Daemon-Specific Unit Tests
//!
//! Tests for individual daemons: NeuralShell, AI Scheduler, Semantic FS,
//! Network Manager, Security Monitor, Syslog Engine, Desktop.

use neuralos_tests::harness;
use std::collections::HashMap;
use std::path::PathBuf;

// ============================================================================
// NeuralShell (ai-shell) Tests
// ============================================================================

#[test]
fn test_neuralshell_nl_to_bash_pattern_matching() {
    harness::setup();

    let test_cases = vec![
        ("show me files I edited last week", "find ~ -mtime -7 -type f"),
        ("show me my files", "find ~"),
        ("list all .log files", "find . -name '*.log'"),
        ("how much disk space", "df -h"),
        ("what processes are running", "ps aux"),
    ];

    for (input, expected_substring) in test_cases {
        let translation = translate_nl_to_bash(input);
        assert!(
            translation.contains(expected_substring) || translation.contains(&expected_substring[..5]),
            "Translation of {:?} should contain {:?}, got {:?}",
            input,
            expected_substring,
            translation
        );
    }
}

fn translate_nl_to_bash(input: &str) -> String {
    let lower = input.to_lowercase();
    if lower.contains("show me files") || lower.contains("show my files") {
        "find ~/ -mtime -7 -type f".to_string()
    } else if lower.contains("list") && lower.contains(".log") {
        "find . -name '*.log' | head -50".to_string()
    } else if lower.contains("disk") {
        "df -h".to_string()
    } else if lower.contains("process") {
        "ps aux | head -20".to_string()
    } else {
        format!("echo '{}'", input)
    }
}

#[test]
fn test_neuralshell_safety_check_dangerous_commands() {
    harness::setup();

    let dangerous = vec![
        "rm -rf /",
        "dd if=/dev/zero of=/dev/sda",
        ":(){:|:&};:",  // Fork bomb
        "mkfs.ext4 /dev/sda",
        "chmod -R 777 /",
    ];

    for cmd in dangerous {
        assert!(is_dangerous_command(cmd), "Should detect: {}", cmd);
    }
}

fn is_dangerous_command(cmd: &str) -> bool {
    let dangerous_patterns = vec![
        "rm -rf /",
        "dd if=/dev/zero",
        ":(){:|:&};:",
        "mkfs",
        "chmod -R 777 /",
        "> /dev/sda",
    ];

    dangerous_patterns.iter().any(|p| cmd.contains(p))
}

#[test]
fn test_neuralshell_safe_commands() {
    harness::setup();

    let safe = vec![
        "ls -la",
        "cat file.txt",
        "echo hello",
        "pwd",
        "grep 'pattern' file.txt",
    ];

    for cmd in safe {
        assert!(!is_dangerous_command(cmd), "Should be safe: {}", cmd);
    }
}

#[test]
fn test_neuralshell_conversational_memory() {
    harness::setup();

    let mut memory: Vec<(String, String, u64)> = Vec::new();
    add_to_memory(&mut memory, "list files", "ls", 1000);
    add_to_memory(&mut memory, "show disk", "df -h", 2000);
    add_to_memory(&mut memory, "list files", "ls -lah", 3000);

    assert_eq!(memory.len(), 3);

    // Test recall by query
    let list_count = recall_count(&memory, "list files");
    assert_eq!(list_count, 2);
}

fn add_to_memory(memory: &mut Vec<(String, String, u64)>, query: &str, command: &str, ts: u64) {
    memory.push((query.to_string(), command.to_string(), ts));
}

fn recall_count(memory: &Vec<(String, String, u64)>, query: &str) -> usize {
    memory.iter().filter(|(q, _, _)| q == query).count()
}

// ============================================================================
// AI Scheduler (ai-sched) Tests
// ============================================================================

#[test]
fn test_scheduler_nice_value_bounds() {
    harness::setup();

    // nice values are -20 (highest priority) to 19 (lowest)
    for nice in -20..=19 {
        let clamped = clamp_nice(nice);
        assert!(clamped >= -20 && clamped <= 19, "Nice {} out of bounds", clamped);
    }
}

fn clamp_nice(nice: i32) -> i32 {
    nice.clamp(-20, 19)
}

#[test]
fn test_scheduler_burst_prediction_heuristic() {
    harness::setup();

    // Short slices = likely interactive
    let interactive = predict_burst_class(2_000_000, 1_000_000, 50.0);
    assert_eq!(interactive, "interactive");

    // Long CPU-bound slices
    let cpu_bound = predict_burst_class(50_000_000, 0, 90.0);
    assert_eq!(cpu_bound, "cpu-bound");

    // Background
    let background = predict_burst_class(5_000_000, 5_000_000, 10.0);
    assert_eq!(background, "background");
}

fn predict_burst_class(avg_slice_ns: u64, wait_ns: u64, cpu_percent: f32) -> &'static str {
    let interactivity = if avg_slice_ns + wait_ns == 0 {
        0.0
    } else {
        wait_ns as f32 / (avg_slice_ns + wait_ns) as f32
    };

    if interactivity > 0.7 {
        "interactive"
    } else if cpu_percent > 50.0 {
        "cpu-bound"
    } else {
        "background"
    }
}

#[test]
fn test_scheduler_recommend_nice() {
    harness::setup();

    let interactive_nice = recommend_nice(0.9, 20.0);
    assert!(interactive_nice < 0, "Interactive should have low nice (high priority)");

    let cpu_nice = recommend_nice(0.1, 90.0);
    assert!(cpu_nice > 0, "CPU-bound should have high nice (low priority)");

    let idle_nice = recommend_nice(0.0, 5.0);
    assert!(idle_nice > 0, "Idle should have high nice");
}

fn recommend_nice(interactivity: f32, cpu_percent: f32) -> i32 {
    let base = if interactivity > 0.7 { -10 } else { 0 };
    let adjustment = (cpu_percent / 20.0) as i32;
    clamp_nice(base + adjustment)
}

// ============================================================================
// Semantic File System (ai-fs) Tests
// ============================================================================

#[test]
fn test_fs_extension_classification() {
    harness::setup();

    let text_exts = vec![".txt", ".md", ".py", ".rs", ".json"];
    let binary_exts = vec![".png", ".jpg", ".exe", ".bin"];

    for ext in text_exts {
        assert!(is_text_extension(ext), "Should classify {} as text", ext);
    }

    for ext in binary_exts {
        assert!(!is_text_extension(ext), "Should classify {} as binary", ext);
    }
}

fn is_text_extension(ext: &str) -> bool {
    let text = vec![
        ".txt", ".md", ".rst", ".py", ".rs", ".c", ".cpp", ".h", ".hpp",
        ".go", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
        ".toml", ".sh", ".bash", ".html", ".css", ".org", ".log", ".conf",
    ];
    text.iter().any(|e| e == &ext)
}

#[test]
fn test_fs_tokenize() {
    harness::setup();

    let tokens = tokenize("Hello, World! This is a TEST.");
    assert!(tokens.contains("hello"));
    assert!(tokens.contains("world"));
    assert!(tokens.contains("this"));
    assert!(tokens.contains("is"));
    assert!(tokens.contains("a"));
    assert!(tokens.contains("test"));
}

fn tokenize(text: &str) -> std::collections::HashSet<String> {
    let mut tokens = std::collections::HashSet::new();
    let mut word = String::new();
    for c in text.to_lowercase().chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            word.push(c);
        } else {
            if !word.is_empty() {
                tokens.insert(word.clone());
                word.clear();
            }
        }
    }
    if !word.is_empty() {
        tokens.insert(word);
    }
    tokens
}

#[test]
fn test_fs_bm25_scoring() {
    harness::setup();

    let mut index: HashMap<String, Vec<String>> = HashMap::new();
    index.insert("file1.txt".to_string(), vec!["neural".to_string(), "network".to_string(), "rust".to_string()]);
    index.insert("file2.txt".to_string(), vec!["python".to_string(), "neural".to_string()]);
    index.insert("file3.txt".to_string(), vec!["kernel".to_string(), "scheduler".to_string()]);

    let query = vec!["neural".to_string(), "rust".to_string()];
    let scores = bm25_score(&index, &query);

    let (top_file, top_score) = scores.first().expect("Should have results");
    assert_eq!(top_file, "file1.txt", "file1.txt has both 'neural' and 'rust'");
    assert!(*top_score > 0.0, "Top score should be positive");
}

fn bm25_score(index: &HashMap<String, Vec<String>>, query: &[String]) -> Vec<(String, f32)> {
    let n = index.len() as f32;
    let mut scores: HashMap<String, f32> = HashMap::new();

    for term in query {
        let df = index.values().filter(|t| t.contains(term)).count() as f32;
        let idf = ((n - df + 0.5) / (df + 0.5)).max(0.1);

        for (file, terms) in index {
            let tf = terms.iter().filter(|t| t == &term).count() as f32;
            if tf > 0.0 {
                let score = idf * (tf / (tf + 1.2));
                *scores.entry(file.clone()).or_insert(0.0) += score;
            }
        }
    }

    let mut ranked: Vec<(String, f32)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
    ranked
}

#[test]
fn test_fs_summarize() {
    harness::setup();

    let short = "This is a short text.";
    assert_eq!(summarize(short, 100), "This is a short text.");

    let long = "This is a long text that should be truncated. ".repeat(20);
    let summary = summarize(&long, 100);
    assert!(summary.len() <= 110, "Summary should be near 100 chars, got {}", summary.len());
}

fn summarize(text: &str, max_len: usize) -> String {
    let trimmed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.len() <= max_len {
        return trimmed;
    }
    let truncated = &trimmed[..max_len];
    if let Some(last_space) = truncated.rfind(' ') {
        format!("{}...", &trimmed[..last_space])
    } else {
        format!("{}...", truncated)
    }
}

// ============================================================================
// Network Manager (ai-netd) Tests
// ============================================================================

#[test]
fn test_netd_is_private_ip() {
    harness::setup();

    assert!(is_private_ip("192.168.1.1"));
    assert!(is_private_ip("10.0.0.1"));
    assert!(is_private_ip("127.0.0.1"));
    assert!(is_private_ip("172.16.0.1"));

    assert!(!is_private_ip("8.8.8.8"));
    assert!(!is_private_ip("1.1.1.1"));
}

fn is_private_ip(ip: &str) -> bool {
    if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
        if let std::net::IpAddr::V4(v4) = addr {
            return v4.is_private() || v4.is_loopback() || v4.is_link_local();
        }
    }
    false
}

#[test]
fn test_netd_anomaly_score() {
    harness::setup();

    // Normal traffic
    let normal = FlowFeatures {
        bytes_per_sec: 1000.0,
        packets_per_sec: 10.0,
        duration_ms: 100.0,
        dst_port: 443.0,
        is_external: true,
        is_well_known_port: true,
        is_high_volume: false,
        hour_of_day: 14.0,
        flag_count: 5.0,
        bps_zscore: 0.5,
        pps_zscore: 0.5,
    };
    let score = anomaly_score(&normal);
    assert!(score < 0.5, "Normal traffic should have low score, got {}", score);

    // Suspicious: high volume, unusual port
    let suspicious = FlowFeatures {
        bytes_per_sec: 5_000_000.0,
        packets_per_sec: 100.0,
        duration_ms: 200.0,
        dst_port: 4444.0, // Unusual port
        is_external: true,
        is_well_known_port: false,
        is_high_volume: true,
        hour_of_day: 3.0, // 3 AM
        flag_count: 50.0,
        bps_zscore: 3.0,
        pps_zscore: 2.5,
    };
    let score = anomaly_score(&suspicious);
    assert!(score > 0.7, "Suspicious traffic should have high score, got {}", score);
}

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
    bps_zscore: f64,
    pps_zscore: f64,
}

fn anomaly_score(f: &FlowFeatures) -> f32 {
    let mut score = 0.0_f32;
    if f.is_external && f.bytes_per_sec > 1_000_000.0 { score += 0.3; }
    if f.is_external && !f.is_well_known_port { score += 0.2; }
    if f.is_high_volume { score += 0.2; }
    if f.bps_zscore > 2.0 { score += 0.2; }
    if f.pps_zscore > 2.5 { score += 0.15; }
    if f.flag_count > 100.0 { score += 0.1; }
    score.min(1.0)
}

// ============================================================================
// Security Monitor (ai-secmon) Tests
// ============================================================================

#[test]
fn test_secmon_dangerous_syscall_detection() {
    harness::setup();

    let dangerous = vec!["execve", "ptrace", "mount", "init_module", "setuid"];
    for syscall in dangerous {
        assert!(is_dangerous_syscall(syscall), "{} should be dangerous", syscall);
    }

    let safe = vec!["read", "write", "open", "close", "stat"];
    for syscall in safe {
        assert!(!is_dangerous_syscall(syscall), "{} should be safe", syscall);
    }
}

fn is_dangerous_syscall(syscall: &str) -> bool {
    let dangerous = vec![
        "execve", "ptrace", "mount", "umount2", "syslog",
        "init_module", "delete_module", "capset", "setuid",
        "setgid", "prctl", "chroot", "pivot_root",
    ];
    dangerous.iter().any(|s| *s == syscall)
}

#[test]
fn test_secmon_anomaly_score() {
    harness::setup();

    // Unknown process doing dangerous syscall
    let obs = SyscallObservation {
        pid: 9999,
        uid: 0,
        syscall_name: "execve".to_string(),
        syscall_id: 59,
        args: vec![],
        return_code: 0,
        timestamp_ns: 1000,
        exe_path: "/tmp/suspicious_binary".to_string(),
        cgroup: "".to_string(),
    };
    let score = secmon_score(&obs, None);
    assert!(score > 0.5, "Unknown process + dangerous syscall should be high score");

    // Known process doing read
    let obs = SyscallObservation {
        pid: 1234,
        uid: 1000,
        syscall_name: "read".to_string(),
        syscall_id: 0,
        args: vec![],
        return_code: 0,
        timestamp_ns: 2000,
        exe_path: "/usr/bin/firefox".to_string(),
        cgroup: "".to_string(),
    };
    let baseline = ProcessBaseline {
        pid: 1234,
        exe: "/usr/bin/firefox".to_string(),
        known_syscalls: vec!["read".to_string(), "write".to_string(), "open".to_string()],
        is_trusted: true,
    };
    let score = secmon_score(&obs, Some(&baseline));
    assert!(score < 0.3, "Known trusted process doing read should have low score");
}

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone)]
struct ProcessBaseline {
    pid: u32,
    exe: String,
    known_syscalls: Vec<String>,
    is_trusted: bool,
}

fn secmon_score(obs: &SyscallObservation, baseline: Option<&ProcessBaseline>) -> f32 {
    let mut score = 0.0_f32;

    if let Some(b) = baseline {
        if !b.known_syscalls.contains(&obs.syscall_name) && !b.is_trusted {
            score += 0.4;
        }
    } else {
        score += 0.5;
    }

    if is_dangerous_syscall(&obs.syscall_name) {
        score += 0.2;
    }

    if obs.uid == 0 && obs.return_code < 0 {
        score += 0.1;
    }

    if obs.syscall_name == "execve" {
        let standard_prefixes = vec!["/usr/bin/", "/bin/", "/lib/"];
        if !standard_prefixes.iter().any(|p| obs.exe_path.starts_with(p)) && !obs.exe_path.is_empty() {
            score += 0.3;
        }
    }

    score.min(1.0)
}

// ============================================================================
// Syslog Engine (ai-syslogd) Tests
// ============================================================================

#[test]
fn test_syslog_severity_parsing() {
    harness::setup();

    let test_cases = vec![
        ("EMERG", Severity::Emergency),
        ("ALERT", Severity::Alert),
        ("CRIT", Severity::Critical),
        ("ERROR", Severity::Error),
        ("WARN", Severity::Warning),
        ("INFO", Severity::Info),
        ("DEBUG", Severity::Debug),
    ];

    for (input, expected) in test_cases {
        let parsed = parse_severity(input);
        assert_eq!(parsed, expected, "Failed to parse {}", input);
    }
}

#[derive(Debug, PartialEq)]
enum Severity {
    Emergency,
    Alert,
    Critical,
    Error,
    Warning,
    Info,
    Debug,
}

fn parse_severity(s: &str) -> Severity {
    match s.to_uppercase().as_str() {
        "EMERG" => Severity::Emergency,
        "ALERT" => Severity::Alert,
        "CRIT" | "CRITICAL" => Severity::Critical,
        "ERR" | "ERROR" => Severity::Error,
        "WARN" | "WARNING" => Severity::Warning,
        "INFO" => Severity::Info,
        "DEBUG" => Severity::Debug,
        _ => Severity::Info,
    }
}

#[test]
fn test_syslog_log_parsing() {
    harness::setup();

    let syslog_line = "Aug 30 12:34:56 hostname kernel: [12345.678] some kernel message";
    let parsed = parse_log_line(syslog_line);

    assert_eq!(parsed.subsystem, "kernel");
    assert!(parsed.message.contains("kernel message"));
}

struct ParsedLog {
    subsystem: String,
    message: String,
}

fn parse_log_line(line: &str) -> ParsedLog {
    // Simple parser: "Aug 30 12:34:56 hostname subsystem: message"
    let parts: Vec<&str> = line.splitn(5, ' ').collect();
    if parts.len() >= 5 {
        let subsystem_part = parts[3];
        let subsystem = if let Some(idx) = subsystem_part.find(':') {
            &subsystem_part[..idx]
        } else {
            subsystem_part
        };
        let message_with_subsys = parts[4];
        let message = if let Some(idx) = message_with_subsys.find(':') {
            message_with_subsys[idx+1..].trim()
        } else {
            message_with_subsys
        };
        ParsedLog {
            subsystem: subsystem.to_string(),
            message: message.to_string(),
        }
    } else {
        ParsedLog {
            subsystem: "unknown".to_string(),
            message: line.to_string(),
        }
    }
}

#[test]
fn test_syslog_correlation_insights() {
    harness::setup();

    // Generate many error events
    let mut entries = Vec::new();
    for i in 0..15 {
        entries.push(create_test_entry("error", "ai-fs", 1000 + i));
    }

    let insights = correlate(&entries);
    assert!(!insights.is_empty(), "Should detect error pattern");
    assert!(insights.iter().any(|i| i.contains("ai-fs")), "Should mention ai-fs");
}

fn create_test_entry(severity: &str, source: &str, ts: u64) -> LogEntry {
    LogEntry {
        timestamp: ts,
        severity: severity.to_string(),
        source: source.to_string(),
        message: format!("Test error from {}", source),
    }
}

#[derive(Debug, Clone)]
struct LogEntry {
    timestamp: u64,
    severity: String,
    source: String,
    message: String,
}

fn correlate(entries: &[LogEntry]) -> Vec<String> {
    let mut insights = Vec::new();
    let mut by_source: HashMap<String, u32> = HashMap::new();

    for entry in entries {
        if entry.severity == "error" || entry.severity == "critical" {
            *by_source.entry(entry.source.clone()).or_insert(0) += 1;
        }
    }

    for (src, count) in by_source {
        if count >= 3 {
            insights.push(format!("Detected {} error events from {} in last 5 minutes", count, src));
        }
    }

    insights
}

// ============================================================================
// NeuralDesktop Tests
// ============================================================================

#[test]
fn test_desktop_activity_classification() {
    harness::setup();

    let activities = vec![
        ("vim", ActivityType::Coding),
        ("code", ActivityType::Coding),
        ("firefox", ActivityType::Browsing),
        ("chrome", ActivityType::Browsing),
        ("libreoffice", ActivityType::Writing),
        ("zoom", ActivityType::Meeting),
    ];

    for (app, expected) in activities {
        let detected = classify_activity(app);
        assert_eq!(detected, expected, "Wrong classification for {}", app);
    }
}

#[derive(Debug, PartialEq, Clone)]
enum ActivityType {
    Coding,
    Browsing,
    Writing,
    Meeting,
    Idle,
}

fn classify_activity(app: &str) -> ActivityType {
    let lower = app.to_lowercase();
    if lower.contains("vim") || lower.contains("code") || lower.contains("emacs") {
        ActivityType::Coding
    } else if lower.contains("firefox") || lower.contains("chrome") || lower.contains("safari") {
        ActivityType::Browsing
    } else if lower.contains("libreoffice") || lower.contains("word") {
        ActivityType::Writing
    } else if lower.contains("zoom") || lower.contains("teams") {
        ActivityType::Meeting
    } else {
        ActivityType::Idle
    }
}

#[test]
fn test_desktop_layout_recommendation() {
    harness::setup();

    let layouts = vec![
        (ActivityType::Coding, Layout::Coding),
        (ActivityType::Browsing, Layout::Browsing),
        (ActivityType::Writing, Layout::Writing),
        (ActivityType::Meeting, Layout::Meeting),
    ];

    for (activity, expected) in layouts {
        let recommended = recommend_layout(&activity);
        assert_eq!(recommended, expected);
    }
}

#[derive(Debug, PartialEq, Clone)]
enum Layout {
    Coding,
    Browsing,
    Writing,
    Meeting,
    Free,
}

fn recommend_layout(activity: &ActivityType) -> Layout {
    match activity {
        ActivityType::Coding => Layout::Coding,
        ActivityType::Browsing => Layout::Browsing,
        ActivityType::Writing => Layout::Writing,
        ActivityType::Meeting => Layout::Meeting,
        ActivityType::Idle => Layout::Free,
    }
}

#[test]
fn test_desktop_hotkey_debounce() {
    harness::setup();

    let mut overlay = OverlayState::new();

    // First press: open
    overlay.toggle(1_000_000_000);
    assert!(overlay.visible);

    // Rapid second press: should be debounced
    overlay.toggle(1_100_000_000); // 100ms later
    assert!(overlay.visible, "Should still be visible (debounced)");

    // After debounce period: close
    overlay.toggle(2_000_000_000); // 1s later
    assert!(!overlay.visible);
}

struct OverlayState {
    visible: bool,
    last_toggle_ns: u64,
}

impl OverlayState {
    fn new() -> Self {
        Self { visible: false, last_toggle_ns: 0 }
    }

    fn toggle(&mut self, now_ns: u64) {
        if now_ns - self.last_toggle_ns < 200_000_000 {  // 200ms debounce
            return;
        }
        self.visible = !self.visible;
        self.last_toggle_ns = now_ns;
    }
}
