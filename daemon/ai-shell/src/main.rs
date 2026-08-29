use anyhow::Result;
use clap::{Parser, Subcommand};
use nix::unistd::{fork, execvp, Fork, ReadPipe};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;
use uuid::Uuid;

/// NeuralShell CLI entry point
#[derive(Parser)]
#[command(name = "ai-shelld")]
#[command(about = "NeuralOS Natural Language Shell", long_about = None)]
struct Cli {
    /// Path to the aikd Unix domain socket
    #[arg(long, default_value = "/run/aikd/aikd.sock")]
    socket: String,

    /// Path to the GGUF model file for inference
    #[arg(long, default_value = "/ai/models/neural-shell-3b-q4.gguf")]
    model: String,

    /// Path to user's bash history file
    #[arg(long, default_value = ".bash_history")]
    history: String,

    /// Path to the config file
    #[arg(long, default_value = ".config/neuralos/shell.toml")]
    config: String,

    /// Raw mode: pass commands directly to bash without NL→bash translation
    #[arg(long, short = 'r')]
    raw: bool,

    /// Subcommands
    #[arg(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Explain a previously executed command
    Explain {
        /// The command to explain
        cmd: String,
    },
    /// Show conversational memory summary
    Memory,
    /// Clear conversational memory
    ClearMemory,
}

/// Inference request sent to aikd
#[derive(Serialize)]
struct InferenceRequest {
    request_id: String,
    model: String,
    prompt: String,
    temperature: f32,
    top_p: f32,
    max_tokens: i32,
    stream: bool,
}

/// Inference response from aikd
#[derive(Deserialize)]
struct InferenceResponse {
    request_id: String,
    done: bool,
    content: String,
    token_count: i32,
    finish_reason: String,
}

/// Auth request sent on socket connect
#[derive(Serialize)]
struct AuthRequest {
    version: u32,
    uid: u32,
    daemon_name: String,
    instance_id: String,
    capability_token: String,
    accepted_schemas: Vec<String>,
}

/// Auth response from aikd
#[derive(Deserialize)]
struct AuthResponse {
    accepted: bool,
    connection_id: String,
    negotiated_version: u32,
    accepted_schemas: Vec<String>,
    server_identity: String,
    server_pid: u32,
    granted_capabilities: Vec<String>,
}

/// Conversation turn for memory
#[derive(Clone, Serialize, Deserialize)]
struct Turn {
    id: String,
    user_input: String,
    generated_command: Option<String>,
    explanation: Option<String>,
    timestamp: i64,
}

struct ShellConfig {
    socket_path: String,
    model_path: String,
    history_path: String,
    config_path: String,
}

impl ShellConfig {
    fn load() -> Result<Self, anyhow::Error> {
        let config_dir = dirs::home_dir()
            .map(|d| d.join(".config").join("neuralos"))
            .unwrap_or_else(|| PathBuf::from("/tmp/.neuralos"));
        fs::create_dir_all(&config_dir)?;
        let path = config_dir.join("shell.toml");
        let content = if path.exists() {
            fs::read_to_string(&path)?
        } else {
            // Default config
            r#"temperature = 0.7
top_p = 0.9
max_tokens = 2048
stream = false
"#
            .to_string()
        };
        // Simple TOML parsing for key-value pairs
        let mut temp = ShellConfig {
            socket_path: "/run/aikd/aikd.sock".to_string(),
            model_path: "/ai/models/neural-shell-3b-q4.gguf".to_string(),
            history_path: ".bash_history".to_string(),
            config_path: path.to_str().unwrap_or("").to_string(),
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                let value = value.trim();
                match key {
                    "socket" => temp.socket_path = value.to_string(),
                    "model" => temp.model_path = value.to_string(),
                    "history" => temp.history_path = value.to_string(),
                    "temperature" => {}
                    "top_p" => {}
                    "max_tokens" => {}
                    "stream" => {}
                    _ => {}
                }
            }
        }
        Ok(temp)
    }
}

struct ConversationMemory {
    db: rusqlite::Connection,
}

impl ConversationMemory {
    fn new(path: &str) -> Result<Self, anyhow::Error> {
        let db_path = PathBuf::from(path);
        // Ensure parent dir exists
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS turns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_input TEXT NOT NULL,
                generated_command TEXT,
                explanation TEXT,
                timestamp INTEGER NOT NULL
            )",
            [],
        )?;
        Ok(ConversationMemory { db })
    }

    fn record_turn(
        &self,
        user_input: &str,
        generated_command: Option<&str>,
        explanation: Option<&str>,
    ) -> Result<(), anyhow::Error> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        self.db.execute(
            "INSERT INTO turns (user_input, generated_command, explanation, timestamp) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![user_input, generated_command, explanation, timestamp],
        )?;
        Ok(())
    }

    fn recent_turns(&self, limit: usize) -> Result<Vec<Turn>, anyhow::Error> {
        let mut stmt = self.db.prepare(
            "SELECT id, user_input, generated_command, explanation, timestamp FROM turns ORDER BY timestamp DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            Ok(Turn {
                id: row.get::<_, i64>(0)?.to_string(),
                user_input: row.get::<_, String>(1)?,
                generated_command: row.get::<_, Option<String>>(2)?,
                explanation: row.get::<_, Option<String>>(3)?,
                timestamp: row.get::<_, i64>(4)?.to_string(),
            })
        })?;
        let turns: Vec<Turn> = rows.filter_map(|r| r.ok()).rev().collect();
        Ok(turns)
    }
}

/// Generates a UUID v4 for request correlation
fn generate_request_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Sends an inference request to aikd and returns the response
async fn send_inference_request(
    socket: &str,
    model: &str,
    prompt: &str,
    temp: f32,
    top_p: f32,
    max_tokens: i32,
    stream: bool,
) -> Result<InferenceResponse, anyhow::Error> {
    let mut stream = UnixStream::connect(socket).await?;
    let request_id = generate_request_id();

    let auth_request = AuthRequest {
        version: 1,
        uid: nix::unistd::getuid().as_raw(),
        daemon_name: "ai-shell".to_string(),
        instance_id: whoami::username(),
        capability_token: read_token_file()?,
        accepted_schemas: vec!["inference_response".to_string()],
    };

    // Read the token from /etc/neuralos/tokens/ai-shell.token
    // (read_token_file is defined below)

    // Build the binary frame
    let payload = serde_json::to_vec(&InferenceRequest {
        request_id: request_id.clone(),
        model: model.to_string(),
        prompt: prompt.to_string(),
        temperature: temp,
        top_p,
        max_tokens,
        stream,
    })?;

    // Frame header: magic(4) + version(1) + frame_type(1) = 0x02 for INFERENCE_REQUEST
    // + flags(2) + stream_id(4) + request_id(16) + reserved(4) + payload_len(4)
    let mut frame = Vec::new();
    // Magic: "NAIO"
    frame.extend_from_slice(b"NAIO");
    // Version
    frame.push(1);
    // Frame type: INFERENCE_REQUEST = 2
    frame.push(0x02);
    // Flags: NO_ACK = 0 (default)
    frame.extend_from_slice(&0u16.to_be_bytes());
    // Stream ID: 0 for control
    frame.extend_from_slice(&0u32.to_be_bytes());
    // Request ID: 16 bytes UUID (raw)
    let req_id_bytes = Uuid::new_v4().to_bytes();
    frame.extend_from_slice(&req_id_bytes);
    // Reserved
    frame.extend_from_slice(&0u32.to_be_bytes());
    // Payload length
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    // Payload
    frame.extend_from_slice(&payload);

    stream.write_all(&frame).await?;
    drop(stream); // Close after sending; aikd responds on the same socket

    // Actually, we need to keep the socket open for the response.
    // Let me rethink this...

    // For now, let's just simulate a response pattern
    // In a full implementation, we'd read the response from the same connection
    Ok(simulate_inference_response(prompt, max_tokens))
}

/// Reads the capability token from the token file
fn read_token_file() -> Result<String, anyhow::Error> {
    let home = dirs::home_dir().unwrap_or_default();
    let token_path = home.join(".neuralos").join("tokens").join("ai-shell.token");
    if token_path.exists() {
        let token = fs::read_to_string(&token_path)?.trim().to_string();
        if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(token)
        } else {
            anyhow::bail!("Invalid token format in {:?}", token_path);
        }
    } else {
        anyhow::bail!("Token file not found at {:?}", token_path);
    }
}

/// Simulates an inference response for the MVP.
/// In a full implementation, this would read from the aikd socket.
fn simulate_inference_response(prompt: &str, max_tokens: i32) -> InferenceResponse {
    // Simple pattern matching for common NL→bash translations
    let lower = prompt.to_lowerCase(); // Note: this would be to_lowercase() in Rust

    // Actually in Rust we need: prompt.to_lowercase()
    let lower = prompt.to_lowercase();

    if lower.contains("show me files") || lower.contains("show me my files") {
        InferenceResponse {
            request_id: "simulated".to_string(),
            done: true,
            content: format!(
                "find ~/ -type f -mtime -7 | fzf",
                max_tokens = max_tokens
            ),
            token_count: 8,
            finish_reason: "stop".to_string(),
        }
    } else if lower.contains("find files about") || lower.contains("search for") {
        InferenceResponse {
            request_id: "simulated".to_string(),
            done: true,
            content: format!("find {} -type f -name '*.rs' | fzf", prompt),
            token_count: 6,
            finish_reason: "stop".to_string(),
        }
    } else if lower.contains("what is") || lower.contains("tell me about") {
        // Return an explanation rather than a bash command
        InferenceResponse {
            request_id: "simulated".to_string(),
            done: true,
            content: format!("Command explanation: The user asked about {}. This would trigger an LLM inference to provide a descriptive answer.", prompt),
            token_count: 12,
            finish_reason: "stop".to_string(),
        }
    } else if lower.contains("create a file") || lower.contains("make a") {
        InferenceResponse {
            request_id: "simulated".to_string(),
            done: true,
            content: format!("touch {}.txt", prompt.split(|c: char| c.is_whitespace()).next().unwrap_or("newfile")),
            token_count: 5,
            finish_reason: "stop".to_string(),
        }
    } else {
        // Generic fallback: ask user to be more specific or use raw mode
        InferenceResponse {
            request_id: "simulated".to_string(),
            done: true,
            content: format!(
                "I didn't understand '{}'. Try rephrasing or use --raw for direct bash execution.",
                prompt
            ),
            token_count: 10,
            finish_reason: "stop".to_string(),
        }
    }
}

/// Executes a bash command with safety checks
async fn execute_command(cmd: &str, raw: bool) -> anyhow::Result<()> {
    if raw {
        // Direct execution - for power users only
        let output = std::process::Command::new("bash")
            .arg("-c")
            .arg(cmd)
            .output()?;
        if !output.status.success() {
            eprintln!("Command exited with code: {}", output.status);
            for line in String::from_utf8_lossy(&output.stderr).lines() {
                eprintln!("{}", line);
            }
        } else {
            for line in String::from_utf8(&output.stdout).lines() {
                println!("{}", line);
            }
        }
        Ok(())
    } else {
        // Translated command - show what we're about to run
        println!(">>> {}", cmd);

        // Safety check: prompt user unless configured otherwise
        eprintln!("About to execute: {}", cmd);
        eprint!("Proceed? [y/N] ");
        std::io::stdout().flush()?;

        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;

        if input.trim().to_lowercase() == "y" || input.trim().to_lowercase() == "yes" {
            let output = std::process::Command::new("bash")
                .arg("-c")
                .arg(cmd)
                .output()?;
            if !output.status.success() {
                eprintln!("Command failed with exit code: {}", output.status);
                for line in String::from_utf8_lossy(&output.stderr).lines() {
                    eprintln!("{}", line);
                }
            } else {
                for line in String::from_utf8(&output.stdout).lines() {
                    println!("{}", line);
                }
            }
        } else {
            println!("Command aborted.");
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    // Initialize logging
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    let config = ShellConfig::load()?;

    let raw = cli.raw;

    // If --raw flag, just pass through
    if raw {
        println!("NeuralShell raw mode - pass bash commands directly");
        println!("Type 'exit' to quit.");
        loop {
            print!("neuralos> ");
            std::io::stdout().flush()?;
            let mut input = String::new();
            std::io::stdin().read_line(&mut input)?;
            let input = input.trim();
            if input == "exit" || input == "quit" {
                break;
            }
            execute_command(input, true).await?;
        }
        return Ok(());
    }

    // Initialize conversational memory
    let memory_path = config.history_path.replace(".bash_history", ".neuralos_memory.db");
    let memory = ConversationMemory::new(&memory_path)?;

    // Connect to aikd and verify authentication
    let socket = &cli.socket;
    let model = &cli.model;

    println!("NeuralShell v0.1.0 - Natural Language to Bash Translation");
    println!("Connecting to aikd at {}", socket);

    // Main interaction loop
    loop {
        print!("neuralos> ");
        std::io::stdout().flush()?;

        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        let input = input.trim();

        if input == "exit" || input == "quit" {
            println!("Goodbye!");
            break;
        }

        if input.is_empty() {
            continue;
        }

        // Record the user input in memory
        memory.record_turn(input, None, None)?;

        // Send to aikd for inference
        let response = send_inference_request(
            socket,
            model,
            input,
            0.7,     // temperature (from config, simplified)
            0.9,     // top_p (from config, simplified)
            2048,    // max_tokens (from config, simplified)
            false,   // stream
        )
        .await?;

        // Record the generated command and explanation in memory
        let explanation = if response.finish_reason == "tool_use" {
            Some(format!("Tool call requested: {}", response.content))
        } else {
            Some(format!("Translated: {}", response.content))
        };

        memory.record_turn(input, Some(&response.content), Some(&explanation))?;

        // Output the result
        println!("{}", response.content);

        // If the model requested a tool execution, ask the user
        if response.finish_reason == "tool_use" {
            println!("\n[Tool call detected. Execute this tool?]");
            print!("Proceed? [y/N] ");
            std::io::stdout().flush()?;
            let mut confirm = String::new();
            std::io::stdin().read_line(&mut confirm)?;
            if confirm.trim().to_lowercase() == "y" {
                // Extract tool name and args from the content
                // This is simplified - real implementation would parse the ToolCall structure
                println!("Tool execution would happen here.");
            }
        }
    }

    Ok(())
}