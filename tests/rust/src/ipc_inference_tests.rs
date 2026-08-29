//! IPC Inference Tests
//!
//! Tests the inference request/response protocol, streaming, tool calls,
//! and error handling for the aikd LLM engine.

use neuralos_tests::fixtures;
use neuralos_tests::harness;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InferenceRequest {
    request_id: String,
    model: String,
    prompt: String,
    temperature: f32,
    top_p: f32,
    max_tokens: i32,
    stream: bool,
    tool_definitions: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InferenceResponse {
    request_id: String,
    done: bool,
    content: String,
    token_count: i32,
    finish_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StreamToken {
    request_id: String,
    token_text: String,
    token_index: i32,
    logprob: f32,
    stop: bool,
    finish_reason: String,
}

// ============================================================================
// Inference Request Tests
// ============================================================================

#[test]
fn test_inference_request_serialization() {
    harness::setup();
    let req = InferenceRequest {
        request_id: "test-001".to_string(),
        model: "neural-shell-3b-q4".to_string(),
        prompt: "list all files".to_string(),
        temperature: 0.7,
        top_p: 0.9,
        max_tokens: 2048,
        stream: false,
        tool_definitions: None,
    };

    let json = serde_json::to_string(&req).expect("Serialize should succeed");
    let parsed: InferenceRequest = serde_json::from_str(&json).expect("Deserialize should succeed");

    assert_eq!(parsed.request_id, "test-001");
    assert_eq!(parsed.model, "neural-shell-3b-q4");
    assert_eq!(parsed.prompt, "list all files");
    assert_eq!(parsed.temperature, 0.7);
    assert_eq!(parsed.top_p, 0.9);
    assert_eq!(parsed.max_tokens, 2048);
    assert!(!parsed.stream);
}

#[test]
fn test_inference_request_from_fixture() {
    harness::setup();
    let json = fixtures::sample_inference_request();
    let req: InferenceRequest = serde_json::from_value(json).expect("Parse should succeed");

    assert_eq!(req.model, "neural-shell-3b-q4");
    assert!(req.prompt.contains("list"));
    assert_eq!(req.max_tokens, 2048);
}

#[test]
fn test_inference_request_streaming() {
    harness::setup();
    let req = InferenceRequest {
        request_id: "stream-001".to_string(),
        model: "neural-shell-3b-q4".to_string(),
        prompt: "count to 10".to_string(),
        temperature: 0.3,
        top_p: 0.95,
        max_tokens: 100,
        stream: true, // Streaming enabled
        tool_definitions: None,
    };

    assert!(req.stream);
    let json = serde_json::to_string(&req).expect("Serialize should succeed");
    assert!(json.contains("\"stream\":true"));
}

// ============================================================================
// Inference Response Tests
// ============================================================================

#[test]
fn test_inference_response_done() {
    harness::setup();
    let resp = InferenceResponse {
        request_id: "test-001".to_string(),
        done: true,
        content: "find ~/ -type f -mtime -7 | fzf".to_string(),
        token_count: 8,
        finish_reason: "stop".to_string(),
    };

    assert!(resp.done);
    assert_eq!(resp.finish_reason, "stop");
    assert!(resp.token_count > 0);
}

#[test]
fn test_inference_response_tool_call() {
    harness::setup();
    let resp = InferenceResponse {
        request_id: "test-002".to_string(),
        done: true,
        content: "".to_string(),
        token_count: 5,
        finish_reason: "tool_use".to_string(),
    };

    assert!(resp.done);
    assert_eq!(resp.finish_reason, "tool_use");
    assert!(resp.content.is_empty(), "Tool call responses have empty content initially");
}

#[test]
fn test_inference_response_error() {
    harness::setup();
    let resp = InferenceResponse {
        request_id: "test-003".to_string(),
        done: true,
        content: "# Error: model not found".to_string(),
        token_count: 0,
        finish_reason: "error".to_string(),
    };

    assert!(resp.done);
    assert!(resp.content.starts_with("# Error:"));
    assert_eq!(resp.finish_reason, "error");
}

#[test]
fn test_inference_response_roundtrip() {
    harness::setup();
    let resp = InferenceResponse {
        request_id: "roundtrip-001".to_string(),
        done: true,
        content: "ls -lah".to_string(),
        token_count: 16,
        finish_reason: "stop".to_string(),
    };

    let json = serde_json::to_string(&resp).expect("Serialize");
    let parsed: InferenceResponse = serde_json::from_str(&json).expect("Deserialize");
    assert_eq!(parsed, resp);
}

// ============================================================================
// Streaming Token Tests
// ============================================================================

#[test]
fn test_stream_token_format() {
    harness::setup();
    let token = StreamToken {
        request_id: "stream-001".to_string(),
        token_text: "find".to_string(),
        token_index: 0,
        logprob: -0.5,
        stop: false,
        finish_reason: "".to_string(),
    };

    let json = serde_json::to_string(&token).expect("Serialize");
    assert!(json.contains("\"token_text\":\"find\""));
    assert!(json.contains("\"token_index\":0"));
}

#[test]
fn test_stream_token_final() {
    harness::setup();
    let final_token = StreamToken {
        request_id: "stream-001".to_string(),
        token_text: "".to_string(), // Empty on final
        token_index: 42,
        logprob: -0.1,
        stop: true,
        finish_reason: "stop".to_string(),
    };

    assert!(final_token.stop);
    assert!(final_token.token_text.is_empty());
    assert_eq!(final_token.finish_reason, "stop");
}

#[test]
fn test_stream_sequence_order() {
    harness::setup();
    let tokens = vec![
        ("find", 0, false, ""),
        (" ", 1, false, ""),
        ("~/", 2, false, ""),
        (" -", 3, false, ""),
        ("type", 4, false, ""),
        (" f", 5, false, ""),
        ("ile", 6, true, "stop"),
    ];

    for (i, (text, idx, stop, reason)) in tokens.iter().enumerate() {
        let token = StreamToken {
            request_id: "seq-001".to_string(),
            token_text: text.to_string(),
            token_index: idx.clone(),
            logprob: -0.3,
            stop: *stop,
            finish_reason: reason.to_string(),
        };

        assert_eq!(token.token_index as usize, i);
        if *stop {
            assert!(token.token_text.is_empty());
        }
    }
}

// ============================================================================
// Tool Calling Tests
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ToolCall {
    name: String,
    arguments_json: String,
    result: Option<String>,
    is_request: bool,
}

impl ToolCall {
    fn is_result(&self) -> bool {
        self.result.is_some()
    }
}

#[test]
fn test_tool_call_request() {
    harness::setup();
    let tool_call = ToolCall {
        name: "aikd-shell-exec".to_string(),
        arguments_json: r#"{"command": "ls -la"}"#.to_string(),
        result: None,
        is_request: true,
    };

    assert!(!tool_call.is_result());
    assert!(tool_call.arguments_json.contains("ls -la"));
}

#[test]
fn test_tool_call_result() {
    harness::setup();
    let tool_call = ToolCall {
        name: "aikd-shell-exec".to_string(),
        arguments_json: r#"{"command": "ls -la"}"#.to_string(),
        result: Some("total 120\ndrwxr-xr-x ...\n".to_string()),
        is_request: false,
    };

    assert!(tool_call.is_result());
    assert!(tool_call.result.is_some());
    let result = tool_call.result.as_ref().unwrap();
    assert!(result.starts_with("total"));
}

#[test]
fn test_tool_definitions() {
    harness::setup();
    let mut tool_defs = std::collections::HashMap::new();
    tool_defs.insert(
        "aikd-shell-exec".to_string(),
        r#"{"description": "Execute a bash command", "parameters": {"type": "object", "properties": {"command": {"type": "string"}}}}"#.to_string(),
    );
    tool_defs.insert(
        "aikd-fs-read".to_string(),
        r#"{"description": "Read a file", "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}"#.to_string(),
    );

    assert_eq!(tool_defs.len(), 2);
    assert!(tool_defs.contains_key("aikd-shell-exec"));
    assert!(tool_defs.contains_key("aikd-fs-read"));

    // Parse the shell-exec schema
    let schema: serde_json::Value = serde_json::from_str(
        tool_defs.get("aikd-shell-exec").unwrap()
    ).unwrap();
    assert_eq!(schema["description"], "Execute a bash command");
}

// ============================================================================
// Temperature and Sampling Tests
// ============================================================================

#[test]
fn test_temperature_bounds() {
    harness::setup();
    let valid_temps = vec![0.0, 0.1, 0.5, 0.7, 1.0, 1.5, 2.0];

    for temp in valid_temps {
        let req = InferenceRequest {
            request_id: "temp-test".to_string(),
            model: "neural-shell-3b-q4".to_string(),
            prompt: "hello".to_string(),
            temperature: temp,
            top_p: 0.9,
            max_tokens: 10,
            stream: false,
            tool_definitions: None,
        };
        assert_eq!(req.temperature, temp);
    }
}

#[test]
fn test_top_p_bounds() {
    harness::setup();
    let valid_top_p = vec![0.0, 0.5, 0.9, 0.95, 1.0];

    for top_p in valid_top_p {
        let req = InferenceRequest {
            request_id: "topp-test".to_string(),
            model: "neural-shell-3b-q4".to_string(),
            prompt: "hello".to_string(),
            temperature: 0.7,
            top_p,
            max_tokens: 10,
            stream: false,
            tool_definitions: None,
        };
        assert_eq!(req.top_p, top_p);
    }
}

#[test]
fn test_max_tokens_unlimited() {
    harness::setup();
    // -1 means unlimited
    let req = InferenceRequest {
        request_id: "unlimited".to_string(),
        model: "neural-shell-3b-q4".to_string(),
        prompt: "explain everything".to_string(),
        temperature: 0.7,
        top_p: 0.9,
        max_tokens: -1, // Unlimited
        stream: false,
        tool_definitions: None,
    };
    assert_eq!(req.max_tokens, -1);
}

// ============================================================================
// Model Selection Tests
// ============================================================================

#[test]
fn test_valid_model_names() {
    harness::setup();
    let valid_models = vec![
        "neural-shell-3b-q4",
        "neural-shell-7b-q5",
        "default",
        "code-7b-q4",
    ];

    for model in valid_models {
        let req = InferenceRequest {
            request_id: "model-test".to_string(),
            model: model.to_string(),
            prompt: "test".to_string(),
            temperature: 0.7,
            top_p: 0.9,
            max_tokens: 10,
            stream: false,
            tool_definitions: None,
        };
        assert_eq!(req.model, model);
    }
}

#[test]
fn test_model_name_serialization() {
    harness::setup();
    let req = InferenceRequest {
        request_id: "model-serialization".to_string(),
        model: "neural-shell-3b-q4".to_string(),
        prompt: "test".to_string(),
        temperature: 0.7,
        top_p: 0.9,
        max_tokens: 10,
        stream: false,
        tool_definitions: None,
    };

    let json = serde_json::to_string(&req).expect("Serialize");
    assert!(json.contains("neural-shell-3b-q4"));
}

// ============================================================================
// Prompt Template Tests
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InferenceRequestWithTemplate {
    request_id: String,
    model: String,
    prompt_template: Option<String>,
    template_vars: Option<std::collections::HashMap<String, String>>,
    raw_prompt: Option<String>,
    temperature: f32,
    top_p: f32,
    max_tokens: i32,
    stream: bool,
}

impl InferenceRequestWithTemplate {
    fn effective_prompt(&self) -> String {
        if let Some(ref template) = self.prompt_template {
            // Simple template substitution
            let mut result = template.clone();
            if let Some(ref vars) = self.template_vars {
                for (key, value) in vars {
                    result = result.replace(&format!("{{{}}}", key), value);
                }
            }
            result
        } else {
            self.raw_prompt.clone().unwrap_or_default()
        }
    }
}

#[test]
fn test_template_substitution() {
    harness::setup();
    let mut vars = std::collections::HashMap::new();
    vars.insert("command".to_string(), "show my files".to_string());
    vars.insert("format".to_string(), "json".to_string());

    let req = InferenceRequestWithTemplate {
        request_id: "template-test".to_string(),
        model: "neural-shell-3b-q4".to_string(),
        prompt_template: Some("Translate to bash: {command}, output format: {format}".to_string()),
        template_vars: Some(vars),
        raw_prompt: None,
        temperature: 0.7,
        top_p: 0.9,
        max_tokens: 2048,
        stream: false,
    };

    let effective = req.effective_prompt();
    assert!(effective.contains("show my files"));
    assert!(effective.contains("json"));
    assert!(!effective.contains("{command}"));
    assert!(!effective.contains("{format}"));
}

#[test]
fn test_raw_prompt_fallback() {
    harness::setup();
    let req = InferenceRequestWithTemplate {
        request_id: "raw-test".to_string(),
        model: "neural-shell-3b-q4".to_string(),
        prompt_template: None,
        template_vars: None,
        raw_prompt: Some("show me my files".to_string()),
        temperature: 0.7,
        top_p: 0.9,
        max_tokens: 2048,
        stream: false,
    };

    assert_eq!(req.effective_prompt(), "show me my files");
}
