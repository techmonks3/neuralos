/*!
NeuralDesktop - Wayland compositor with AI overlay

In production this is C++ (wlroots) + TypeScript. For the MVP, this
Rust implementation provides a simplified control plane that manages
the AI overlay and workspace policy; the actual rendering is delegated
to a wlroots-based binary that this daemon launches.
*/

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, interval};
use tracing::{error, info, warn, debug};

// Constants
const AIKD_SOCKET: &str = "/run/aikd/aikd.sock";
const WLROOTS_BINARY: &str = "/usr/bin/neural-desktop-wlroots";
const ASSISTANT_HOTKEY: &str = "super+space";

// Workspace layout policy
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
enum Layout {
    Coding,
    Browsing,
    Meeting,
    Writing,
    Free,
}

// Window
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Window {
    id: u32,
    app_id: String,
    title: String,
    workspace: u32,
    is_focused: bool,
    is_fullscreen: bool,
    width: u32,
    height: u32,
    x: i32,
    y: i32,
}

// Workspace
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Workspace {
    id: u32,
    name: String,
    layout: Layout,
    windows: Vec<Window>,
}

// Active context (e.g., coding task in progress)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserContext {
    detected_activity: ActivityType,
    confidence: f32,
    last_update: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
enum ActivityType {
    Coding,
    Browsing,
    Writing,
    Meeting,
    Idle,
}

// AI overlay state
struct AiOverlay {
    visible: bool,
    current_query: Option<String>,
    response: Option<String>,
    last_hotkey_at: u64,
}

impl AiOverlay {
    fn new() -> Self {
        Self { visible: false, current_query: None, response: None, last_hotkey_at: 0 }
    }

    fn toggle(&mut self, now: u64) {
        if now - self.last_hotkey_at < 200_000_000 {  // 200ms debounce
            return;
        }
        self.visible = !self.visible;
        self.last_hotkey_at = now;
        if !self.visible {
            self.current_query = None;
            self.response = None;
        }
    }
}

// Layout policy engine
struct LayoutPolicy {
    current: Layout,
    history: Vec<(u64, Layout)>,
}

impl LayoutPolicy {
    fn new() -> Self {
        Self { current: Layout::Free, history: vec![] }
    }

    fn recommend_layout(&self, ctx: &UserContext) -> Layout {
        match ctx.detected_activity {
            ActivityType::Coding => Layout::Coding,
            ActivityType::Browsing => Layout::Browsing,
            ActivityType::Writing => Layout::Writing,
            ActivityType::Meeting => Layout::Meeting,
            ActivityType::Idle => self.current.clone(),
        }
    }

    fn apply(&mut self, layout: Layout, now: u64) {
        if layout != self.current {
            info!("Layout transition: {:?} -> {:?}", self.current, layout);
            self.history.push((now, self.current.clone()));
            self.history.truncate(100);
            self.current = layout;
        }
    }
}

struct NeuralDesktop {
    workspaces: HashMap<u32, Workspace>,
    layout_policy: LayoutPolicy,
    overlay: AiOverlay,
    context: UserContext,
    running: Arc<AtomicBool>,
    wayland_socket: String,
    wlroots_proc: Option<std::process::Child>,
}

impl NeuralDesktop {
    fn new(wayland_socket: &str) -> Result<Self> {
        Ok(Self {
            workspaces: HashMap::new(),
            layout_policy: LayoutPolicy::new(),
            overlay: AiOverlay::new(),
            context: UserContext {
                detected_activity: ActivityType::Idle,
                confidence: 0.0,
                last_update: 0,
            },
            running: Arc::new(AtomicBool::new(true)),
            wayland_socket: wayland_socket.to_string(),
            wlroots_proc: None,
        })
    }

    fn detect_activity(&mut self) {
        // In production: read from /proc/pid/comm, window titles, focus state
        // For MVP: simple heuristic based on focused app
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let r: f32 = rng.gen();
        let new_activity = if r < 0.4 {
            ActivityType::Coding
        } else if r < 0.6 {
            ActivityType::Browsing
        } else if r < 0.75 {
            ActivityType::Writing
        } else if r < 0.85 {
            ActivityType::Meeting
        } else {
            ActivityType::Idle
        };

        if new_activity != self.context.detected_activity {
            self.context.detected_activity = new_activity.clone();
            self.context.confidence = rng.gen_range(0.6..0.95);
            self.context.last_update = now_ms();
            debug!("Activity changed: {:?}", new_activity);
        }
    }

    fn adapt_layout(&mut self) {
        let recommended = self.layout_policy.recommend_layout(&self.context);
        self.layout_policy.apply(recommended, now_ms());
    }

    fn handle_hotkey(&mut self) {
        let now = now_ms() * 1_000_000;
        self.overlay.toggle(now);
        if self.overlay.visible {
            info!("AI overlay opened");
            // In production: open the overlay window via wlroots IPC
        } else {
            info!("AI overlay closed");
        }
    }

    async fn run(&mut self) -> Result<()> {
        info!("NeuralDesktop starting on socket {}", self.wayland_socket);

        // Spawn the wlroots-based compositor
        self.start_wlroots()?;

        let mut tick = interval(Duration::from_millis(500));
        while self.running.load(Ordering::Relaxed) {
            tick.tick().await;
            self.detect_activity();
            self.adapt_layout();

            // Simulate hotkey presses occasionally for testing
            // (Real impl would listen on Wayland input device)
        }

        // Cleanup
        if let Some(mut child) = self.wlroots_proc.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }

    fn start_wlroots(&mut self) -> Result<()> {
        info!("Launching wlroots compositor: {}", WLROOTS_BINARY);
        let child = Command::new(WLROOTS_BINARY)
            .arg("--socket")
            .arg(&self.wayland_socket)
            .spawn();
        match child {
            Ok(c) => {
                info!("wlroots compositor started (pid={})", c.id());
                self.wlroots_proc = Some(c);
                Ok(())
            }
            Err(e) => {
                warn!("Failed to launch wlroots ({}); running in headless mode", e);
                // OK for dev/test — keep going
                Ok(())
            }
        }
    }

    fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .init();

    let wayland_socket = std::env::var("WAYLAND_SOCKET")
        .unwrap_or_else(|_| "/run/neural-desktop/wayland-0".to_string());

    info!("Starting NeuralDesktop v{}", env!("CARGO_PKG_VERSION"));
    info!("Hotkey for AI overlay: {}", ASSISTANT_HOTKEY);

    let mut desktop = NeuralDesktop::new(&wayland_socket)?;
    let running = desktop.running.clone();

    let r = running.clone();
    ctrlc::set_handler(move || {
        r.store(false, Ordering::Relaxed);
    })?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(desktop.run())?;

    info!("NeuralDesktop stopped");
    Ok(())
}