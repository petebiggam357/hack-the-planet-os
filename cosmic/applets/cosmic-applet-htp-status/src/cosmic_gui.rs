//! Pure-stdlib Wayland & COSMIC panel IPC adapter for `cosmic-applet-htp-status`.
//!
//! Enabled via `--features cosmic-gui` with zero external crate dependencies.

use std::env;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::{escape_json, format_status_pill, HtpStatusState, VERSION};

pub const APP_ID: &str = "com.htpos.CosmicAppletStatus";
pub const PANEL_IPC_PROTOCOL: &str = "htp-cosmic-panel-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandPanelEnv {
    pub runtime_dir: Option<PathBuf>,
    pub wayland_display: Option<String>,
    pub wayland_socket: Option<PathBuf>,
    pub panel_ipc_socket: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanelDispatchOutcome {
    SentToSocket { socket: PathBuf, bytes_written: usize },
    OfflineFallback { frame: String },
}

fn opt_str_json(val: Option<&str>) -> String {
    match val {
        Some(s) => format!("\"{}\"", escape_json(s)),
        None => "null".to_string(),
    }
}

pub fn discover_wayland_panel_env() -> WaylandPanelEnv {
    let runtime_dir = env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let wayland_display = env::var("WAYLAND_DISPLAY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ipc_override = env::var_os("HTP_COSMIC_PANEL_IPC")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    resolve_wayland_panel_env(
        runtime_dir.as_deref(),
        wayland_display.as_deref(),
        ipc_override.as_deref(),
    )
}

pub fn resolve_wayland_panel_env(
    runtime_dir: Option<&Path>,
    wayland_display: Option<&str>,
    ipc_override: Option<&Path>,
) -> WaylandPanelEnv {
    let display_name = wayland_display
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let wayland_socket = match (runtime_dir, display_name.as_deref()) {
        (Some(rt), Some(disp)) => Some(rt.join(disp)),
        (Some(rt), None) => Some(rt.join("wayland-0")),
        _ => None,
    };

    let panel_ipc_socket = ipc_override
        .map(PathBuf::from)
        .or_else(|| runtime_dir.map(|rt| rt.join("htp-cosmic-panel.sock")));

    WaylandPanelEnv {
        runtime_dir: runtime_dir.map(PathBuf::from),
        wayland_display: display_name,
        wayland_socket,
        panel_ipc_socket,
    }
}

pub fn format_panel_ipc_frame(state: &HtpStatusState, env_info: &WaylandPanelEnv) -> String {
    let pill = format_status_pill(state);
    let wayland_socket_str = env_info
        .wayland_socket
        .as_ref()
        .map(|p| p.display().to_string());
    let wayland_socket_present = env_info
        .wayland_socket
        .as_ref()
        .is_some_and(|p| p.exists());

    format!(
        "{{\"protocol\":\"{}\",\"app_id\":\"{}\",\"version\":\"{}\",\"surface\":\"cosmic-panel-applet\",\"pill\":\"{}\",\"wayland_display\":{},\"wayland_socket\":{},\"wayland_socket_present\":{},\"engagement\":{},\"scope_mode\":\"{}\",\"air_gap\":{},\"ram_used_mb\":{},\"ram_total_mb\":{},\"vram_used_mb\":{},\"vram_total_mb\":{},\"gpu_backend\":\"{}\"}}",
        PANEL_IPC_PROTOCOL,
        APP_ID,
        escape_json(VERSION),
        escape_json(&pill),
        opt_str_json(env_info.wayland_display.as_deref()),
        opt_str_json(wayland_socket_str.as_deref()),
        wayland_socket_present,
        opt_str_json(state.engagement.as_deref()),
        escape_json(&state.scope_mode),
        state.air_gap,
        state.ram_used_mb,
        state.ram_total_mb,
        state.vram_used_mb,
        state.vram_total_mb,
        escape_json(&state.gpu_backend),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusPopoverModel {
    pub pill: String,
    pub engagement: String,
    pub scope_mode: String,
    pub air_gap: bool,
    pub ram_percent: u64,
    pub vram_percent: u64,
    pub gpu_backend: String,
    pub quick_actions: Vec<(&'static str, &'static str)>,
}

fn percent_used(used: u64, total: u64) -> u64 {
    if total == 0 {
        0
    } else {
        (used.saturating_mul(100)) / total
    }
}

pub fn build_popover_model(state: &HtpStatusState) -> StatusPopoverModel {
    StatusPopoverModel {
        pill: format_status_pill(state),
        engagement: state
            .engagement
            .clone()
            .unwrap_or_else(|| "none".to_string()),
        scope_mode: state.scope_mode.clone(),
        air_gap: state.air_gap,
        ram_percent: percent_used(state.ram_used_mb, state.ram_total_mb),
        vram_percent: percent_used(u64::from(state.vram_used_mb), u64::from(state.vram_total_mb)),
        gpu_backend: state.gpu_backend.clone(),
        quick_actions: vec![
            ("Doctor Health Check", "htp doctor"),
            ("Engagement Status", "htp-eng status"),
            ("Verify Audit Chain", "htp-eng verify-audit"),
        ],
    }
}

pub fn format_popover_json(model: &StatusPopoverModel) -> String {
    let actions_json: Vec<String> = model
        .quick_actions
        .iter()
        .map(|(label, cmd)| {
            format!(
                "{{\"label\":\"{}\",\"command\":\"{}\"}}",
                escape_json(label),
                escape_json(cmd)
            )
        })
        .collect();
    format!(
        "{{\"app_id\":\"{}\",\"surface\":\"cosmic-applet-popover\",\"pill\":\"{}\",\"engagement\":\"{}\",\"scope_mode\":\"{}\",\"air_gap\":{},\"ram_percent\":{},\"vram_percent\":{},\"gpu_backend\":\"{}\",\"quick_actions\":[{}]}}",
        APP_ID,
        escape_json(&model.pill),
        escape_json(&model.engagement),
        escape_json(&model.scope_mode),
        model.air_gap,
        model.ram_percent,
        model.vram_percent,
        escape_json(&model.gpu_backend),
        actions_json.join(","),
    )
}

pub fn dispatch_panel_ipc(
    state: &HtpStatusState,
    env_info: &WaylandPanelEnv,
) -> PanelDispatchOutcome {
    let frame = format_panel_ipc_frame(state, env_info);
    if let Some(sock_path) = env_info.panel_ipc_socket.as_ref() {
        if let Ok(mut stream) = UnixStream::connect(sock_path) {
            let line = format!("{frame}\n");
            if stream.write_all(line.as_bytes()).is_ok() {
                let _ = stream.flush();
                return PanelDispatchOutcome::SentToSocket {
                    socket: sock_path.clone(),
                    bytes_written: line.len(),
                };
            }
        }
    }
    PanelDispatchOutcome::OfflineFallback { frame }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixListener;
    use std::process;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = env::temp_dir().join(format!(
                "htp-status-gui-{label}-{}-{nanos}",
                process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_resolve_wayland_panel_env_for_status_applet() {
        let rt = Path::new("/run/user/1000");
        let env_info = resolve_wayland_panel_env(Some(rt), Some("wayland-0"), None);
        assert_eq!(
            env_info.wayland_socket,
            Some(PathBuf::from("/run/user/1000/wayland-0"))
        );
        assert_eq!(
            env_info.panel_ipc_socket,
            Some(PathBuf::from("/run/user/1000/htp-cosmic-panel.sock"))
        );
    }

    #[test]
    fn test_status_panel_ipc_offline_and_socket_roundtrip() {
        let tmp = TempDirGuard::new("ipc");
        let state = HtpStatusState {
            engagement: Some("acme-lab".to_string()),
            scope_mode: "lab".to_string(),
            air_gap: true,
            ram_used_mb: 4096,
            ram_total_mb: 16384,
            vram_used_mb: 2048,
            vram_total_mb: 8192,
            gpu_backend: "nvidia-smi".to_string(),
            ..HtpStatusState::default()
        };

        let missing_env = resolve_wayland_panel_env(
            Some(&tmp.path),
            Some("wayland-0"),
            Some(&tmp.path.join("missing.sock")),
        );
        match dispatch_panel_ipc(&state, &missing_env) {
            PanelDispatchOutcome::OfflineFallback { frame } => {
                assert!(frame.contains("\"app_id\":\"com.htpos.CosmicAppletStatus\""));
                assert!(frame.contains("\"pill\":\"[acme-lab (lab) | AIRGAP | VRAM 2048/8192MB]\""));
                assert!(frame.contains("\"air_gap\":true"));
            }
            other => panic!("expected OfflineFallback, got {other:?}"),
        }

        let sock_path = tmp.path.join("status-panel.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).expect("read ipc line");
            line
        });

        let live_env =
            resolve_wayland_panel_env(Some(&tmp.path), Some("wayland-0"), Some(&sock_path));
        match dispatch_panel_ipc(&state, &live_env) {
            PanelDispatchOutcome::SentToSocket {
                socket,
                bytes_written,
            } => {
                assert_eq!(socket, sock_path);
                assert!(bytes_written > 0);
            }
            other => panic!("expected SentToSocket, got {other:?}"),
        }

        let received = server.join().expect("server thread");
        assert!(received.contains("\"protocol\":\"htp-cosmic-panel-v1\""));
        assert!(received.contains("\"gpu_backend\":\"nvidia-smi\""));
    }

    #[test]
    fn test_status_popover_model_formats_telemetry_and_quick_actions() {
        let state = HtpStatusState {
            engagement: Some("purple-audit".to_string()),
            scope_mode: "client".to_string(),
            air_gap: true,
            ram_used_mb: 8192,
            ram_total_mb: 32768,
            vram_used_mb: 4096,
            vram_total_mb: 16384,
            gpu_backend: "nvidia-smi".to_string(),
            ..HtpStatusState::default()
        };
        let model = build_popover_model(&state);
        assert_eq!(model.ram_percent, 25);
        assert_eq!(model.vram_percent, 25);

        let popover = format_popover_json(&model);
        assert!(popover.contains("\"surface\":\"cosmic-applet-popover\""));
        assert!(popover.contains("\"engagement\":\"purple-audit\""));
        assert!(popover.contains("\"scope_mode\":\"client\""));
        assert!(popover.contains("htp-eng verify-audit"));
    }
}
