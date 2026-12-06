//! Pure-stdlib Wayland & COSMIC panel IPC adapter for `cosmic-applet-htp-net`.
//!
//! Enabled via `--features cosmic-gui` with zero external crate dependencies.

use std::env;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::{
    build_htp_anon_command, escape_json, format_command_line, format_panel_badge, opt_str_json,
    AnonAction, NetOpsecState, VERSION,
};

pub const APP_ID: &str = "com.htpos.CosmicAppletNet";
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

pub fn format_panel_ipc_frame(
    state: &NetOpsecState,
    env_info: &WaylandPanelEnv,
    iface_override: Option<&str>,
    execute: bool,
) -> String {
    let badge = format_panel_badge(state);
    let target_iface = iface_override
        .map(str::to_string)
        .or_else(|| state.primary_iface.clone())
        .unwrap_or_else(|| "wlan0".to_string());

    let wayland_socket_str = env_info
        .wayland_socket
        .as_ref()
        .map(|p| p.display().to_string());
    let wayland_socket_present = env_info
        .wayland_socket
        .as_ref()
        .is_some_and(|p| p.exists());

    let cmd_ks_on = format_command_line(&build_htp_anon_command(
        AnonAction::KillswitchOn,
        None,
        execute,
        None,
    ));
    let cmd_tor = format_command_line(&build_htp_anon_command(
        AnonAction::TorRoute,
        None,
        execute,
        None,
    ));
    let cmd_mac = format_command_line(&build_htp_anon_command(
        AnonAction::MacSpoof,
        Some(&target_iface),
        execute,
        None,
    ));

    format!(
        "{{\"protocol\":\"{}\",\"app_id\":\"{}\",\"version\":\"{}\",\"surface\":\"cosmic-panel-applet\",\"badge\":\"{}\",\"wayland_display\":{},\"wayland_socket\":{},\"wayland_socket_present\":{},\"vpn_active\":{},\"tor_routing\":{},\"killswitch_enabled\":{},\"mac_spoofed\":{},\"primary_iface\":{},\"actions\":{{\"killswitch_on\":\"{}\",\"tor_route\":\"{}\",\"mac_spoof\":\"{}\"}}}}",
        PANEL_IPC_PROTOCOL,
        APP_ID,
        escape_json(VERSION),
        escape_json(&badge),
        opt_str_json(env_info.wayland_display.as_deref()),
        opt_str_json(wayland_socket_str.as_deref()),
        wayland_socket_present,
        state.vpn_active,
        state.tor_routing,
        state.killswitch_enabled,
        state.mac_spoofed,
        opt_str_json(state.primary_iface.as_deref()),
        escape_json(&cmd_ks_on),
        escape_json(&cmd_tor),
        escape_json(&cmd_mac),
    )
}

pub fn dispatch_panel_ipc(
    state: &NetOpsecState,
    env_info: &WaylandPanelEnv,
    iface_override: Option<&str>,
    execute: bool,
) -> PanelDispatchOutcome {
    let frame = format_panel_ipc_frame(state, env_info, iface_override, execute);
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
                "htp-net-gui-{label}-{}-{nanos}",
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
    fn test_resolve_wayland_panel_env_defaults_and_overrides() {
        let rt = Path::new("/run/user/1000");
        let env_info = resolve_wayland_panel_env(Some(rt), Some("wayland-1"), None);
        assert_eq!(
            env_info.wayland_socket,
            Some(PathBuf::from("/run/user/1000/wayland-1"))
        );
        assert_eq!(
            env_info.panel_ipc_socket,
            Some(PathBuf::from("/run/user/1000/htp-cosmic-panel.sock"))
        );

        let custom_ipc = Path::new("/tmp/custom-panel.sock");
        let overridden = resolve_wayland_panel_env(Some(rt), None, Some(custom_ipc));
        assert_eq!(
            overridden.wayland_socket,
            Some(PathBuf::from("/run/user/1000/wayland-0"))
        );
        assert_eq!(overridden.panel_ipc_socket, Some(custom_ipc.to_path_buf()));
    }

    #[test]
    fn test_dispatch_panel_ipc_offline_fallback_and_socket_roundtrip() {
        let tmp = TempDirGuard::new("ipc");
        let state = NetOpsecState {
            vpn_active: true,
            killswitch_enabled: true,
            primary_iface: Some("wlan0".to_string()),
            ..NetOpsecState::default()
        };

        let missing_env = resolve_wayland_panel_env(
            Some(&tmp.path),
            Some("wayland-0"),
            Some(&tmp.path.join("nonexistent.sock")),
        );
        let offline = dispatch_panel_ipc(&state, &missing_env, None, false);
        match offline {
            PanelDispatchOutcome::OfflineFallback { frame } => {
                assert!(frame.contains("\"app_id\":\"com.htpos.CosmicAppletNet\""));
                assert!(frame.contains("\"badge\":\"[WG | KS:ON | MAC:HW]\""));
                assert!(frame.contains("\"wayland_display\":\"wayland-0\""));
            }
            other => panic!("expected OfflineFallback, got {other:?}"),
        }

        let sock_path = tmp.path.join("panel.sock");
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
        let sent = dispatch_panel_ipc(&state, &live_env, None, true);
        match sent {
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
        assert!(received.contains("--execute"));
    }
}
