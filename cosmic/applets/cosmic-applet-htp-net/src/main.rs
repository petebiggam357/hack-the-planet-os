//! cosmic-applet-htp-net (v0.0.1-alpha)
//!
//! COSMIC panel applet & Linux host telemetry reader for Hack the Planet OS OpSec networking:
//! - Inspects `/sys/class/net` (or `--sysfs <dir>`) for active `wg*`/`tun*` interfaces and MAC state
//! - Detects local Tor SOCKS listener (`127.0.0.1:9050`) from `/proc/net/tcp` when readable
//! - Formats COSMIC panel badges (`--panel`) and structured telemetry (`--json`)
//! - Builds `htp-anon.sh` toggle commands (`killswitch-on`, `killswitch-off`, `tor-route`, `mac-spoof`)

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

#[cfg(feature = "cosmic-gui")]
pub mod cosmic_gui;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_SYSFS_NET: &str = "/sys/class/net";
const DEFAULT_PROC_NET_TCP: &str = "/proc/net/tcp";
const DEFAULT_HTP_ANON_SCRIPT: &str = "cosmic/opsec/htp-anon.sh";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    pub operstate: String,
    pub mac: Option<String>,
    pub is_vpn: bool,
    pub is_mac_spoofed: bool,
    pub addr_assign_type: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetOpsecState {
    pub vpn_active: bool,
    pub tor_routing: bool,
    pub killswitch_enabled: bool,
    pub mac_spoofed: bool,
    pub vpn_interfaces: Vec<String>,
    pub primary_iface: Option<String>,
    pub primary_mac: Option<String>,
    pub interfaces: Vec<NetInterface>,
    pub sysfs_path: String,
}

impl Default for NetOpsecState {
    fn default() -> Self {
        Self {
            vpn_active: false,
            tor_routing: false,
            killswitch_enabled: false,
            mac_spoofed: false,
            vpn_interfaces: Vec::new(),
            primary_iface: None,
            primary_mac: None,
            interfaces: Vec::new(),
            sysfs_path: DEFAULT_SYSFS_NET.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnonAction {
    Status,
    KillswitchOn,
    KillswitchOff,
    TorRoute,
    MacSpoof,
}

impl AnonAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            AnonAction::Status => "status",
            AnonAction::KillswitchOn => "killswitch-on",
            AnonAction::KillswitchOff => "killswitch-off",
            AnonAction::TorRoute => "tor-route",
            AnonAction::MacSpoof => "mac-spoof",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "status" => Ok(AnonAction::Status),
            "killswitch-on" => Ok(AnonAction::KillswitchOn),
            "killswitch-off" => Ok(AnonAction::KillswitchOff),
            "tor-route" => Ok(AnonAction::TorRoute),
            "mac-spoof" => Ok(AnonAction::MacSpoof),
            other => Err(format!("Unsupported htp-anon action: {other}")),
        }
    }
}

pub fn is_vpn_interface(name: &str) -> bool {
    name.starts_with("wg") || name.starts_with("tun")
}

pub fn is_virtual_bridge_interface(name: &str) -> bool {
    name.starts_with("docker")
        || name.starts_with("veth")
        || name.starts_with("virbr")
        || name.starts_with("br-")
}

/// Checks whether a colon-separated MAC address has the locally administered unicast bit set.
pub fn is_locally_administered_mac(mac: &str) -> bool {
    let trimmed = mac.trim();
    if trimmed.is_empty() || trimmed == "00:00:00:00:00:00" {
        return false;
    }
    let Some(first_octet_hex) = trimmed.split(':').next() else {
        return false;
    };
    if first_octet_hex.len() != 2 {
        return false;
    }
    match u8::from_str_radix(first_octet_hex, 16) {
        // Bit 1 (0x02) = locally administered, Bit 0 (0x01) = multicast (must be 0 for unicast)
        Ok(octet) => (octet & 0x02) != 0 && (octet & 0x01) == 0,
        Err(_) => false,
    }
}

pub fn detect_mac_spoofed(mac: Option<&str>, assign_type: Option<u8>) -> bool {
    match assign_type {
        // Linux sysfs addr_assign_type: 0=permanent, 1=random, 2=stolen, 3=set via dev_set_mac_address
        Some(1) | Some(3) => true,
        Some(0) | Some(2) => false,
        _ => mac.map(is_locally_administered_mac).unwrap_or(false),
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Inspects a sysfs net directory (e.g. `/sys/class/net`) for VPN interfaces and MAC state.
pub fn inspect_sysfs_net(sysfs_dir: &Path) -> NetOpsecState {
    inspect_sysfs_with_proc(sysfs_dir, Some(Path::new(DEFAULT_PROC_NET_TCP)))
}

pub fn inspect_sysfs_with_proc(sysfs_dir: &Path, proc_net_tcp: Option<&Path>) -> NetOpsecState {
    let mut state = NetOpsecState {
        sysfs_path: sysfs_dir.display().to_string(),
        ..NetOpsecState::default()
    };

    let Ok(entries) = fs::read_dir(sysfs_dir) else {
        return state;
    };

    let mut names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                entry.file_name().into_string().ok()
            } else {
                None
            }
        })
        .filter(|name| name != "lo")
        .collect();
    names.sort();

    for name in names {
        let iface_dir = sysfs_dir.join(&name);
        let operstate = read_trimmed(&iface_dir.join("operstate"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "unknown".to_string());
        let mac = read_trimmed(&iface_dir.join("address"))
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| s != "00:00:00:00:00:00");
        let addr_assign_type = read_trimmed(&iface_dir.join("addr_assign_type"))
            .and_then(|s| s.parse::<u8>().ok());

        let is_vpn = is_vpn_interface(&name);
        let is_mac_spoofed = if is_vpn {
            false
        } else {
            detect_mac_spoofed(mac.as_deref(), addr_assign_type)
        };

        // WireGuard interfaces typically report `unknown` when up, while tun may report `up` or `unknown`.
        if is_vpn && (operstate == "up" || operstate == "unknown") {
            state.vpn_interfaces.push(name.clone());
        }

        state.interfaces.push(NetInterface {
            name,
            operstate,
            mac,
            is_vpn,
            is_mac_spoofed,
            addr_assign_type,
        });
    }

    state.vpn_active = !state.vpn_interfaces.is_empty();

    // Select primary physical/non-VPN interface: prefer `up` non-virtual NICs, then any `up` non-VPN,
    // then any non-VPN with MAC, then first non-VPN.
    let primary = state
        .interfaces
        .iter()
        .find(|i| !i.is_vpn && !is_virtual_bridge_interface(&i.name) && i.operstate == "up")
        .or_else(|| {
            state
                .interfaces
                .iter()
                .find(|i| !i.is_vpn && !is_virtual_bridge_interface(&i.name) && i.mac.is_some())
        })
        .or_else(|| state.interfaces.iter().find(|i| !i.is_vpn && i.operstate == "up"))
        .or_else(|| state.interfaces.iter().find(|i| !i.is_vpn && i.mac.is_some()))
        .or_else(|| state.interfaces.iter().find(|i| !i.is_vpn));

    if let Some(iface) = primary {
        state.primary_iface = Some(iface.name.clone());
        state.primary_mac = iface.mac.clone();
        state.mac_spoofed = iface.is_mac_spoofed;
    }

    if let Some(tcp_path) = proc_net_tcp {
        if let Ok(content) = fs::read_to_string(tcp_path) {
            state.tor_routing = detect_tor_from_proc_tcp(&content);
        }
    }

    state
}

/// Detects an active local Tor SOCKS listener (`127.0.0.1:9050` -> `0100007F:235A`, state `0A`) in `/proc/net/tcp`.
pub fn detect_tor_from_proc_tcp(content: &str) -> bool {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let local_addr = cols[1];
            let st = cols[3];
            if local_addr.eq_ignore_ascii_case("0100007F:235A") && st == "0A" {
                return true;
            }
        }
    }
    false
}

/// Builds the exact `htp-anon.sh` command vector for toggling OpSec controls.
pub fn build_htp_anon_command(
    action: AnonAction,
    iface: Option<&str>,
    execute: bool,
    script_path: Option<&str>,
) -> Vec<String> {
    let script = script_path.unwrap_or(DEFAULT_HTP_ANON_SCRIPT);
    let mut cmd = vec![script.to_string(), action.as_str().to_string()];

    if action == AnonAction::MacSpoof {
        if let Some(name) = iface.filter(|s| !s.trim().is_empty()) {
            cmd.push("--iface".to_string());
            cmd.push(name.trim().to_string());
        }
    }

    if execute {
        cmd.push("--execute".to_string());
    } else {
        cmd.push("--dry-run".to_string());
    }
    cmd
}

pub fn format_command_line(args: &[String]) -> String {
    args.join(" ")
}

pub fn format_panel_badge(state: &NetOpsecState) -> String {
    let ks = if state.killswitch_enabled {
        "KS:ON"
    } else {
        "KS:OFF"
    };
    let route = if state.vpn_active {
        "WG"
    } else if state.tor_routing {
        "TOR"
    } else {
        "DIRECT"
    };
    let mac = if state.mac_spoofed {
        "MAC:RAND"
    } else {
        "MAC:HW"
    };
    format!("[{route} | {ks} | {mac}]")
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn opt_str_json(val: Option<&str>) -> String {
    match val {
        Some(s) => format!("\"{}\"", escape_json(s)),
        None => "null".to_string(),
    }
}

pub fn format_json(state: &NetOpsecState, iface_override: Option<&str>, execute: bool) -> String {
    let target_iface = iface_override
        .map(str::to_string)
        .or_else(|| state.primary_iface.clone())
        .unwrap_or_else(|| "wlan0".to_string());

    let vpn_ifaces_json = state
        .vpn_interfaces
        .iter()
        .map(|s| format!("\"{}\"", escape_json(s)))
        .collect::<Vec<_>>()
        .join(", ");

    let ifaces_json = state
        .interfaces
        .iter()
        .map(|i| {
            let assign = match i.addr_assign_type {
                Some(v) => v.to_string(),
                None => "null".to_string(),
            };
            format!(
                "{{\"name\": \"{}\", \"operstate\": \"{}\", \"mac\": {}, \"is_vpn\": {}, \"is_mac_spoofed\": {}, \"addr_assign_type\": {}}}",
                escape_json(&i.name),
                escape_json(&i.operstate),
                opt_str_json(i.mac.as_deref()),
                i.is_vpn,
                i.is_mac_spoofed,
                assign,
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    let cmd_ks_on = format_command_line(&build_htp_anon_command(
        AnonAction::KillswitchOn,
        None,
        execute,
        None,
    ));
    let cmd_ks_off = format_command_line(&build_htp_anon_command(
        AnonAction::KillswitchOff,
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
        "{{\n  \"applet\": \"cosmic-applet-htp-net\",\n  \"version\": \"{}\",\n  \"badge\": \"{}\",\n  \"sysfs_path\": \"{}\",\n  \"vpn_active\": {},\n  \"tor_routing\": {},\n  \"killswitch_enabled\": {},\n  \"mac_spoofed\": {},\n  \"vpn_interfaces\": [{}],\n  \"primary_iface\": {},\n  \"primary_mac\": {},\n  \"interfaces\": [{}],\n  \"toggle_commands\": {{\n    \"killswitch_on\": \"{}\",\n    \"killswitch_off\": \"{}\",\n    \"tor_route\": \"{}\",\n    \"mac_spoof\": \"{}\"\n  }}\n}}",
        escape_json(VERSION),
        escape_json(&format_panel_badge(state)),
        escape_json(&state.sysfs_path),
        state.vpn_active,
        state.tor_routing,
        state.killswitch_enabled,
        state.mac_spoofed,
        vpn_ifaces_json,
        opt_str_json(state.primary_iface.as_deref()),
        opt_str_json(state.primary_mac.as_deref()),
        ifaces_json,
        escape_json(&cmd_ks_on),
        escape_json(&cmd_ks_off),
        escape_json(&cmd_tor),
        escape_json(&cmd_mac),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliConfig {
    sysfs_dir: PathBuf,
    panel: bool,
    json: bool,
    #[cfg(feature = "cosmic-gui")]
    gui: bool,
    iface: Option<String>,
    action: Option<AnonAction>,
    execute: bool,
    show_help: bool,
    show_version: bool,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            sysfs_dir: PathBuf::from(DEFAULT_SYSFS_NET),
            panel: false,
            json: false,
            #[cfg(feature = "cosmic-gui")]
            gui: false,
            iface: None,
            action: None,
            execute: false,
            show_help: false,
            show_version: false,
        }
    }
}

fn parse_cli_args<I>(args: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = String>,
{
    let mut cfg = CliConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--sysfs" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing directory path after --sysfs".to_string())?;
                cfg.sysfs_dir = PathBuf::from(val);
            }
            "--iface" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing interface name after --iface".to_string())?;
                cfg.iface = Some(val);
            }
            "--cmd" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing action after --cmd".to_string())?;
                cfg.action = Some(AnonAction::parse(&val)?);
            }
            "--panel" => cfg.panel = true,
            "--json" => cfg.json = true,
            #[cfg(feature = "cosmic-gui")]
            "--gui" => cfg.gui = true,
            "--execute" => cfg.execute = true,
            "-h" | "--help" => cfg.show_help = true,
            "-V" | "--version" => cfg.show_version = true,
            other => return Err(format!("Unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

fn print_help() {
    println!(
        "cosmic-applet-htp-net v{VERSION} — Hack the Planet OS OpSec Network Applet\n\n\
         Usage:\n  \
           cosmic-applet-htp-net [--sysfs DIR] [--iface IFACE] [--panel | --json] [--cmd ACTION] [--execute]\n\n\
         Options:\n  \
           --sysfs DIR      Read network telemetry from DIR instead of /sys/class/net\n  \
           --iface IFACE    Target interface for htp-anon.sh mac-spoof command generation\n  \
           --panel          Emit compact COSMIC panel badge\n  \
           --json           Emit JSON telemetry and htp-anon.sh toggle commands\n  \
           --cmd ACTION     Emit htp-anon.sh command (status|killswitch-on|killswitch-off|tor-route|mac-spoof)\n  \
           --execute        Include --execute flag in generated htp-anon.sh commands (default: --dry-run)\n  \
           -h, --help       Show this help message\n  \
           -V, --version    Show version"
    );
}

fn main() {
    let cfg = match parse_cli_args(env::args().skip(1)) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(2);
        }
    };

    if cfg.show_help {
        print_help();
        return;
    }
    if cfg.show_version {
        println!("cosmic-applet-htp-net {VERSION}");
        return;
    }

    let state = inspect_sysfs_net(&cfg.sysfs_dir);

    if let Some(action) = cfg.action {
        let iface = cfg
            .iface
            .as_deref()
            .or(state.primary_iface.as_deref())
            .or(Some("wlan0"));
        let cmd = build_htp_anon_command(action, iface, cfg.execute, None);
        println!("{}", format_command_line(&cmd));
        return;
    }

    #[cfg(feature = "cosmic-gui")]
    if cfg.gui {
        let env_info = cosmic_gui::discover_wayland_panel_env();
        match cosmic_gui::dispatch_panel_ipc(&state, &env_info, cfg.iface.as_deref(), cfg.execute) {
            cosmic_gui::PanelDispatchOutcome::SentToSocket { socket, .. } => {
                println!(
                    "Dispatched COSMIC panel IPC frame to {}",
                    socket.display()
                );
            }
            cosmic_gui::PanelDispatchOutcome::OfflineFallback { frame } => {
                println!("{frame}");
            }
        }
        return;
    }

    if cfg.json {
        println!("{}", format_json(&state, cfg.iface.as_deref(), cfg.execute));
    } else if cfg.panel {
        println!("{}", format_panel_badge(&state));
    } else {
        println!(
            "cosmic-applet-htp-net v{} {}",
            VERSION,
            format_panel_badge(&state)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                "htp-net-test-{label}-{}-{nanos}",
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

    fn write_iface(
        sysfs: &Path,
        name: &str,
        operstate: &str,
        mac: Option<&str>,
        assign_type: Option<&str>,
    ) {
        let dir = sysfs.join(name);
        fs::create_dir_all(&dir).expect("iface dir");
        fs::write(dir.join("operstate"), format!("{operstate}\n")).expect("operstate");
        if let Some(addr) = mac {
            fs::write(dir.join("address"), format!("{addr}\n")).expect("address");
        }
        if let Some(at) = assign_type {
            fs::write(dir.join("addr_assign_type"), format!("{at}\n")).expect("assign_type");
        }
    }

    #[test]
    fn test_badge_formatting() {
        let mut s = NetOpsecState::default();
        assert_eq!(format_panel_badge(&s), "[DIRECT | KS:OFF | MAC:HW]");
        s.tor_routing = true;
        assert_eq!(format_panel_badge(&s), "[TOR | KS:OFF | MAC:HW]");
        s.vpn_active = true;
        s.killswitch_enabled = true;
        s.mac_spoofed = true;
        assert_eq!(format_panel_badge(&s), "[WG | KS:ON | MAC:RAND]");
    }

    #[test]
    fn test_inspect_sysfs_detects_wg_and_tun_and_hardware_mac() {
        let tmp = TempDirGuard::new("wg-hw");
        write_iface(&tmp.path, "lo", "unknown", Some("00:00:00:00:00:00"), None);
        write_iface(
            &tmp.path,
            "wlan0",
            "up",
            Some("dc:a6:32:10:20:30"),
            Some("0"),
        );
        write_iface(&tmp.path, "wg0", "unknown", None, None);
        write_iface(&tmp.path, "tun1", "down", None, None);

        let state = inspect_sysfs_with_proc(&tmp.path, None);
        assert!(state.vpn_active);
        assert_eq!(state.vpn_interfaces, vec!["wg0".to_string()]);
        assert_eq!(state.primary_iface.as_deref(), Some("wlan0"));
        assert_eq!(state.primary_mac.as_deref(), Some("dc:a6:32:10:20:30"));
        assert!(!state.mac_spoofed);
        assert_eq!(format_panel_badge(&state), "[WG | KS:OFF | MAC:HW]");
    }

    #[test]
    fn test_inspect_sysfs_detects_tun_up_and_spoofed_mac() {
        let tmp = TempDirGuard::new("tun-spoof");
        write_iface(
            &tmp.path,
            "eth0",
            "up",
            Some("02:42:ac:11:00:02"),
            Some("3"),
        );
        write_iface(&tmp.path, "tun0", "up", None, None);

        let state = inspect_sysfs_with_proc(&tmp.path, None);
        assert!(state.vpn_active);
        assert_eq!(state.vpn_interfaces, vec!["tun0".to_string()]);
        assert!(state.mac_spoofed);
        assert_eq!(format_panel_badge(&state), "[WG | KS:OFF | MAC:RAND]");
    }

    #[test]
    fn test_inspect_sysfs_locally_administered_mac_without_assign_type() {
        let tmp = TempDirGuard::new("laa-mac");
        write_iface(&tmp.path, "enp3s0", "up", Some("06:11:22:33:44:55"), None);

        let state = inspect_sysfs_with_proc(&tmp.path, None);
        assert!(!state.vpn_active);
        assert!(state.mac_spoofed);
        assert!(is_locally_administered_mac("02:aa:bb:cc:dd:ee"));
        assert!(!is_locally_administered_mac("00:11:22:33:44:55"));
        assert!(!is_locally_administered_mac("01:00:5e:00:00:01"));
    }

    #[test]
    fn test_inspect_missing_sysfs_dir_gracefully() {
        let state = inspect_sysfs_with_proc(Path::new("/nonexistent/htp/sysfs"), None);
        assert!(!state.vpn_active);
        assert!(state.interfaces.is_empty());
        assert_eq!(format_panel_badge(&state), "[DIRECT | KS:OFF | MAC:HW]");
    }

    #[test]
    fn test_detect_tor_from_proc_tcp() {
        let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:235A 00000000:0000 0A 00000000:00000000 00:00000000 00000000   105        0 12345\n";
        assert!(detect_tor_from_proc_tcp(proc_tcp));

        let no_tor = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99999\n";
        assert!(!detect_tor_from_proc_tcp(no_tor));
    }

    #[test]
    fn test_build_htp_anon_commands() {
        assert_eq!(
            build_htp_anon_command(AnonAction::KillswitchOn, None, false, None),
            vec!["cosmic/opsec/htp-anon.sh", "killswitch-on", "--dry-run"]
        );
        assert_eq!(
            build_htp_anon_command(AnonAction::KillswitchOff, None, true, None),
            vec!["cosmic/opsec/htp-anon.sh", "killswitch-off", "--execute"]
        );
        assert_eq!(
            build_htp_anon_command(AnonAction::TorRoute, None, false, None),
            vec!["cosmic/opsec/htp-anon.sh", "tor-route", "--dry-run"]
        );
        assert_eq!(
            build_htp_anon_command(AnonAction::MacSpoof, Some("wlan0"), true, None),
            vec![
                "cosmic/opsec/htp-anon.sh",
                "mac-spoof",
                "--iface",
                "wlan0",
                "--execute",
            ]
        );
    }

    #[test]
    fn test_json_output_contains_telemetry_and_commands() {
        let tmp = TempDirGuard::new("json");
        write_iface(&tmp.path, "wlan0", "up", Some("dc:a6:32:10:20:30"), Some("0"));
        write_iface(&tmp.path, "wg0", "unknown", None, None);

        let state = inspect_sysfs_with_proc(&tmp.path, None);
        let json = format_json(&state, None, false);

        assert!(json.contains("\"applet\": \"cosmic-applet-htp-net\""));
        assert!(json.contains("\"version\": \"0.0.1-alpha\""));
        assert!(json.contains("\"vpn_active\": true"));
        assert!(json.contains("\"vpn_interfaces\": [\"wg0\"]"));
        assert!(json.contains("\"primary_iface\": \"wlan0\""));
        assert!(json.contains("\"mac_spoof\": \"cosmic/opsec/htp-anon.sh mac-spoof --iface wlan0 --dry-run\""));
    }

    #[test]
    fn test_primary_iface_prefers_physical_over_virtual_bridges() {
        let tmp = TempDirGuard::new("bridge-skip");
        write_iface(&tmp.path, "docker0", "up", Some("02:42:ac:11:00:01"), Some("3"));
        write_iface(&tmp.path, "veth0", "up", Some("9a:80:11:00:0d:9b"), Some("3"));
        write_iface(&tmp.path, "enp4s0f1", "up", Some("80:fa:5b:86:fc:a1"), Some("0"));

        let state = inspect_sysfs_with_proc(&tmp.path, None);
        assert_eq!(state.primary_iface.as_deref(), Some("enp4s0f1"));
        assert!(!state.mac_spoofed);
        assert_eq!(format_panel_badge(&state), "[DIRECT | KS:OFF | MAC:HW]");
    }

    #[test]
    fn test_cli_arg_parsing() {
        let args = vec![
            "--sysfs".to_string(),
            "/tmp/sysfs".to_string(),
            "--iface".to_string(),
            "eth0".to_string(),
            "--json".to_string(),
            "--execute".to_string(),
        ];
        let cfg = parse_cli_args(args).expect("valid args");
        assert_eq!(cfg.sysfs_dir, PathBuf::from("/tmp/sysfs"));
        assert_eq!(cfg.iface.as_deref(), Some("eth0"));
        assert!(cfg.json);
        assert!(cfg.execute);
        assert!(!cfg.panel);
    }
}
