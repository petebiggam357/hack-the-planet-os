//! cosmic-applet-htp-status (v0.0.1-alpha)
//!
//! COSMIC panel applet & engagement/hardware telemetry reader for Hack the Planet OS:
//! - Reads `$HTP_ENGAGEMENTS_DIR/.active` or `~/.local/share/htp-os/engagements/.active`
//!   (overridable via `--engagements-dir <dir>`)
//! - Parses active engagement `scope.yaml` (`mode`, `ai_policy.air_gap`, `scope.include`)
//! - Reads `/proc/meminfo` RAM telemetry and optional `nvidia-smi` GPU VRAM telemetry
//! - Emits COSMIC panel pill (`--panel`) or structured telemetry (`--json`)

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

#[cfg(feature = "cosmic-gui")]
pub mod cosmic_gui;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_MEMINFO_PATH: &str = "/proc/meminfo";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSummary {
    pub engagement: Option<String>,
    pub mode: String,
    pub air_gap: bool,
    pub includes: Vec<String>,
}

impl Default for ScopeSummary {
    fn default() -> Self {
        Self {
            engagement: None,
            mode: "unassigned".to_string(),
            air_gap: true,
            includes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemTelemetry {
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuTelemetry {
    pub vram_used_mb: u32,
    pub vram_total_mb: u32,
    pub backend: String,
}

impl Default for GpuTelemetry {
    fn default() -> Self {
        Self {
            vram_used_mb: 0,
            vram_total_mb: 0,
            backend: "cpu".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtpStatusState {
    pub engagement: Option<String>,
    pub scope_mode: String,
    pub air_gap: bool,
    pub includes: Vec<String>,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub vram_used_mb: u32,
    pub vram_total_mb: u32,
    pub gpu_backend: String,
    pub engagements_dir: String,
}

impl Default for HtpStatusState {
    fn default() -> Self {
        Self {
            engagement: None,
            scope_mode: "unassigned".to_string(),
            air_gap: true,
            includes: Vec::new(),
            ram_used_mb: 0,
            ram_total_mb: 0,
            vram_used_mb: 0,
            vram_total_mb: 0,
            gpu_backend: "cpu".to_string(),
            engagements_dir: default_engagements_dir().display().to_string(),
        }
    }
}

pub fn default_engagements_dir() -> PathBuf {
    if let Ok(dir) = env::var("HTP_ENGAGEMENTS_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("htp-os")
        .join("engagements")
}

/// Reads `<engagements_dir>/.active` and guards against path traversal.
pub fn read_active_engagement(engagements_dir: &Path) -> Option<String> {
    let active_path = engagements_dir.join(".active");
    let raw = fs::read_to_string(active_path).ok()?;
    let name = raw.trim();
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return None;
    }
    Some(name.to_string())
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

fn unquote_yaml(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn parse_yaml_bool(raw: &str) -> Option<bool> {
    match unquote_yaml(raw).to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_inline_yaml_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    inner
        .split(',')
        .map(unquote_yaml)
        .filter(|item| !item.is_empty())
        .collect()
}

/// Parses `scope.yaml` fields (`engagement`, `mode`, `ai_policy.air_gap`, `scope.include`)
/// using pure Rust stdlib with zero external YAML crate dependencies.
pub fn parse_scope_yaml(content: &str) -> ScopeSummary {
    let mut summary = ScopeSummary::default();
    let mut section: Option<String> = None;
    let mut in_scope_include_list = false;
    let mut include_indent: usize = 0;

    for raw_line in content.lines() {
        let no_comment = strip_yaml_comment(raw_line);
        if no_comment.trim().is_empty() {
            continue;
        }
        let indent = no_comment.len() - no_comment.trim_start().len();
        let trimmed = no_comment.trim();

        if in_scope_include_list {
            if let Some(item_raw) = trimmed.strip_prefix("- ") {
                let item = unquote_yaml(item_raw);
                if !item.is_empty() {
                    summary.includes.push(item);
                }
                continue;
            } else if trimmed == "-" {
                continue;
            } else if indent <= include_indent {
                in_scope_include_list = false;
            }
        }

        if indent == 0 {
            in_scope_include_list = false;
            if let Some((key, rest)) = trimmed.split_once(':') {
                let key = key.trim();
                let val = rest.trim();
                if val.is_empty() {
                    section = Some(key.to_string());
                } else {
                    section = None;
                    match key {
                        "engagement" => {
                            let v = unquote_yaml(val);
                            if !v.is_empty() {
                                summary.engagement = Some(v);
                            }
                        }
                        "mode" => {
                            let v = unquote_yaml(val);
                            if !v.is_empty() {
                                summary.mode = v;
                            }
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }

        if let Some((key, rest)) = trimmed.split_once(':') {
            let key = key.trim();
            let val = rest.trim();
            match section.as_deref() {
                Some("ai_policy") if key == "air_gap" => {
                    if let Some(b) = parse_yaml_bool(val) {
                        summary.air_gap = b;
                    }
                }
                Some("scope") if key == "include" => {
                    if val.starts_with('[') && val.ends_with(']') {
                        summary.includes = parse_inline_yaml_list(val);
                        in_scope_include_list = false;
                    } else if val.is_empty() {
                        in_scope_include_list = true;
                        include_indent = indent;
                    }
                }
                _ => {}
            }
        }
    }

    summary
}

pub fn parse_proc_meminfo(content: &str) -> MemTelemetry {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_available_kb: Option<u64> = None;
    let mut mem_free_kb: Option<u64> = None;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value_kb = rest
            .split_whitespace()
            .next()
            .and_then(|num| num.parse::<u64>().ok());
        match (key.trim(), value_kb) {
            ("MemTotal", Some(kb)) => mem_total_kb = Some(kb),
            ("MemAvailable", Some(kb)) => mem_available_kb = Some(kb),
            ("MemFree", Some(kb)) => mem_free_kb = Some(kb),
            _ => {}
        }
    }

    let total_kb = mem_total_kb.unwrap_or(0);
    let avail_kb = mem_available_kb.or(mem_free_kb).unwrap_or(total_kb);
    let total_mb = total_kb / 1024;
    let avail_mb = avail_kb / 1024;
    let used_mb = total_mb.saturating_sub(avail_mb);

    MemTelemetry {
        ram_used_mb: used_mb,
        ram_total_mb: total_mb,
    }
}

pub fn read_meminfo(path: &Path) -> MemTelemetry {
    match fs::read_to_string(path) {
        Ok(content) => parse_proc_meminfo(&content),
        Err(_) => MemTelemetry::default(),
    }
}

pub fn parse_nvidia_smi_csv(csv: &str) -> GpuTelemetry {
    let mut used_sum: u32 = 0;
    let mut total_sum: u32 = 0;
    let mut found = false;

    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split(',');
        let used = parts.next().and_then(|s| s.trim().parse::<u32>().ok());
        let total = parts.next().and_then(|s| s.trim().parse::<u32>().ok());
        if let (Some(u), Some(t)) = (used, total) {
            used_sum = used_sum.saturating_add(u);
            total_sum = total_sum.saturating_add(t);
            found = true;
        }
    }

    if found && total_sum > 0 {
        GpuTelemetry {
            vram_used_mb: used_sum,
            vram_total_mb: total_sum,
            backend: "nvidia-smi".to_string(),
        }
    } else {
        GpuTelemetry::default()
    }
}

pub fn probe_nvidia_smi() -> GpuTelemetry {
    let output = Command::new("nvidia-smi")
        .args([
            "--query-gpu=memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            parse_nvidia_smi_csv(&stdout)
        }
        _ => GpuTelemetry::default(),
    }
}

pub fn collect_status(
    engagements_dir: &Path,
    meminfo_path: &Path,
    query_gpu: bool,
) -> HtpStatusState {
    let mut state = HtpStatusState {
        engagements_dir: engagements_dir.display().to_string(),
        ..HtpStatusState::default()
    };

    if let Some(active_name) = read_active_engagement(engagements_dir) {
        let scope_path = engagements_dir.join(&active_name).join("scope.yaml");
        if let Ok(content) = fs::read_to_string(&scope_path) {
            let parsed = parse_scope_yaml(&content);
            state.engagement = parsed.engagement.or(Some(active_name));
            state.scope_mode = parsed.mode;
            state.air_gap = parsed.air_gap;
            state.includes = parsed.includes;
        } else {
            state.engagement = Some(active_name);
        }
    }

    let mem = read_meminfo(meminfo_path);
    state.ram_used_mb = mem.ram_used_mb;
    state.ram_total_mb = mem.ram_total_mb;

    let gpu = if query_gpu {
        probe_nvidia_smi()
    } else {
        GpuTelemetry::default()
    };
    state.vram_used_mb = gpu.vram_used_mb;
    state.vram_total_mb = gpu.vram_total_mb;
    state.gpu_backend = gpu.backend;

    state
}

pub fn format_status_pill(state: &HtpStatusState) -> String {
    let eng = state.engagement.as_deref().unwrap_or("no-eng");
    let gap = if state.air_gap { "AIRGAP" } else { "CLOUD-OK" };
    if state.vram_total_mb > 0 {
        format!(
            "[{eng} ({}) | {gap} | VRAM {}/{}MB]",
            state.scope_mode, state.vram_used_mb, state.vram_total_mb
        )
    } else {
        format!("[{eng} ({}) | {gap} | CPU]", state.scope_mode)
    }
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

pub fn format_json(state: &HtpStatusState) -> String {
    let eng_json = match state.engagement.as_deref() {
        Some(e) => format!("\"{}\"", escape_json(e)),
        None => "null".to_string(),
    };
    let includes_json = state
        .includes
        .iter()
        .map(|s| format!("\"{}\"", escape_json(s)))
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "{{\n  \"applet\": \"cosmic-applet-htp-status\",\n  \"version\": \"{}\",\n  \"pill\": \"{}\",\n  \"engagements_dir\": \"{}\",\n  \"engagement\": {},\n  \"scope_mode\": \"{}\",\n  \"air_gap\": {},\n  \"includes\": [{}],\n  \"ram_used_mb\": {},\n  \"ram_total_mb\": {},\n  \"vram_used_mb\": {},\n  \"vram_total_mb\": {},\n  \"gpu_backend\": \"{}\"\n}}",
        escape_json(VERSION),
        escape_json(&format_status_pill(state)),
        escape_json(&state.engagements_dir),
        eng_json,
        escape_json(&state.scope_mode),
        state.air_gap,
        includes_json,
        state.ram_used_mb,
        state.ram_total_mb,
        state.vram_used_mb,
        state.vram_total_mb,
        escape_json(&state.gpu_backend),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliConfig {
    engagements_dir: PathBuf,
    meminfo_path: PathBuf,
    query_gpu: bool,
    panel: bool,
    json: bool,
    #[cfg(feature = "cosmic-gui")]
    gui: bool,
    show_help: bool,
    show_version: bool,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            engagements_dir: default_engagements_dir(),
            meminfo_path: PathBuf::from(DEFAULT_MEMINFO_PATH),
            query_gpu: true,
            panel: false,
            json: false,
            #[cfg(feature = "cosmic-gui")]
            gui: false,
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
            "--engagements-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing directory path after --engagements-dir".to_string())?;
                cfg.engagements_dir = PathBuf::from(val);
            }
            "--meminfo" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "Missing file path after --meminfo".to_string())?;
                cfg.meminfo_path = PathBuf::from(val);
            }
            "--no-gpu" => cfg.query_gpu = false,
            "--panel" => cfg.panel = true,
            "--json" => cfg.json = true,
            #[cfg(feature = "cosmic-gui")]
            "--gui" => cfg.gui = true,
            "-h" | "--help" => cfg.show_help = true,
            "-V" | "--version" => cfg.show_version = true,
            other => return Err(format!("Unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

fn print_help() {
    println!(
        "cosmic-applet-htp-status v{VERSION} — Hack the Planet OS Engagement & Telemetry Applet\n\n\
         Usage:\n  \
           cosmic-applet-htp-status [--engagements-dir DIR] [--meminfo FILE] [--no-gpu] [--panel | --json]\n\n\
         Options:\n  \
           --engagements-dir DIR   Override $HTP_ENGAGEMENTS_DIR / ~/.local/share/htp-os/engagements\n  \
           --meminfo FILE          Read memory telemetry from FILE instead of /proc/meminfo\n  \
           --no-gpu                Skip nvidia-smi VRAM probe\n  \
           --panel                 Emit compact COSMIC panel pill\n  \
           --json                  Emit JSON engagement + hardware telemetry\n  \
           -h, --help              Show this help message\n  \
           -V, --version           Show version"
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
        println!("cosmic-applet-htp-status {VERSION}");
        return;
    }

    let state = collect_status(&cfg.engagements_dir, &cfg.meminfo_path, cfg.query_gpu);
    #[cfg(feature = "cosmic-gui")]
    if cfg.gui {
        let env_info = cosmic_gui::discover_wayland_panel_env();
        match cosmic_gui::dispatch_panel_ipc(&state, &env_info) {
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
        println!("{}", format_json(&state));
    } else if cfg.panel {
        println!("{}", format_status_pill(&state));
    } else {
        println!(
            "cosmic-applet-htp-status v{} {}",
            VERSION,
            format_status_pill(&state)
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
                "htp-status-test-{label}-{}-{nanos}",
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
    fn test_status_pill() {
        let s = HtpStatusState {
            engagement: Some("acme-lab".to_string()),
            scope_mode: "lab".to_string(),
            air_gap: true,
            vram_used_mb: 4200,
            vram_total_mb: 8192,
            ..HtpStatusState::default()
        };
        assert_eq!(
            format_status_pill(&s),
            "[acme-lab (lab) | AIRGAP | VRAM 4200/8192MB]"
        );

        let cpu_only = HtpStatusState {
            engagement: Some("client-corp".to_string()),
            scope_mode: "client".to_string(),
            air_gap: false,
            vram_used_mb: 0,
            vram_total_mb: 0,
            ..HtpStatusState::default()
        };
        assert_eq!(
            format_status_pill(&cpu_only),
            "[client-corp (client) | CLOUD-OK | CPU]"
        );
    }

    #[test]
    fn test_parse_scope_yaml_multiline_and_inline() {
        let yaml_block = "\
engagement: \"acme-pentest\"
version: 0.0.1-alpha
mode: client # strict HITL mode
scope:
  include:
    - 10.10.20.0/24
    - 'app.acme.internal'
  exclude:
    - 10.10.20.1
ai_policy:
  air_gap: true
  allow_cloud_fallback: false
";
        let parsed = parse_scope_yaml(yaml_block);
        assert_eq!(parsed.engagement.as_deref(), Some("acme-pentest"));
        assert_eq!(parsed.mode, "client");
        assert!(parsed.air_gap);
        assert_eq!(
            parsed.includes,
            vec!["10.10.20.0/24".to_string(), "app.acme.internal".to_string()]
        );

        let yaml_inline = "\
engagement: quick-lab
mode: lab
scope:
  include: [\"192.168.56.0/24\", \"*.lab\"]
ai_policy:
  air_gap: false
";
        let parsed_inline = parse_scope_yaml(yaml_inline);
        assert_eq!(parsed_inline.engagement.as_deref(), Some("quick-lab"));
        assert_eq!(parsed_inline.mode, "lab");
        assert!(!parsed_inline.air_gap);
        assert_eq!(
            parsed_inline.includes,
            vec!["192.168.56.0/24".to_string(), "*.lab".to_string()]
        );
    }

    #[test]
    fn test_collect_status_from_engagements_dir_and_meminfo() {
        let tmp = TempDirGuard::new("collect");
        let eng_dir = tmp.path.join("alpha-lab");
        fs::create_dir_all(&eng_dir).expect("eng dir");
        fs::write(tmp.path.join(".active"), "alpha-lab\n").expect(".active");
        fs::write(
            eng_dir.join("scope.yaml"),
            "engagement: alpha-lab\nmode: lab\nscope:\n  include:\n    - 10.10.0.0/16\nai_policy:\n  air_gap: true\n",
        )
        .expect("scope.yaml");

        let meminfo_path = tmp.path.join("meminfo");
        fs::write(
            &meminfo_path,
            "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\n",
        )
        .expect("meminfo");

        let state = collect_status(&tmp.path, &meminfo_path, false);
        assert_eq!(state.engagement.as_deref(), Some("alpha-lab"));
        assert_eq!(state.scope_mode, "lab");
        assert!(state.air_gap);
        assert_eq!(state.includes, vec!["10.10.0.0/16".to_string()]);
        assert_eq!(state.ram_total_mb, 16000);
        assert_eq!(state.ram_used_mb, 8000);
        assert_eq!(state.gpu_backend, "cpu");

        let json = format_json(&state);
        assert!(json.contains("\"engagement\": \"alpha-lab\""));
        assert!(json.contains("\"scope_mode\": \"lab\""));
        assert!(json.contains("\"air_gap\": true"));
        assert!(json.contains("\"includes\": [\"10.10.0.0/16\"]"));
        assert!(json.contains("\"ram_used_mb\": 8000"));
        assert!(json.contains("\"ram_total_mb\": 16000"));
    }

    #[test]
    fn test_read_active_engagement_rejects_traversal_and_missing() {
        let tmp = TempDirGuard::new("active-guard");
        assert_eq!(read_active_engagement(&tmp.path), None);

        fs::write(tmp.path.join(".active"), "../etc\n").expect("write traversal");
        assert_eq!(read_active_engagement(&tmp.path), None);

        fs::write(tmp.path.join(".active"), "   \n").expect("write blank");
        assert_eq!(read_active_engagement(&tmp.path), None);

        fs::write(tmp.path.join(".active"), "valid-eng\n").expect("write valid");
        assert_eq!(
            read_active_engagement(&tmp.path).as_deref(),
            Some("valid-eng")
        );
    }

    #[test]
    fn test_parse_nvidia_smi_csv() {
        let single = parse_nvidia_smi_csv("4096, 8192\n");
        assert_eq!(single.vram_used_mb, 4096);
        assert_eq!(single.vram_total_mb, 8192);
        assert_eq!(single.backend, "nvidia-smi");

        let multi = parse_nvidia_smi_csv("1024, 8192\n2048, 8192\n");
        assert_eq!(multi.vram_used_mb, 3072);
        assert_eq!(multi.vram_total_mb, 16384);

        let empty = parse_nvidia_smi_csv("No devices were found\n");
        assert_eq!(empty, GpuTelemetry::default());
    }

    #[test]
    fn test_cli_arg_parsing() {
        let args = vec![
            "--engagements-dir".to_string(),
            "/tmp/engs".to_string(),
            "--meminfo".to_string(),
            "/tmp/meminfo".to_string(),
            "--no-gpu".to_string(),
            "--json".to_string(),
        ];
        let cfg = parse_cli_args(args).expect("valid args");
        assert_eq!(cfg.engagements_dir, PathBuf::from("/tmp/engs"));
        assert_eq!(cfg.meminfo_path, PathBuf::from("/tmp/meminfo"));
        assert!(!cfg.query_gpu);
        assert!(cfg.json);
        assert!(!cfg.panel);
    }
}
