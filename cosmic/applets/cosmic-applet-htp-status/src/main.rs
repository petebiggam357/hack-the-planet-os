//! cosmic-applet-htp-status (v0.0.1-alpha)
//!
//! COSMIC panel applet skeleton for Hack the Planet OS Engagement & AI Telemetry:
//! - Shows active engagement name and Scope Enforcer mode (`client` vs `lab`)
//! - Shows local LLM runtime, VRAM usage, and Air-Gap policy lock
//!
//! Phase 3 integrates full `libcosmic::applet` UI rendering and live sysfs/NVML polling.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtpStatusState {
    pub engagement: Option<String>,
    pub scope_mode: String,
    pub air_gap: bool,
    pub vram_used_mb: u32,
    pub vram_total_mb: u32,
}

impl Default for HtpStatusState {
    fn default() -> Self {
        Self {
            engagement: None,
            scope_mode: "unassigned".to_string(),
            air_gap: true,
            vram_used_mb: 0,
            vram_total_mb: 0,
        }
    }
}

pub fn format_status_pill(state: &HtpStatusState) -> String {
    let eng = state.engagement.as_deref().unwrap_or("no-eng");
    let gap = if state.air_gap { "AIRGAP" } else { "CLOUD-OK" };
    if state.vram_total_mb > 0 {
        format!("[{eng} ({}) | {gap} | VRAM {}/{}MB]", state.scope_mode, state.vram_used_mb, state.vram_total_mb)
    } else {
        format!("[{eng} ({}) | {gap} | CPU]", state.scope_mode)
    }
}

fn main() {
    let state = HtpStatusState::default();
    println!("cosmic-applet-htp-status v{} {}", env!("CARGO_PKG_VERSION"), format_status_pill(&state));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_status_pill() {
        let s = HtpStatusState {
            engagement: Some("acme-lab".to_string()),
            scope_mode: "lab".to_string(),
            air_gap: true,
            vram_used_mb: 4200,
            vram_total_mb: 8192,
        };
        assert_eq!(format_status_pill(&s), "[acme-lab (lab) | AIRGAP | VRAM 4200/8192MB]");
    }
}
