//! cosmic-applet-htp-net (v0.0.1-alpha)
//!
//! COSMIC panel applet skeleton for Hack the Planet OS OpSec networking:
//! - Displays active WireGuard / Tor / egress IP state
//! - Exposes 1-click nftables killswitch and MAC randomization via `cosmic/opsec/htp-anon.sh`
//!
//! Phase 3 integrates full `libcosmic::applet` UI rendering and D-Bus notifications.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetOpsecState {
    pub vpn_active: bool,
    pub tor_routing: bool,
    pub killswitch_enabled: bool,
    pub mac_spoofed: bool,
}

impl Default for NetOpsecState {
    fn default() -> Self {
        Self {
            vpn_active: false,
            tor_routing: false,
            killswitch_enabled: false,
            mac_spoofed: false,
        }
    }
}

pub fn format_panel_badge(state: &NetOpsecState) -> String {
    let ks = if state.killswitch_enabled { "KS:ON" } else { "KS:OFF" };
    let route = if state.vpn_active {
        "WG"
    } else if state.tor_routing {
        "TOR"
    } else {
        "DIRECT"
    };
    let mac = if state.mac_spoofed { "MAC:RAND" } else { "MAC:HW" };
    format!("[{route} | {ks} | {mac}]")
}

fn main() {
    let state = NetOpsecState::default();
    println!("cosmic-applet-htp-net v{} {}", env!("CARGO_PKG_VERSION"), format_panel_badge(&state));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_badge_formatting() {
        let mut s = NetOpsecState::default();
        assert_eq!(format_panel_badge(&s), "[DIRECT | KS:OFF | MAC:HW]");
        s.vpn_active = true;
        s.killswitch_enabled = true;
        s.mac_spoofed = true;
        assert_eq!(format_panel_badge(&s), "[WG | KS:ON | MAC:RAND]");
    }
}
