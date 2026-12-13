//! Native libcosmic Wayland panel applet UI for OpSec networking.
//! Delegates host sysfs/Tor/WireGuard telemetry to `/usr/bin/cosmic-applet-htp-net --json`
//! and toggles OpSec controls via `/usr/libexec/htp-os/htp-anon.sh`.

use std::process::Command;

use cosmic::app::Core;
use cosmic::iced::window::Id;
use cosmic::iced::{Length, Limits};
use cosmic::iced_winit::commands::popup::{destroy_popup, get_popup};
use cosmic::widget::{column, text, toggler};
use cosmic::{Application, Element, Task};
use serde::Deserialize;

const APP_ID: &str = "com.htpos.CosmicAppletNet";
const TELEMETRY_BIN: &str = "/usr/bin/cosmic-applet-htp-net";
const ANON_SCRIPT: &str = "/usr/libexec/htp-os/htp-anon.sh";

#[derive(Debug, Clone, Default, Deserialize)]
struct NetTelemetry {
    vpn_active: bool,
    tor_routing: bool,
    killswitch_enabled: bool,
    mac_spoofed: bool,
    primary_iface: Option<String>,
}

#[derive(Debug, Clone)]
enum Message {
    TogglePopup,
    PopupClosed(Id),
    ToggleKillswitch(bool),
    ToggleTor(bool),
    SpoofMac,
}

#[derive(Default)]
struct HtpNetApplet {
    core: Core,
    popup: Option<Id>,
    telemetry: NetTelemetry,
}

impl HtpNetApplet {
    fn refresh_telemetry(&mut self) {
        if let Ok(output) = Command::new(TELEMETRY_BIN).arg("--json").output() {
            if output.status.success() {
                if let Ok(parsed) = serde_json::from_slice::<NetTelemetry>(&output.stdout) {
                    self.telemetry = parsed;
                }
            }
        }
    }

    fn badge_label(&self) -> String {
        let vpn = if self.telemetry.vpn_active { "WG" } else { "NO-VPN" };
        let ks = if self.telemetry.killswitch_enabled { "KS:ON" } else { "KS:OFF" };
        let mac = if self.telemetry.mac_spoofed { "MAC:RAND" } else { "MAC:HW" };
        format!("[{vpn} | {ks} | {mac}]")
    }
}

impl Application for HtpNetApplet {
    type Executor = cosmic::executor::Default;
    type Flags = ();
    type Message = Message;
    const APP_ID: &'static str = APP_ID;

    fn core(&self) -> &Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn init(core: Core, _flags: Self::Flags) -> (Self, Task<Self::Message>) {
        let mut app = Self {
            core,
            ..Default::default()
        };
        app.refresh_telemetry();
        (app, Task::none())
    }

    fn on_close_requested(&self, id: Id) -> Option<Message> {
        Some(Message::PopupClosed(id))
    }

    fn update(&mut self, message: Self::Message) -> Task<Self::Message> {
        match message {
            Message::TogglePopup => {
                self.refresh_telemetry();
                return if let Some(p) = self.popup.take() {
                    destroy_popup(p)
                } else {
                    let new_id = Id::unique();
                    self.popup = Some(new_id);
                    let mut popup_settings = self.core.applet.get_popup_settings(
                        self.core.main_window_id().unwrap_or(Id::RESERVED),
                        new_id,
                        None,
                        None,
                        None,
                    );
                    popup_settings.positioner.size_limits = Limits::NONE
                        .max_width(340.0)
                        .min_width(280.0)
                        .min_height(140.0)
                        .max_height(420.0);
                    get_popup(popup_settings)
                };
            }
            Message::PopupClosed(id) => {
                if self.popup.as_ref() == Some(&id) {
                    self.popup = None;
                }
            }
            Message::ToggleKillswitch(enable) => {
                let subcmd = if enable { "killswitch-on" } else { "killswitch-off" };
                let _ = Command::new(ANON_SCRIPT).arg(subcmd).spawn();
                self.telemetry.killswitch_enabled = enable;
            }
            Message::ToggleTor(_enable) => {
                let _ = Command::new(ANON_SCRIPT).arg("tor-route").spawn();
                self.refresh_telemetry();
            }
            Message::SpoofMac => {
                let iface = self
                    .telemetry
                    .primary_iface
                    .clone()
                    .unwrap_or_else(|| "wlan0".to_string());
                let _ = Command::new(ANON_SCRIPT)
                    .args(["mac-spoof", "--iface", &iface])
                    .spawn();
                self.refresh_telemetry();
            }
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Self::Message> {
        self.core
            .applet
            .text_button(self.badge_label(), Message::TogglePopup)
            .into()
    }

    fn view_window(&self, _id: Id) -> Element<'_, Self::Message> {
        let iface = self
            .telemetry
            .primary_iface
            .as_deref()
            .unwrap_or("unassigned");
        let content = column()
            .padding(12)
            .spacing(10)
            .width(Length::Fill)
            .push(text("Hack the Planet OS — OpSec Network"))
            .push(text(format!("Interface: {iface}")))
            .push(
                toggler(self.telemetry.killswitch_enabled)
                    .label("nftables Killswitch")
                    .on_toggle(Message::ToggleKillswitch),
            )
            .push(
                toggler(self.telemetry.tor_routing)
                    .label("Tor SOCKS Route")
                    .on_toggle(Message::ToggleTor),
            )
            .push(
                cosmic::widget::button::standard("Dry-Run MAC Spoof")
                    .on_press(Message::SpoofMac),
            );
        self.core.applet.popup_container(content).into()
    }
}

fn main() -> cosmic::iced::Result {
    cosmic::applet::run::<HtpNetApplet>(())
}
