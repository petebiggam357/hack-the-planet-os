//! Native libcosmic Wayland panel applet UI for active engagement & GPU telemetry.
//! Reads structured status from `/usr/bin/cosmic-applet-htp-status --json`.

use std::process::Command;

use cosmic::app::Core;
use cosmic::iced::window::Id;
use cosmic::iced::{Length, Limits};
use cosmic::iced_winit::commands::popup::{destroy_popup, get_popup};
use cosmic::widget::{column, text};
use cosmic::{Application, Element, Task};
use serde::Deserialize;

const APP_ID: &str = "com.htpos.CosmicAppletStatus";
const STATUS_BIN: &str = "/usr/bin/cosmic-applet-htp-status";

#[derive(Debug, Clone, Default, Deserialize)]
struct StatusTelemetry {
    engagement: Option<String>,
    scope_mode: String,
    air_gap: bool,
    ram_used_mb: u64,
    ram_total_mb: u64,
    vram_used_mb: u64,
    vram_total_mb: u64,
    gpu_backend: String,
}

#[derive(Debug, Clone)]
enum Message {
    TogglePopup,
    PopupClosed(Id),
    Refresh,
}

#[derive(Default)]
struct HtpStatusApplet {
    core: Core,
    popup: Option<Id>,
    telemetry: StatusTelemetry,
}

impl HtpStatusApplet {
    fn refresh_telemetry(&mut self) {
        if let Ok(output) = Command::new(STATUS_BIN).arg("--json").output() {
            if output.status.success() {
                if let Ok(parsed) = serde_json::from_slice::<StatusTelemetry>(&output.stdout) {
                    self.telemetry = parsed;
                }
            }
        }
    }

    fn pill_label(&self) -> String {
        let eng = self.telemetry.engagement.as_deref().unwrap_or("no-eng");
        let gap = if self.telemetry.air_gap { "AIRGAP" } else { "NET" };
        format!("[{eng} | {gap} | {}MB VRAM]", self.telemetry.vram_used_mb)
    }
}

impl Application for HtpStatusApplet {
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
                        .max_width(360.0)
                        .min_width(290.0)
                        .min_height(150.0)
                        .max_height(420.0);
                    get_popup(popup_settings)
                };
            }
            Message::PopupClosed(id) => {
                if self.popup.as_ref() == Some(&id) {
                    self.popup = None;
                }
            }
            Message::Refresh => {
                self.refresh_telemetry();
            }
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Self::Message> {
        self.core
            .applet
            .text_button(self.pill_label(), Message::TogglePopup)
            .into()
    }

    fn view_window(&self, _id: Id) -> Element<'_, Self::Message> {
        let eng = self.telemetry.engagement.as_deref().unwrap_or("none");
        let mode = if self.telemetry.scope_mode.is_empty() {
            "unscoped"
        } else {
            &self.telemetry.scope_mode
        };
        let content = column()
            .padding(12)
            .spacing(8)
            .width(Length::Fill)
            .push(text("Hack the Planet OS — Engagement & GPU"))
            .push(text(format!("Engagement: {eng} ({mode})")))
            .push(text(format!("AI Air-Gap: {}", self.telemetry.air_gap)))
            .push(text(format!(
                "RAM: {}/{} MB",
                self.telemetry.ram_used_mb, self.telemetry.ram_total_mb
            )))
            .push(text(format!(
                "VRAM ({}): {}/{} MB",
                self.telemetry.gpu_backend,
                self.telemetry.vram_used_mb,
                self.telemetry.vram_total_mb
            )))
            .push(cosmic::widget::button::standard("Refresh").on_press(Message::Refresh));
        self.core.applet.popup_container(content).into()
    }
}

fn main() -> cosmic::iced::Result {
    cosmic::applet::run::<HtpStatusApplet>(())
}
