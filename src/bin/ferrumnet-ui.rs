#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::{future::Future, net::Ipv4Addr, path::PathBuf, time::Duration};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use eframe::egui::{self, Color32, FontId, Frame, Margin, RichText, Stroke, TextStyle};
use ferrumnet::{
    client::{self, PeerPath, SessionStatus, rooms},
    config::{self, ClientConfig},
    protocol::{Encryption, RoomOperation, RoomReply, Value32},
};
use tokio::{
    runtime::Runtime,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use url::Url;

#[path = "desktop/branding.rs"]
mod branding;
#[path = "desktop/saved.rs"]
mod saved;
#[path = "desktop/tray.rs"]
mod tray;

enum SavedResult {
    Updated(Vec<saved::Network>),
    Connect(saved::Network, String),
}

const PANEL: Color32 = Color32::from_rgb(24, 34, 49);
const BACKGROUND: Color32 = Color32::from_rgb(16, 23, 35);
const BORDER: Color32 = Color32::from_rgb(51, 65, 85);
const MUTED: Color32 = Color32::from_rgb(168, 183, 202);
const ACCENT: Color32 = Color32::from_rgb(115, 224, 187);
const ALERT: Color32 = Color32::from_rgb(255, 164, 156);

#[derive(Parser)]
#[command(about = "FerrumNet desktop client")]
struct Args {
    #[arg(long, help = "Open the advanced client workspace with a TOML profile")]
    config: Option<PathBuf>,
    #[arg(
        long,
        value_enum,
        default_value = "wireguard",
        help = "Initial peer encryption mode"
    )]
    encryption: Encryption,
}

fn main() -> eframe::Result {
    let args = Args::parse();
    #[cfg(windows)]
    match ferrumnet::windows_elevation::restart_if_needed() {
        Ok(Some(code)) => std::process::exit(code),
        Ok(None) => {}
        Err(error) => {
            ferrumnet::windows_elevation::show_startup_error(&error);
            return Err(eframe::Error::AppCreation(error.into()));
        }
    }
    let runtime = Runtime::new().map_err(|error| eframe::Error::AppCreation(error.into()))?;
    const ICON_SIZE: u32 = 128;
    let icon = std::sync::Arc::new(egui::IconData {
        rgba: branding::icon(ICON_SIZE),
        width: ICON_SIZE,
        height: ICON_SIZE,
    });
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("org.ferrumnet.desktop")
            .with_icon(icon.clone())
            .with_inner_size([920.0, 660.0])
            .with_min_inner_size([700.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "FerrumNet",
        options,
        Box::new(move |cc| {
            style(&cc.egui_ctx);
            let logo = cc.egui_ctx.load_texture(
                "ferrumnet-logo",
                egui::ColorImage::from_rgba_unmultiplied([ICON_SIZE as usize; 2], &icon.rgba),
                egui::TextureOptions::LINEAR,
            );
            Ok(Box::new(Desktop::new(
                runtime,
                args.config,
                logo,
                args.encryption,
            )))
        }),
    )
}

struct Connection {
    stop: Option<oneshot::Sender<()>>,
    status: watch::Receiver<Option<SessionStatus>>,
    task: JoinHandle<Result<()>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RoomAction {
    Join,
    Create,
}

struct Desktop {
    runtime: Runtime,
    logo: egui::TextureHandle,
    advanced: bool,
    tray: Option<Result<tray::Tray>>,
    quitting: bool,
    saved_networks: Vec<saved::Network>,
    saved_task: Option<JoinHandle<Result<SavedResult>>>,
    remember: bool,
    remember_on_connect: Option<(saved::Network, String)>,
    profile: String,
    coordinator: String,
    network: String,
    encryption: Encryption,
    network_password: String,
    name: String,
    loaded: bool,
    connection: Option<Connection>,
    room_task: Option<JoinHandle<Result<RoomReply>>>,
    rooms: Vec<String>,
    address: Option<Ipv4Addr>,
    room_action: RoomAction,
    room: String,
    invitation_input: String,
    invitation_file: String,
    bootstrap: String,
    created_invite: Option<String>,
    feedback: Option<(bool, String)>,
}

impl Desktop {
    fn new(
        runtime: Runtime,
        profile: Option<PathBuf>,
        logo: egui::TextureHandle,
        encryption: Encryption,
    ) -> Self {
        let mut desktop = Self {
            runtime,
            logo,
            advanced: profile.is_some(),
            tray: None,
            quitting: false,
            saved_networks: Vec::new(),
            saved_task: None,
            remember: true,
            remember_on_connect: None,
            profile: profile
                .unwrap_or_else(|| PathBuf::from("client.toml"))
                .to_string_lossy()
                .into_owned(),
            coordinator: String::new(),
            network: String::new(),
            encryption,
            network_password: String::new(),
            name: String::new(),
            loaded: false,
            connection: None,
            room_task: None,
            rooms: Vec::new(),
            address: None,
            room_action: RoomAction::Join,
            room: String::new(),
            invitation_input: String::new(),
            invitation_file: String::new(),
            bootstrap: String::new(),
            created_invite: None,
            feedback: None,
        };
        if desktop.advanced && desktop.path().is_file() {
            desktop.open_profile();
        }
        if !desktop.advanced {
            match saved::read() {
                Ok(networks) => desktop.saved_networks = networks,
                Err(error) => desktop.error(error),
            }
        }
        desktop
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(self.profile.trim())
    }

    fn error(&mut self, error: anyhow::Error) {
        self.feedback = Some((true, format!("{error:#}")));
    }

    fn open_profile(&mut self) {
        match config::read::<ClientConfig>(&self.path()).and_then(|client| {
            client.validate()?;
            Ok(client)
        }) {
            Ok(client) => {
                self.coordinator = client.coordinator.to_string();
                self.name = client.device_name.clone().unwrap_or_default();
                self.loaded = true;
                self.rooms.clear();
                self.address = None;
                self.created_invite = None;
                self.feedback = None;
                self.start_room_task(client, RoomOperation::List);
            }
            Err(error) => self.error(error),
        }
    }

    fn start_connection<F>(
        &mut self,
        run: impl FnOnce(watch::Sender<Option<SessionStatus>>, oneshot::Receiver<()>) -> F,
    ) where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        self.feedback = None;
        let (stop, cancelled) = oneshot::channel();
        let (status_tx, status) = watch::channel(None);
        let task = self.runtime.spawn(run(status_tx, cancelled));
        self.connection = Some(Connection {
            stop: Some(stop),
            status,
            task,
        });
    }

    fn connect(&mut self) {
        let encryption = self.encryption;
        match config::read::<ClientConfig>(&self.path()) {
            Ok(config) => self.start_connection(|status, cancelled| {
                client::run_session_with_encryption(
                    config,
                    encryption,
                    Some(status),
                    cancellation(cancelled),
                )
            }),
            Err(error) => self.error(error),
        }
    }

    fn quick_connect(&mut self, remember: bool) -> Result<()> {
        let server = client::quick::server_url(&self.coordinator)?.to_string();
        let network = self.network.trim().to_owned();
        let creating = self.room_action == RoomAction::Create;
        let encryption = self.encryption;
        let token = if creating {
            self.creation_token()?
        } else {
            None
        };
        let password = std::mem::take(&mut self.network_password);
        self.bootstrap.clear();
        self.remember_on_connect = remember.then(|| {
            (
                saved::Network {
                    server: server.clone(),
                    name: network.clone(),
                    encryption,
                },
                password.clone(),
            )
        });
        self.start_connection(|status, cancelled| async move {
            if creating {
                client::quick::create_with_encryption(
                    &server,
                    &network,
                    password,
                    token,
                    encryption,
                    Some(status),
                    cancellation(cancelled),
                )
                .await
            } else {
                client::quick::connect_with_encryption(
                    &server,
                    &network,
                    password,
                    encryption,
                    Some(status),
                    cancellation(cancelled),
                )
                .await
            }
        });
        Ok(())
    }

    fn creation_token(&self) -> Result<Option<Value32>> {
        let token = self.bootstrap.trim();
        if token.is_empty() {
            Ok(None)
        } else {
            config::parse_room_creation_token(token).map(Some)
        }
    }

    fn disconnect(&mut self) {
        if let Some(connection) = &mut self.connection
            && let Some(stop) = connection.stop.take()
        {
            let _ = stop.send(());
        }
    }

    fn start_room_task(&mut self, client: ClientConfig, operation: RoomOperation) {
        self.feedback = None;
        self.room_task = Some(
            self.runtime
                .spawn(async move { rooms::request(&client, operation).await }),
        );
    }

    fn room_operation(&mut self, operation: RoomOperation) -> Result<()> {
        let path = self.path();
        ensure!(!path.as_os_str().is_empty(), "Choose a profile file");
        let coordinator = (!self.coordinator.trim().is_empty())
            .then(|| Url::parse(self.coordinator.trim()))
            .transpose()
            .context("invalid coordinator URL")?;
        let name = (!self.name.trim().is_empty()).then(|| self.name.trim().to_owned());
        if !path.try_exists()? {
            ensure!(
                coordinator.is_some() && name.is_some(),
                "Enter a coordinator URL and device name for the new profile"
            );
        }
        let client = rooms::identity(&path, coordinator, name)?;
        self.loaded = true;
        self.start_room_task(client, operation);
        Ok(())
    }

    fn submit_room(&mut self) -> Result<()> {
        let room = self.room.trim().to_owned();
        ensure!(!room.is_empty(), "Enter a room name");
        let operation = match self.room_action {
            RoomAction::Join => {
                let code = self.invitation_input.trim();
                let invite = if code.is_empty() && !self.invitation_file.trim().is_empty() {
                    rooms::read_code(std::path::Path::new(self.invitation_file.trim()))?
                } else {
                    Value32::decode(code)
                        .context("enter an invitation code or select a local invitation file")?
                };
                RoomOperation::Join { room, invite }
            }
            RoomAction::Create => {
                let creation_token = self.creation_token()?;
                let password = (!self.network_password.is_empty())
                    .then(|| std::mem::take(&mut self.network_password));
                RoomOperation::Create {
                    room,
                    creation_token,
                    password,
                }
            }
        };
        self.room_operation(operation)?;
        self.invitation_input.clear();
        self.bootstrap.clear();
        Ok(())
    }

    fn poll_saved(&mut self) {
        if self
            .saved_task
            .as_ref()
            .is_some_and(JoinHandle::is_finished)
        {
            let task = self.saved_task.take().expect("finished credential task");
            match self.runtime.block_on(task) {
                Ok(Ok(SavedResult::Updated(networks))) => self.saved_networks = networks,
                Ok(Ok(SavedResult::Connect(network, password))) => {
                    self.coordinator = network.server;
                    self.network = network.name;
                    self.encryption = network.encryption;
                    self.network_password = password;
                    self.room_action = RoomAction::Join;
                    if let Err(error) = self.quick_connect(false) {
                        self.error(error);
                    }
                }
                Ok(Err(error)) => self.error(error),
                Err(error) => self.error(error.into()),
            }
        }
    }

    fn tray_events(&mut self, ctx: &egui::Context) {
        let tray = self
            .tray
            .get_or_insert_with(|| tray::Tray::new(ctx, &self.runtime));
        let Ok(tray) = tray else { return };
        let actions: Vec<_> = tray.actions.try_iter().collect();
        for action in actions {
            match action {
                tray::Action::Open => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                tray::Action::Disconnect => self.disconnect(),
                tray::Action::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        if !self.quitting && ctx.input(|input| input.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
    }

    fn poll(&mut self) {
        if self
            .connection
            .as_ref()
            .is_some_and(|connection| connection.task.is_finished())
        {
            self.remember_on_connect = None;
            let connection = self.connection.take().expect("finished connection");
            match self.runtime.block_on(connection.task) {
                Ok(Ok(())) => self.feedback = None,
                Ok(Err(error)) => self.error(error),
                Err(error) => self.error(error.into()),
            }
        }
        if self.room_task.as_ref().is_some_and(JoinHandle::is_finished) {
            let task = self.room_task.take().expect("finished room request");
            match self.runtime.block_on(task) {
                Ok(Ok(reply)) => {
                    self.address = Some(reply.address);
                    self.rooms = reply.rooms;
                    if let Some(invite) = reply.invite {
                        self.created_invite = Some(invite.to_string());
                    }
                    self.feedback = None;
                }
                Ok(Err(error)) => self.error(error),
                Err(error) => self.error(error.into()),
            }
        }
    }

    fn connection_status(&self, ui: &mut egui::Ui, status: Option<&SessionStatus>) {
        ui.horizontal(|ui| {
            let (label, color) = match (&self.connection, status) {
                (Some(connection), _) if connection.stop.is_none() => ("Disconnecting", MUTED),
                (Some(_), Some(state)) if state.synchronized => ("Connected", ACCENT),
                (Some(_), Some(_)) => ("Reconnecting", MUTED),
                (Some(_), None) => ("Connecting", MUTED),
                (None, _) => ("Disconnected", MUTED),
            };
            let (indicator, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
            ui.painter().circle_filled(indicator.center(), 4.0, color);
            ui.label(RichText::new(label).color(color).strong());
        });
        if let Some(state) = status.filter(|state| state.address != state.assigned_address) {
            ui.label(RichText::new("Local tunnel IP").color(MUTED));
            ui.label(RichText::new(state.address.to_string()).monospace());
            ui.label(RichText::new("Assigned FerrumNet IP").color(MUTED));
            ui.label(RichText::new(state.assigned_address.to_string()).monospace());
        } else if let Some(address) = status.map(|value| value.address).or(self.address) {
            ui.label(RichText::new(address.to_string()).monospace().size(17.0));
        }
    }

    fn encryption_slider(&mut self, ui: &mut egui::Ui, enabled: bool) {
        let mut mode = u8::from(self.encryption == Encryption::XChaCha20Poly1305);
        let label =
            ui.label(RichText::new(format!("Encryption: {}", self.encryption)).color(MUTED));
        let slider = egui::Slider::new(&mut mode, 0..=1).show_value(false);
        if ui
            .add_enabled(enabled, slider)
            .labelled_by(label.id)
            .on_hover_text("Select the encryption mode configured on the coordinator.")
            .changed()
        {
            self.encryption = if mode == 0 {
                Encryption::WireGuard
            } else {
                Encryption::XChaCha20Poly1305
            };
        }
    }

    fn profile_panel(&mut self, ui: &mut egui::Ui, status: Option<&SessionStatus>) {
        ui.horizontal(|ui| {
            ui.image((self.logo.id(), egui::Vec2::splat(35.0)));
            ui.heading(RichText::new("FerrumNet").size(27.0));
        });
        ui.add_space(16.0);
        ui.label(RichText::new("Connection").strong());
        self.connection_status(ui, status);
        self.encryption_slider(ui, self.connection.is_none());
        ui.add_space(6.0);
        if self.connection.is_some() {
            if ui.button("Disconnect").clicked() {
                self.disconnect();
            }
        } else if ui
            .add_enabled(
                self.loaded && self.room_task.is_none(),
                egui::Button::new("Connect").fill(Color32::from_rgb(37, 91, 79)),
            )
            .clicked()
        {
            self.connect();
        }

        ui.add_space(18.0);
        ui.separator();
        ui.add_space(12.0);
        ui.label(RichText::new("Client profile").strong());
        let locked = self.connection.is_some() || self.room_task.is_some();
        ui.add_enabled_ui(!locked, |ui| {
            if field(ui, "File", &mut self.profile, false).changed() {
                self.loaded = false;
                self.rooms.clear();
                self.address = None;
                self.created_invite = None;
            }
            if ui.button("Open existing profile").clicked() {
                self.open_profile();
            }
            ui.add_space(8.0);
            let coordinator_changed =
                field(ui, "Coordinator URL", &mut self.coordinator, false).changed();
            let name_changed = field(ui, "Device name", &mut self.name, false).changed();
            if coordinator_changed || name_changed {
                self.loaded = false;
                self.rooms.clear();
                self.address = None;
                self.created_invite = None;
            }
        });
    }

    fn saved_panel(&mut self, ui: &mut egui::Ui) {
        if self.saved_networks.is_empty() {
            return;
        }
        let enabled = self.connection.is_none() && self.saved_task.is_none();
        card().show(ui, |ui| {
            ui.heading("Saved networks");
            for network in &self.saved_networks {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&network.name).strong());
                        ui.label(RichText::new(&network.server).color(MUTED));
                    });
                    if ui
                        .add_enabled(enabled, egui::Button::new("Connect"))
                        .clicked()
                    {
                        let network = network.clone();
                        self.saved_task = Some(self.runtime.spawn_blocking(move || {
                            let password = network.password()?;
                            Ok(SavedResult::Connect(network, password))
                        }));
                    }
                    if ui
                        .add_enabled(enabled, egui::Button::new("Forget"))
                        .clicked()
                    {
                        let network = network.clone();
                        self.saved_task =
                            Some(self.runtime.spawn_blocking(move || {
                                network.forget().map(SavedResult::Updated)
                            }));
                    }
                });
            }
        });
    }

    fn quick_panel(&mut self, ui: &mut egui::Ui, status: Option<&SessionStatus>) {
        let width = ui.available_width().min(470.0);
        ui.vertical_centered(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(width, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(width);
                    ui.add_space(18.0);
                    ui.horizontal(|ui| {
                        ui.image((self.logo.id(), egui::Vec2::splat(43.0)));
                        ui.heading(RichText::new("FerrumNet").size(32.0));
                        if self.tray.as_ref().is_some_and(Result::is_ok)
                            && ui.small_button("Minimize to tray").clicked()
                        {
                            ui.ctx()
                                .send_viewport_cmd(egui::ViewportCommand::Visible(false));
                        }
                    });
                    ui.add_space(14.0);
                    card().show(ui, |ui| {
                        let busy = self.connection.is_some();
                        let fields = ui.add_enabled_ui(!busy, |ui| {
                            let previous = self.room_action;
                            ui.horizontal(|ui| {
                                ui.selectable_value(
                                    &mut self.room_action,
                                    RoomAction::Join,
                                    "Join a network",
                                );
                                ui.selectable_value(
                                    &mut self.room_action,
                                    RoomAction::Create,
                                    "Create a network",
                                );
                            });
                            if previous != self.room_action {
                                self.network_password.clear();
                                self.bootstrap.clear();
                                self.feedback = None;
                            }
                            ui.add_space(9.0);
                            field(ui, "Server address", &mut self.coordinator, false);
                            ui.add_space(6.0);
                            field(ui, "Network name", &mut self.network, false);
                            ui.add_space(6.0);
                            let password =
                                field(ui, "Network password", &mut self.network_password, true);
                            if self.room_action == RoomAction::Create {
                                ui.label(RichText::new("Use at least 8 characters.").color(MUTED));
                                ui.collapsing("Server creation token", |ui| {
                                    ui.label(
                                        RichText::new(
                                            "Enter the token if your server requires one.",
                                        )
                                        .color(MUTED),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.bootstrap)
                                            .password(true)
                                            .desired_width(f32::INFINITY),
                                    );
                                });
                            }
                            self.encryption_slider(ui, !busy && self.saved_task.is_none());
                            ui.checkbox(&mut self.remember, "Remember network and password");
                            password
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if busy {
                                if ui
                                    .add_enabled(
                                        self.connection
                                            .as_ref()
                                            .is_some_and(|session| session.stop.is_some()),
                                        egui::Button::new("Disconnect"),
                                    )
                                    .clicked()
                                {
                                    self.disconnect();
                                }
                            } else {
                                let ready = self.saved_task.is_none()
                                    && !self.coordinator.trim().is_empty()
                                    && !self.network.trim().is_empty()
                                    && !self.network_password.is_empty();
                                let enter = fields.inner.lost_focus()
                                    && ui.input(|input| input.key_pressed(egui::Key::Enter));
                                let label = if self.room_action == RoomAction::Create {
                                    "Create and connect"
                                } else {
                                    "Connect"
                                };
                                let submitted = ui
                                    .add_enabled(
                                        ready,
                                        egui::Button::new(label)
                                            .fill(Color32::from_rgb(37, 91, 79)),
                                    )
                                    .clicked()
                                    || (ready && enter);
                                if submitted && let Err(error) = self.quick_connect(self.remember) {
                                    self.error(error);
                                }
                            }
                            self.connection_status(ui, status);
                        });
                    });
                    if let Some((error, message)) = &self.feedback {
                        ui.add_space(10.0);
                        ui.label(RichText::new(message).color(if *error { ALERT } else { ACCENT }));
                    }
                    if !self.saved_networks.is_empty() {
                        ui.add_space(12.0);
                        self.saved_panel(ui);
                    }
                },
            );
        });
        if status.is_some() {
            ui.add_space(18.0);
            self.peer_panel(ui, status);
        }
    }

    fn peer_panel(&mut self, ui: &mut egui::Ui, status: Option<&SessionStatus>) {
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.heading("Peers");
            ui.add_space(7.0);
            match status {
                Some(status) if status.synchronized && !status.peers.is_empty() => {
                    egui::Grid::new("peer-table").num_columns(4).spacing([16.0, 10.0]).striped(true).show(ui, |ui| {
                        for heading in ["Device", "Address", "Path", ""] {
                            ui.label(RichText::new(heading).color(MUTED));
                        }
                        ui.end_row();
                        for peer in &status.peers {
                            ui.label(RichText::new(&peer.name).strong());
                            ui.label(RichText::new(peer.address.to_string()).monospace());
                            let (path, color) = match peer.path {
                                PeerPath::Direct => ("Direct", ACCENT),
                                PeerPath::Relay => ("DERP", Color32::from_rgb(255, 203, 121)),
                                PeerPath::Searching => ("Searching", MUTED),
                            };
                            ui.label(RichText::new(path).color(color));
                            if ui.small_button("Copy IP").clicked() {
                                ui.ctx().copy_text(peer.address.to_string());
                            }
                            ui.end_row();
                        }
                    });
                }
                Some(status) if status.synchronized => {
                    ui.label(RichText::new("No other devices online in your rooms.").color(MUTED));
                }
                _ => {
                    ui.label(RichText::new("Connect to see devices in your rooms.").color(MUTED));
                }
            }
            if let Some(status) = status && status.address != status.assigned_address {
                ui.add_space(8.0);
                ui.label(RichText::new("Windows is using local addresses to avoid existing VPN routes. Use the peer addresses shown here.").color(MUTED));
            }
        });
    }

    fn room_panel(&mut self, ui: &mut egui::Ui) {
        card().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Rooms");
                if ui
                    .add_enabled(
                        self.loaded && self.room_task.is_none(),
                        egui::Button::new("Refresh"),
                    )
                    .clicked()
                    && let Err(error) = self.room_operation(RoomOperation::List)
                {
                    self.error(error);
                }
            });
            for room in self.rooms.clone() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&room).strong());
                    if room != "default"
                        && ui
                            .add_enabled(
                                self.room_task.is_none(),
                                egui::Button::new("Leave").small(),
                            )
                            .clicked()
                        && let Err(error) = self.room_operation(RoomOperation::Leave { room })
                    {
                        self.error(error);
                    }
                });
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.room_action, RoomAction::Join, "Join a room");
                ui.selectable_value(&mut self.room_action, RoomAction::Create, "Create a room");
            });
            ui.separator();
            field(ui, "Room name", &mut self.room, false);
            match self.room_action {
                RoomAction::Join => {
                    field(ui, "Invitation code", &mut self.invitation_input, true);
                    ui.collapsing("Use an invitation file", |ui| {
                        field(ui, "Invitation file path", &mut self.invitation_file, false);
                    });
                }
                RoomAction::Create => {
                    field(
                        ui,
                        "Network password (optional)",
                        &mut self.network_password,
                        true,
                    );
                    field(
                        ui,
                        "Creation token for an unenrolled device",
                        &mut self.bootstrap,
                        true,
                    );
                }
            }
            let action = if self.room_action == RoomAction::Join {
                "Join room"
            } else {
                "Create room"
            };
            ui.add_space(6.0);
            if ui
                .add_enabled(self.room_task.is_none(), egui::Button::new(action))
                .clicked()
                && let Err(error) = self.submit_room()
            {
                self.error(error);
            }
            if let Some(invite) = &self.created_invite {
                ui.add_space(5.0);
                if ui.button("Copy invitation").clicked() {
                    ui.ctx().copy_text(invite.clone());
                    self.feedback = Some((false, "Invitation copied".into()));
                }
            }
        });
    }
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tray_events(ctx);
        self.poll();
        self.poll_saved();
        if self.connection.is_some() || self.room_task.is_some() || self.saved_task.is_some() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        let status = self
            .connection
            .as_ref()
            .and_then(|connection| connection.status.borrow().clone());
        if status.as_ref().is_some_and(|status| status.synchronized)
            && let Some((network, password)) = self.remember_on_connect.take()
        {
            self.saved_task = Some(
                self.runtime
                    .spawn_blocking(move || network.remember(&password).map(SavedResult::Updated)),
            );
        }
        if !self.advanced && status.is_some() {
            self.room_action = RoomAction::Join;
        }
        if self.advanced {
            egui::SidePanel::left("profile")
                .resizable(false)
                .exact_width(255.0)
                .frame(Frame::new().fill(PANEL).inner_margin(Margin::same(18)))
                .show(ctx, |ui| self.profile_panel(ui, status.as_ref()));
        }
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BACKGROUND).inner_margin(Margin::same(20)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    if !self.advanced {
                        self.quick_panel(ui, status.as_ref());
                        return;
                    }
                    self.peer_panel(ui, status.as_ref());
                    ui.add_space(12.0);
                    self.room_panel(ui);
                    if let Some((error, message)) = &self.feedback {
                        ui.add_space(10.0);
                        ui.label(RichText::new(message).color(if *error { ALERT } else { ACCENT }));
                    }
                });
            });
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        self.disconnect();
        if let Some(connection) = self.connection.take() {
            let _ = self.runtime.block_on(connection.task);
        }
    }
}

async fn cancellation(cancelled: oneshot::Receiver<()>) -> Result<()> {
    let _ = cancelled.await;
    Ok(())
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, secret: bool) -> egui::Response {
    ui.label(RichText::new(label).color(MUTED));
    ui.add(
        egui::TextEdit::singleline(value)
            .password(secret)
            .desired_width(f32::INFINITY)
            .font(TextStyle::Body),
    )
}

fn card() -> Frame {
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(10.0)
        .inner_margin(Margin::same(16))
}

fn style(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BACKGROUND;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = BACKGROUND;
    visuals.selection.bg_fill = Color32::from_rgb(38, 89, 84);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(36, 51, 70);
    visuals.widgets.noninteractive.fg_stroke.color = Color32::from_rgb(220, 232, 247);
    visuals.widgets.inactive.fg_stroke.color = Color32::from_rgb(216, 229, 244);
    ctx.set_visuals(visuals);
    ctx.style_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 7.0);
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(20.0));
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(14.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(14.0));
    });
}
