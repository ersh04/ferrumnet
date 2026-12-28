//! Native tray controls that wake the desktop window's event loop.

use std::sync::mpsc::{self, Receiver, Sender};

use anyhow::{Context, Result};
use eframe::egui;

use super::branding;

#[derive(Clone, Copy)]
pub(super) enum Action {
    Open,
    Disconnect,
    Quit,
}

struct Events {
    actions: Sender<Action>,
    context: egui::Context,
}

impl Events {
    fn send(&self, action: Action) {
        let _ = self.actions.send(action);
        self.context.request_repaint();
    }
}

pub(super) struct Tray {
    pub actions: Receiver<Action>,
    #[cfg(target_os = "linux")]
    _icon: ksni::Handle<LinuxTray>,
    #[cfg(not(target_os = "linux"))]
    _icon: tray_icon::TrayIcon,
}

impl Tray {
    pub fn new(context: &egui::Context, runtime: &tokio::runtime::Runtime) -> Result<Self> {
        let (actions, receiver) = mpsc::channel();
        let events = Events {
            actions,
            context: context.clone(),
        };
        #[cfg(target_os = "linux")]
        let icon = {
            use ksni::TrayMethods;
            runtime
                .block_on(LinuxTray(events).spawn())
                .context("register the Linux system tray")?
        };
        #[cfg(not(target_os = "linux"))]
        let icon = {
            let _ = runtime;
            native_tray(events)?
        };
        Ok(Self {
            actions: receiver,
            _icon: icon,
        })
    }
}

#[cfg(target_os = "linux")]
struct LinuxTray(Events);

#[cfg(target_os = "linux")]
impl ksni::Tray for LinuxTray {
    fn id(&self) -> String {
        "ferrumnet".into()
    }
    fn title(&self) -> String {
        "FerrumNet".into()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        [32, 64]
            .map(|size| {
                let mut pixels = branding::icon(size);
                // StatusNotifierItem pixmaps use ARGB byte order.
                for pixel in pixels.as_chunks_mut::<4>().0 {
                    pixel.rotate_right(1);
                }
                ksni::Icon {
                    width: size as i32,
                    height: size as i32,
                    data: pixels,
                }
            })
            .into()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.0.send(Action::Open);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        [
            ("Open FerrumNet", Action::Open),
            ("Disconnect", Action::Disconnect),
            ("Quit", Action::Quit),
        ]
        .into_iter()
        .map(|(label, action)| {
            StandardItem {
                label: label.into(),
                activate: Box::new(move |tray: &mut Self| tray.0.send(action)),
                ..Default::default()
            }
            .into()
        })
        .collect()
    }
}

#[cfg(not(target_os = "linux"))]
fn native_tray(events: Events) -> Result<tray_icon::TrayIcon> {
    use tray_icon::{
        Icon, TrayIconBuilder,
        menu::{Menu, MenuEvent, MenuItem},
    };

    let menu = Menu::new();
    let open = MenuItem::new("Open FerrumNet", true, None);
    let disconnect = MenuItem::new("Disconnect", true, None);
    let quit = MenuItem::new("Quit", true, None);
    menu.append_items(&[&open, &disconnect, &quit])?;
    let icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("FerrumNet")
        .with_icon(Icon::from_rgba(branding::icon(32), 32, 32)?)
        .build()
        .context("register the system tray icon")?;
    let (open, disconnect, quit) = (
        open.id().clone(),
        disconnect.id().clone(),
        quit.id().clone(),
    );
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
        if event.id == open {
            events.send(Action::Open);
        } else if event.id == disconnect {
            events.send(Action::Disconnect);
        } else if event.id == quit {
            events.send(Action::Quit);
        }
    })));
    Ok(icon)
}
