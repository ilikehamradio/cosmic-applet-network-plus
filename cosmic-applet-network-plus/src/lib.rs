// SPDX-License-Identifier: GPL-3.0-or-later

mod agent;
mod app;
mod auth_dialog;
mod config;
mod details;
mod hotspot;
mod keyring;
mod localize;
mod modem;
mod nm_watch;
mod notify;
mod share;

use crate::localize::localize;

pub fn run() -> cosmic::iced::Result {
    localize();
    app::run()
}
