// SPDX-License-Identifier: GPL-3.0-or-later

use cosmic::cosmic_config::{Config, ConfigGet, ConfigSet};

pub const APP_ID: &str = "io.github.ilikehamradio.CosmicAppletNetworkPlus";
const VERSION: u64 = 1;
const NOTIFICATIONS: &str = "notifications";

/// Whether to notify about connections coming up, going down and failing.
/// On unless turned off.
pub fn notifications_enabled() -> bool {
    Config::new(APP_ID, VERSION)
        .ok()
        .and_then(|config| config.get::<bool>(NOTIFICATIONS).ok())
        .unwrap_or(true)
}

pub fn set_notifications_enabled(enabled: bool) {
    match Config::new(APP_ID, VERSION) {
        Ok(config) => {
            if let Err(e) = config.set(NOTIFICATIONS, enabled) {
                tracing::warn!("saving the notifications setting: {e}");
            }
        }
        Err(e) => tracing::warn!("opening the applet's config: {e}"),
    }
}
