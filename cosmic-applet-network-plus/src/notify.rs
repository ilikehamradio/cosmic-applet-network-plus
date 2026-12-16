// SPDX-License-Identifier: GPL-3.0-or-later

//! Desktop notifications (`org.freedesktop.Notifications`): what to notify
//! about, when to stay quiet, and the D-Bus plumbing, including the buttons
//! the user clicks in a notification.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use futures::{Stream, StreamExt};
use zbus::{Connection, MatchRule, MessageStream, message::Type, zvariant::Value};

const DEST: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const IFACE: &str = "org.freedesktop.Notifications";

/// How long to stay quiet after the applet starts or the machine resumes,
/// while connections come back up on their own (Plasma does the same).
pub const QUIET_PERIOD: Duration = Duration::from_secs(10);

/// What a notification button does
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Open the sign-in page of a captive portal
    SignIn(String),
    /// Open the applet's popup (e.g. to enter a password)
    OpenPopup,
    /// Try a VPN again
    RetryVpn(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub summary: String,
    pub body: String,
    pub icon: &'static str,
    /// The button, and its label
    pub action: Option<(Action, String)>,
    /// Replaces the earlier notification with the same tag
    pub tag: String,
}

/// Decides whether notifications may be shown now
#[derive(Debug, Clone)]
pub struct Quiet {
    until: Instant,
}

impl Default for Quiet {
    fn default() -> Self {
        Self::starting_at(Instant::now())
    }
}

impl Quiet {
    pub fn starting_at(now: Instant) -> Self {
        Self {
            until: now + QUIET_PERIOD,
        }
    }

    /// The machine resumed: connections are about to come back up
    pub fn resumed_at(&mut self, now: Instant) {
        self.until = self.until.max(now + QUIET_PERIOD);
    }

    pub fn is_quiet_at(&self, now: Instant) -> bool {
        now < self.until
    }
}

/// Sends notifications and remembers which button of which notification
/// does what.
#[derive(Debug, Default)]
pub struct Notifier {
    /// Notification ids by tag, so a later note replaces an earlier one
    ids: HashMap<String, u32>,
    actions: HashMap<u32, Action>,
}

impl Notifier {
    pub fn previous_id(&self, tag: &str) -> u32 {
        self.ids.get(tag).copied().unwrap_or(0)
    }

    pub fn sent(&mut self, tag: String, id: u32, action: Option<Action>) {
        if let Some(old) = self.ids.insert(tag, id) {
            self.actions.remove(&old);
        }
        if let Some(action) = action {
            self.actions.insert(id, action);
        }
    }

    /// The action of a clicked button
    pub fn invoked(&mut self, id: u32) -> Option<Action> {
        self.actions.remove(&id)
    }

    pub fn closed(&mut self, id: u32) {
        self.actions.remove(&id);
        self.ids.retain(|_, v| *v != id);
    }
}

/// The key the action button is sent under. "default" also makes clicking
/// the notification itself run it.
pub const ACTION_KEY: &str = "default";

/// Shows a notification, replacing `replaces` when not 0, and returns its id.
pub async fn send(note: &Note, replaces: u32) -> zbus::Result<u32> {
    let conn = Connection::session().await?;
    let actions: Vec<&str> = note
        .action
        .as_ref()
        .map(|(_, label)| vec![ACTION_KEY, label.as_str()])
        .unwrap_or_default();
    let hints: HashMap<&str, Value<'_>> = HashMap::from([
        (
            "desktop-entry",
            Value::from("io.github.ilikehamradio.CosmicAppletNetworkPlus"),
        ),
        ("category", Value::from("network")),
    ]);
    let reply = conn
        .call_method(
            Some(DEST),
            PATH,
            Some(IFACE),
            "Notify",
            &(
                crate::fl!("network"),
                replaces,
                note.icon,
                note.summary.as_str(),
                note.body.as_str(),
                actions,
                hints,
                -1i32,
            ),
        )
        .await?;
    reply.body().deserialize()
}

#[derive(Debug, Clone)]
pub enum Signal {
    ActionInvoked(u32),
    Closed(u32),
}

/// Buttons clicked in, and closings of, notifications.
pub fn signals() -> impl Stream<Item = Signal> {
    async_fn_stream::fn_stream(|emitter| async move {
        let Ok(conn) = Connection::session().await else {
            return;
        };
        let rule = |member: &'static str| {
            MatchRule::builder()
                .msg_type(Type::Signal)
                .interface(IFACE)
                .and_then(|b| b.member(member))
                .map(|b| b.build())
        };
        let (Ok(invoked), Ok(closed)) = (rule("ActionInvoked"), rule("NotificationClosed")) else {
            return;
        };
        let (Ok(invoked), Ok(closed)) = (
            MessageStream::for_match_rule(invoked, &conn, None).await,
            MessageStream::for_match_rule(closed, &conn, None).await,
        ) else {
            return;
        };
        let mut messages = futures::stream::select(invoked, closed);
        while let Some(Ok(msg)) = messages.next().await {
            let header = msg.header();
            let signal = match header.member().map(|m| m.as_str()) {
                Some("ActionInvoked") => match msg.body().deserialize::<(u32, String)>() {
                    Ok((id, _key)) => Signal::ActionInvoked(id),
                    Err(_) => continue,
                },
                Some("NotificationClosed") => match msg.body().deserialize::<(u32, u32)>() {
                    Ok((id, _reason)) => Signal::Closed(id),
                    Err(_) => continue,
                },
                _ => continue,
            };
            emitter.emit(signal).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_after_start_and_resume() {
        let start = Instant::now();
        let mut quiet = Quiet::starting_at(start);
        assert!(quiet.is_quiet_at(start));
        assert!(quiet.is_quiet_at(start + Duration::from_secs(9)));
        assert!(!quiet.is_quiet_at(start + QUIET_PERIOD));

        let resume = start + Duration::from_secs(60);
        quiet.resumed_at(resume);
        assert!(quiet.is_quiet_at(resume + Duration::from_secs(5)));
        assert!(!quiet.is_quiet_at(resume + QUIET_PERIOD));
    }

    #[test]
    fn resume_never_shortens_quiet() {
        let start = Instant::now();
        let mut quiet = Quiet::starting_at(start);
        quiet.resumed_at(start - Duration::from_secs(30));
        assert!(quiet.is_quiet_at(start + Duration::from_secs(9)));
    }

    #[test]
    fn notifier_tracks_actions_and_replacement() {
        let mut notifier = Notifier::default();
        assert_eq!(notifier.previous_id("vpn:a"), 0);
        notifier.sent("vpn:a".into(), 7, Some(Action::RetryVpn("a".into())));
        assert_eq!(notifier.previous_id("vpn:a"), 7);

        // Replaced: the old button no longer does anything
        notifier.sent("vpn:a".into(), 8, None);
        assert_eq!(notifier.invoked(7), None);
        assert_eq!(notifier.previous_id("vpn:a"), 8);

        notifier.sent("portal".into(), 9, Some(Action::SignIn("http://x".into())));
        assert_eq!(notifier.invoked(9), Some(Action::SignIn("http://x".into())));
        // Each click runs once
        assert_eq!(notifier.invoked(9), None);

        notifier.sent("pw".into(), 10, Some(Action::OpenPopup));
        notifier.closed(10);
        assert_eq!(notifier.invoked(10), None);
        assert_eq!(notifier.previous_id("pw"), 0);
    }

    /// Shows a real notification. Look for it on screen.
    #[tokio::test]
    #[ignore = "shows a notification on the desktop"]
    async fn live_notification() {
        let id = send(
            &Note {
                summary: "cosmic-applet-network test".into(),
                body: "A test notification from the network applet's tests".into(),
                icon: "network-wireless-symbolic",
                action: None,
                tag: "test".into(),
            },
            0,
        )
        .await
        .unwrap();
        assert!(id > 0);
    }
}
