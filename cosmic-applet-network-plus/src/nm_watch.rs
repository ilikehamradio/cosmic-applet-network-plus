// SPDX-License-Identifier: GPL-3.0-or-later

//! Watches NetworkManager's per-connection and per-device state signals.
//!
//! `nmrs`'s event stream only reports that the *list* of active connections
//! or a device changed. A VPN going from "activating" to "activated" changes
//! neither, so the applet never learned that a VPN finished (or failed)
//! connecting. This module subscribes to the signals that carry the actual
//! state and the reason for it:
//!
//! - `org.freedesktop.NetworkManager.Connection.Active.StateChanged (u state, u reason)`
//! - `org.freedesktop.NetworkManager.VPN.Connection.VpnStateChanged (u state, u reason)`
//! - `org.freedesktop.NetworkManager.Device.StateChanged (u new, u old, u reason)`
//!
//! Signals arrive with an object path; the watcher resolves active-connection
//! paths to connection UUIDs and device paths to interface names, caching both
//! so the answer is still known after NetworkManager removes the object.

use std::collections::HashMap;

use futures::{Stream, StreamExt, stream::select_all};
use zbus::{
    Connection, MatchRule, MessageStream,
    message::Type,
    zvariant::{OwnedObjectPath, OwnedValue},
};

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const AC_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const VPN_IFACE: &str = "org.freedesktop.NetworkManager.VPN.Connection";
const DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";
const LOGIN_IFACE: &str = "org.freedesktop.login1.Manager";

#[derive(Debug, Clone)]
pub enum WatchEvent {
    /// `NMActiveConnectionState` and `NMActiveConnectionStateReason` codes
    Active {
        uuid: String,
        state: u32,
        reason: u32,
    },
    /// `NMVpnConnectionState` and `NMVpnConnectionStateReason` codes
    Vpn {
        uuid: String,
        state: u32,
        reason: u32,
    },
    /// `NMDeviceState` and `NMDeviceStateReason` codes
    Device { interface: String, state: u32 },
    /// The machine woke from suspend (logind's `PrepareForSleep(false)`)
    Resumed,
}

/// Streams [`WatchEvent`]s until the system bus connection closes.
pub fn watch() -> impl Stream<Item = WatchEvent> {
    async_fn_stream::fn_stream(|emitter| async move {
        let conn = match Connection::system().await {
            Ok(conn) => conn,
            Err(e) => {
                tracing::warn!("network state watcher: system bus: {e}");
                return;
            }
        };

        let rules = [
            (AC_IFACE, "StateChanged", None),
            (VPN_IFACE, "VpnStateChanged", None),
            (DEVICE_IFACE, "StateChanged", None),
            // New active connections, so their UUIDs are cached while the
            // objects still exist
            (PROPS_IFACE, "PropertiesChanged", Some(NM_PATH)),
            (LOGIN_IFACE, "PrepareForSleep", None),
        ];
        let mut streams = Vec::with_capacity(rules.len());
        for (interface, member, path) in rules {
            let mut builder = MatchRule::builder()
                .msg_type(Type::Signal)
                .interface(interface)
                .and_then(|b| b.member(member));
            if let Some(path) = path {
                builder = builder.and_then(|b| b.path(path));
            }
            let stream = match builder {
                Ok(builder) => MessageStream::for_match_rule(builder.build(), &conn, None).await,
                Err(e) => Err(e),
            };
            match stream {
                Ok(stream) => streams.push(stream),
                Err(e) => tracing::warn!("network state watcher: {interface}.{member}: {e}"),
            }
        }

        let mut resolver = Resolver {
            conn: conn.clone(),
            uuids: HashMap::new(),
            interfaces: HashMap::new(),
        };
        resolver.cache_active_connections().await;

        let mut signals = select_all(streams);
        while let Some(msg) = signals.next().await {
            let Ok(msg) = msg else { continue };
            let header = msg.header();
            let (Some(path), Some(interface), Some(member)) =
                (header.path(), header.interface(), header.member())
            else {
                continue;
            };
            let path = OwnedObjectPath::from(path.to_owned());
            let body = msg.body();

            let event = match (interface.as_str(), member.as_str()) {
                (AC_IFACE, "StateChanged") => {
                    let Ok((state, reason)) = body.deserialize::<(u32, u32)>() else {
                        continue;
                    };
                    let Some(uuid) = resolver.uuid(&path).await else {
                        continue;
                    };
                    // The object goes away after it deactivates
                    if state >= 4 {
                        resolver.uuids.remove(&path);
                    }
                    WatchEvent::Active {
                        uuid,
                        state,
                        reason,
                    }
                }
                (VPN_IFACE, "VpnStateChanged") => {
                    let Ok((state, reason)) = body.deserialize::<(u32, u32)>() else {
                        continue;
                    };
                    let Some(uuid) = resolver.uuid(&path).await else {
                        continue;
                    };
                    WatchEvent::Vpn {
                        uuid,
                        state,
                        reason,
                    }
                }
                (DEVICE_IFACE, "StateChanged") => {
                    let Ok((state, _old, _reason)) = body.deserialize::<(u32, u32, u32)>() else {
                        continue;
                    };
                    let Some(interface) = resolver.interface(&path).await else {
                        continue;
                    };
                    WatchEvent::Device { interface, state }
                }
                (LOGIN_IFACE, "PrepareForSleep") => match body.deserialize::<bool>() {
                    Ok(false) => WatchEvent::Resumed,
                    _ => continue,
                },
                (PROPS_IFACE, "PropertiesChanged") => {
                    if let Ok((_, changed, _)) =
                        body.deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
                        && changed.contains_key("ActiveConnections")
                    {
                        resolver.cache_active_connections().await;
                    }
                    continue;
                }
                _ => continue,
            };
            emitter.emit(event).await;
        }
    })
}

struct Resolver {
    conn: Connection,
    uuids: HashMap<OwnedObjectPath, String>,
    interfaces: HashMap<OwnedObjectPath, String>,
}

impl Resolver {
    async fn property<T>(&self, path: &OwnedObjectPath, interface: &str, name: &str) -> Option<T>
    where
        T: TryFrom<OwnedValue>,
    {
        let reply = self
            .conn
            .call_method(
                Some(NM),
                path.as_ref(),
                Some(PROPS_IFACE),
                "Get",
                &(interface, name),
            )
            .await
            .ok()?;
        let value: OwnedValue = reply.body().deserialize().ok()?;
        // `Get` wraps the value in a variant
        let value = match zbus::zvariant::Value::from(value.clone()) {
            zbus::zvariant::Value::Value(inner) => OwnedValue::try_from(*inner).ok()?,
            _ => value,
        };
        T::try_from(value).ok()
    }

    async fn uuid(&mut self, path: &OwnedObjectPath) -> Option<String> {
        if let Some(uuid) = self.uuids.get(path) {
            return Some(uuid.clone());
        }
        let uuid: String = self.property(path, AC_IFACE, "Uuid").await?;
        self.uuids.insert(path.clone(), uuid.clone());
        Some(uuid)
    }

    async fn interface(&mut self, path: &OwnedObjectPath) -> Option<String> {
        if let Some(interface) = self.interfaces.get(path) {
            return Some(interface.clone());
        }
        let interface: String = self.property(path, DEVICE_IFACE, "Interface").await?;
        self.interfaces.insert(path.clone(), interface.clone());
        Some(interface)
    }

    async fn cache_active_connections(&mut self) {
        let path = OwnedObjectPath::try_from(NM_PATH).expect("valid path");
        let Some(active) = self
            .property::<Vec<OwnedObjectPath>>(&path, NM, "ActiveConnections")
            .await
        else {
            return;
        };
        for path in active {
            let _ = self.uuid(&path).await;
        }
    }
}
