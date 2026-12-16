// SPDX-License-Identifier: GPL-3.0-or-later

//! Loading and saving connections over NetworkManager's D-Bus API.
//!
//! `Update` replaces a connection whole, secrets included: anything left out
//! is deleted. So connections are loaded with their secrets merged in, and
//! saved the same way. Secrets come from `GetSecrets`, which never prompts.

use std::collections::HashMap;

use zbus::{
    Connection,
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue},
};

use crate::value::{self, Dict, Settings};

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS: &str = "org.freedesktop.NetworkManager.Settings";
const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// Settings that can hold secrets
pub const SECRET_SETTINGS: &[&str] = &[
    "802-11-wireless-security",
    "802-1x",
    "wireguard",
    "vpn",
    "gsm",
    "cdma",
    "pppoe",
    "adsl",
];

/// `Update2` flags
pub const TO_DISK: u32 = 0x1;
pub const IN_MEMORY: u32 = 0x2;

pub type Result<T> = std::result::Result<T, String>;

fn error(e: zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, Some(detail), _) => format!("{detail} ({name})"),
        other => other.to_string(),
    }
}

/// A saved connection in the list
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub uuid: String,
    pub name: String,
    pub connection_type: String,
}

/// A connection loaded for editing
#[derive(Debug)]
pub struct Loaded {
    pub path: OwnedObjectPath,
    /// Settings with secrets merged in
    pub settings: Settings,
}

impl Clone for Loaded {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            settings: clone_settings(&self.settings),
        }
    }
}

pub fn clone_settings(settings: &Settings) -> Settings {
    settings
        .iter()
        .map(|(name, dict)| (name.clone(), clone_dict(dict)))
        .collect()
}

fn clone_dict(dict: &Dict) -> Dict {
    dict.iter()
        .filter_map(|(k, v)| Some((k.clone(), v.try_clone().ok()?)))
        .collect()
}

/// Adds secrets to settings. WireGuard peers are matched by public key,
/// since their secrets come as a peer list of their own.
pub fn merge_secrets(settings: &mut Settings, secrets: &Settings) {
    for (name, entries) in secrets {
        let target = settings.entry(name.clone()).or_default();
        for (key, secret) in entries {
            if name == "wireguard" && key == "peers" {
                merge_peers(target, secret);
            } else if let Ok(secret) = secret.try_clone() {
                target.insert(key.clone(), secret);
            }
        }
    }
}

fn merge_peers(target: &mut Dict, secret: &OwnedValue) {
    let secret_peers = value::dicts_of(secret);
    let Some(peers) = target.get("peers") else {
        return;
    };
    let mut peers = value::dicts_of(peers);
    for peer in &mut peers {
        let key = value::from_dict::<String>(peer, "public-key");
        let found = secret_peers
            .iter()
            .find(|s| value::from_dict::<String>(s, "public-key") == key);
        if let Some(found) = found {
            for (k, v) in found {
                if k != "public-key"
                    && let Ok(v) = v.try_clone()
                {
                    peer.insert(k.clone(), v);
                }
            }
        }
    }
    target.insert("peers".to_owned(), value::dicts_value(peers));
}

pub struct Nm {
    conn: Connection,
}

impl Nm {
    pub async fn new() -> Result<Self> {
        Ok(Self {
            conn: Connection::system().await.map_err(error)?,
        })
    }

    async fn call<B, R>(&self, path: &str, iface: &str, method: &str, body: &B) -> Result<R>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
        R: for<'d> serde::Deserialize<'d> + zbus::zvariant::Type,
    {
        let reply = self
            .conn
            .call_method(Some(NM), path, Some(iface), method, body)
            .await
            .map_err(error)?;
        reply.body().deserialize::<R>().map_err(|e| e.to_string())
    }

    pub async fn path_of(&self, uuid: &str) -> Result<OwnedObjectPath> {
        self.call(SETTINGS_PATH, SETTINGS, "GetConnectionByUuid", &(uuid,))
            .await
    }

    async fn settings_at(&self, path: &OwnedObjectPath) -> Result<Settings> {
        self.call(path.as_str(), CONNECTION, "GetSettings", &())
            .await
    }

    pub async fn list(&self) -> Result<Vec<Summary>> {
        let paths: Vec<OwnedObjectPath> = self
            .call(SETTINGS_PATH, SETTINGS, "ListConnections", &())
            .await?;
        let mut list = Vec::with_capacity(paths.len());
        for path in &paths {
            // One that vanished meanwhile is skipped
            let Ok(settings) = self.settings_at(path).await else {
                continue;
            };
            let get = |key| value::get::<String>(&settings, "connection", key).unwrap_or_default();
            list.push(Summary {
                uuid: get("uuid"),
                name: get("id"),
                connection_type: get("type"),
            });
        }
        list.sort_by(|a, b| {
            a.connection_type
                .cmp(&b.connection_type)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(list)
    }

    pub async fn load(&self, uuid: &str) -> Result<Loaded> {
        let path = self.path_of(uuid).await?;
        let mut settings = self.settings_at(&path).await?;
        let present: Vec<&str> = SECRET_SETTINGS
            .iter()
            .copied()
            .filter(|name| settings.contains_key(*name))
            .collect();
        for name in present {
            // None saved, or none to be had without asking: nothing to keep
            if let Ok(secrets) = self
                .call::<_, Settings>(path.as_str(), CONNECTION, "GetSecrets", &(name,))
                .await
            {
                merge_secrets(&mut settings, &secrets);
            }
        }
        Ok(Loaded { path, settings })
    }

    pub async fn save(
        &self,
        path: &OwnedObjectPath,
        settings: &Settings,
        flags: u32,
    ) -> Result<()> {
        let args: HashMap<String, OwnedValue> = HashMap::new();
        let _: HashMap<String, OwnedValue> = self
            .call(
                path.as_str(),
                CONNECTION,
                "Update2",
                &(settings, flags, args),
            )
            .await?;
        Ok(())
    }

    pub async fn delete(&self, path: &OwnedObjectPath) -> Result<()> {
        self.call::<_, ()>(path.as_str(), CONNECTION, "Delete", &())
            .await
    }

    /// Whether the connection is up or coming up
    pub async fn is_active(&self, uuid: &str) -> Result<bool> {
        let active: OwnedValue = self
            .call(NM_PATH, PROPERTIES, "Get", &(NM, "ActiveConnections"))
            .await?;
        let paths = Vec::<OwnedObjectPath>::try_from(active).map_err(|e| e.to_string())?;
        for path in paths {
            let id: std::result::Result<OwnedValue, _> = self
                .call(
                    path.as_str(),
                    PROPERTIES,
                    "Get",
                    &("org.freedesktop.NetworkManager.Connection.Active", "Uuid"),
                )
                .await;
            if id.ok().and_then(|v| String::try_from(v).ok()).as_deref() == Some(uuid) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Activates the connection again, so saved changes take effect
    pub async fn reconnect(&self, path: &OwnedObjectPath) -> Result<()> {
        let any = ObjectPath::from_static_str_unchecked("/");
        let _: OwnedObjectPath = self
            .call(
                NM_PATH,
                NM,
                "ActivateConnection",
                &(path.as_ref(), any.clone(), any),
            )
            .await?;
        Ok(())
    }

    /// Adds a connection that lives only in memory, for tests
    #[cfg(test)]
    pub async fn add_unsaved(&self, settings: &Settings) -> Result<OwnedObjectPath> {
        self.call(
            SETTINGS_PATH,
            SETTINGS,
            "AddConnectionUnsaved",
            &(settings,),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::form::Form;
    use crate::value::{owned, set};

    #[test]
    fn secrets_merge_into_their_settings() {
        let mut settings = Settings::new();
        set(
            &mut settings,
            "802-11-wireless-security",
            "key-mgmt",
            "wpa-psk",
        );
        let mut secrets = Settings::new();
        set(&mut secrets, "802-11-wireless-security", "psk", "pass");
        merge_secrets(&mut settings, &secrets);
        assert_eq!(
            value::get::<String>(&settings, "802-11-wireless-security", "psk").as_deref(),
            Some("pass")
        );
        assert_eq!(settings["802-11-wireless-security"].len(), 2);
    }

    #[test]
    fn wireguard_peer_secrets_merge_by_key() {
        let peer = |key: &str, extra: Option<(&str, &str)>| -> Dict {
            let mut d: Dict = [("public-key".to_owned(), owned(key))]
                .into_iter()
                .collect();
            if let Some((k, v)) = extra {
                d.insert(k.to_owned(), owned(v));
            }
            d
        };
        let mut settings = Settings::new();
        settings.entry("wireguard".into()).or_default().insert(
            "peers".into(),
            value::dicts_value(vec![
                peer("A", Some(("endpoint", "a:1"))),
                peer("B", Some(("endpoint", "b:1"))),
            ]),
        );
        let mut secrets = Settings::new();
        secrets.entry("wireguard".into()).or_default().insert(
            "peers".into(),
            value::dicts_value(vec![peer("B", Some(("preshared-key", "psk-b")))]),
        );
        set(&mut secrets, "wireguard", "private-key", "priv");
        merge_secrets(&mut settings, &secrets);
        let peers = value::dicts(&settings, "wireguard", "peers");
        assert_eq!(peers.len(), 2);
        assert!(!peers[0].contains_key("preshared-key"));
        assert_eq!(
            value::from_dict::<String>(&peers[1], "preshared-key").as_deref(),
            Some("psk-b")
        );
        assert_eq!(
            value::from_dict::<String>(&peers[1], "endpoint").as_deref(),
            Some("b:1")
        );
        assert_eq!(
            value::get::<String>(&settings, "wireguard", "private-key").as_deref(),
            Some("priv")
        );
    }

    /// Every saved connection reads into the form and back unchanged.
    /// Read-only; secrets are loaded but never printed.
    #[tokio::test]
    #[ignore = "reads the system's connections"]
    async fn live_connections_round_trip() {
        let nm = Nm::new().await.unwrap();
        let list = nm.list().await.unwrap();
        assert!(!list.is_empty());
        for summary in &list {
            let loaded = nm.load(&summary.uuid).await.unwrap();
            let form = Form::from_settings(&loaded.settings);
            let saved = form
                .apply(&loaded.settings, "nobody")
                .unwrap_or_else(|p| panic!("{}: {p:?}", summary.connection_type));
            assert_eq!(
                saved.len(),
                loaded.settings.len(),
                "{}",
                summary.connection_type
            );
            for (name, dict) in &loaded.settings {
                for (key, v) in dict {
                    assert!(
                        saved[name].get(key) == Some(v),
                        "{} changed {name}.{key}",
                        summary.connection_type
                    );
                }
            }
            println!(
                "{} ({}): pages {:?}",
                summary.uuid, summary.connection_type, form.pages
            );
        }
    }

    /// Edits and saves a throwaway in-memory connection through
    /// NetworkManager, reads it back, and deletes it.
    #[tokio::test]
    #[ignore = "adds and removes a temporary connection"]
    async fn live_edit_and_save() {
        let nm = Nm::new().await.unwrap();
        let uuid = "c0ffee00-0000-4000-8000-0000c0ffee01";
        let user = std::env::var("USER").unwrap();
        let mut settings = Settings::new();
        set(
            &mut settings,
            "connection",
            "id",
            "cosmic-connection-editor test",
        );
        set(&mut settings, "connection", "uuid", uuid);
        set(&mut settings, "connection", "type", "802-3-ethernet");
        set(&mut settings, "connection", "autoconnect", false);
        // Bound to a device that does not exist, and to this user alone
        set(&mut settings, "connection", "interface-name", "ccetest0");
        set(
            &mut settings,
            "connection",
            "permissions",
            vec![format!("user:{user}:")],
        );
        set(&mut settings, "ipv4", "method", "auto");
        set(&mut settings, "ipv6", "method", "auto");
        // Left by a run that panicked before cleaning up
        if let Ok(stale) = nm.path_of(uuid).await {
            nm.delete(&stale).await.unwrap();
        }
        let path = nm.add_unsaved(&settings).await.unwrap();

        let result = async {
            let loaded = nm.load(uuid).await?;
            let mut form = Form::from_settings(&loaded.settings);
            form.ipv4.method = "manual".into();
            form.ipv4.addresses = vec!["192.0.2.10/24".into()];
            form.ipv4.gateway = "192.0.2.1".into();
            form.ipv4.dns = "192.0.2.53".into();
            form.ipv4.routes = vec![crate::form::Route {
                dest: "198.51.100.0/24".into(),
                next_hop: "192.0.2.254".into(),
                metric: "20".into(),
            }];
            form.ipv6.never_default = true;
            form.ipv6.method = "disabled".into();
            form.mtu = "1400".into();
            form.cloned_mac = "random".into();
            form.priority = "7".into();
            let new = form
                .apply(&loaded.settings, &user)
                .map_err(|p| format!("{p:?}"))?;
            nm.save(&loaded.path, &new, IN_MEMORY).await?;

            let back = Form::from_settings(&nm.load(uuid).await?.settings);
            assert_eq!(back.ipv4.method, "manual");
            assert_eq!(back.ipv4.addresses, ["192.0.2.10/24"]);
            assert_eq!(back.ipv4.gateway, "192.0.2.1");
            assert_eq!(back.ipv4.dns, "192.0.2.53");
            assert_eq!(back.ipv4.routes, form.ipv4.routes);
            assert_eq!(back.ipv6.method, "disabled");
            assert_eq!(back.mtu, "1400");
            assert_eq!(back.cloned_mac, "random");
            assert_eq!(back.priority, "7");
            assert!(!nm.is_active(uuid).await?);
            Ok::<_, String>(())
        }
        .await;
        nm.delete(&path).await.unwrap();
        assert!(nm.path_of(uuid).await.is_err(), "deleted");
        result.unwrap();
    }
}
