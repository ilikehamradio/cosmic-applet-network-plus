// SPDX-License-Identifier: GPL-3.0-or-later

//! Network secrets in the user's keyring, over the freedesktop Secret Service
//! D-Bus API (gnome-keyring, KeePassXC, KWallet's bridge...).
//!
//! Items use the attributes GNOME Shell, nm-applet and the VPN plugins' auth
//! dialogs use, so secrets saved by any of them are found here and the other
//! way round: `connection-uuid`, `setting-name`, `setting-key`, under the
//! `org.freedesktop.NetworkManager.Connection` schema.
//!
//! Values travel in a "plain" session. That is what `secret-tool` does too:
//! the bus is local to the session, and encrypting for the daemon would not
//! keep anything from a process that can already read the session bus.

use std::collections::HashMap;

use futures::StreamExt;
use zbus::{
    Connection, MatchRule, MessageStream,
    zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value},
};

const SERVICE: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
const PROMPT_IFACE: &str = "org.freedesktop.Secret.Prompt";
const DEFAULT_COLLECTION: &str = "/org/freedesktop/secrets/aliases/default";
pub const SCHEMA: &str = "org.freedesktop.NetworkManager.Connection";

/// `(session, parameters, value, content type)`, the Secret Service's
/// `Secret` struct
type SecretStruct = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// Attributes that find the secrets of one setting of one connection, or one
/// secret when `key` is given.
pub fn attributes<'a>(
    uuid: &'a str,
    setting: &'a str,
    key: Option<&'a str>,
) -> HashMap<&'static str, &'a str> {
    let mut attributes = HashMap::from([
        ("xdg:schema", SCHEMA),
        ("connection-uuid", uuid),
        ("setting-name", setting),
    ]);
    if let Some(key) = key {
        attributes.insert("setting-key", key);
    }
    attributes
}

/// The label the item shows in a keyring manager, as nm-applet writes it.
pub fn label(connection_id: &str, setting: &str, key: &str) -> String {
    format!("Network secret for {connection_id}/{setting}/{key}")
}

pub struct Keyring {
    conn: Connection,
    session: OwnedObjectPath,
}

impl Keyring {
    pub async fn open() -> zbus::Result<Self> {
        let conn = Connection::session().await?;
        let reply = conn
            .call_method(
                Some(SERVICE),
                SERVICE_PATH,
                Some(SERVICE_IFACE),
                "OpenSession",
                &("plain", Value::from("")),
            )
            .await?;
        let (_, session): (OwnedValue, OwnedObjectPath) = reply.body().deserialize()?;
        Ok(Self { conn, session })
    }

    /// Every secret saved for `setting` of the connection, by key.
    pub async fn lookup(&self, uuid: &str, setting: &str) -> zbus::Result<HashMap<String, String>> {
        let reply = self
            .conn
            .call_method(
                Some(SERVICE),
                SERVICE_PATH,
                Some(SERVICE_IFACE),
                "SearchItems",
                &(attributes(uuid, setting, None),),
            )
            .await?;
        let (mut unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
            reply.body().deserialize()?;
        if !locked.is_empty() {
            unlocked.extend(self.unlock(locked).await?);
        }
        if unlocked.is_empty() {
            return Ok(HashMap::new());
        }

        let reply = self
            .conn
            .call_method(
                Some(SERVICE),
                SERVICE_PATH,
                Some(SERVICE_IFACE),
                "GetSecrets",
                &(&unlocked, &self.session),
            )
            .await?;
        let values: HashMap<OwnedObjectPath, SecretStruct> = reply.body().deserialize()?;

        let mut secrets = HashMap::new();
        for (item, (_, _, value, _)) in values {
            let Some(key) = self.item_key(&item).await else {
                continue;
            };
            if let Ok(value) = String::from_utf8(value) {
                secrets.insert(key, value);
            }
        }
        Ok(secrets)
    }

    /// Saves one secret, replacing any saved before for the same key.
    pub async fn store(
        &self,
        uuid: &str,
        connection_id: &str,
        setting: &str,
        key: &str,
        value: &str,
    ) -> zbus::Result<()> {
        let attributes = attributes(uuid, setting, Some(key));
        let properties: HashMap<&str, Value<'_>> = HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                Value::from(label(connection_id, setting, key)),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Value::from(attributes),
            ),
        ]);
        let secret = (
            &self.session,
            Vec::<u8>::new(),
            value.as_bytes().to_vec(),
            "text/plain",
        );
        let reply = self
            .conn
            .call_method(
                Some(SERVICE),
                DEFAULT_COLLECTION,
                Some(COLLECTION_IFACE),
                "CreateItem",
                &(properties, secret, true),
            )
            .await?;
        let (_, prompt): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize()?;
        self.prompt(prompt).await.map(|_| ())
    }

    /// Deletes every secret saved for the connection.
    pub async fn delete(&self, uuid: &str) -> zbus::Result<()> {
        let attributes = HashMap::from([("xdg:schema", SCHEMA), ("connection-uuid", uuid)]);
        let reply = self
            .conn
            .call_method(
                Some(SERVICE),
                SERVICE_PATH,
                Some(SERVICE_IFACE),
                "SearchItems",
                &(attributes,),
            )
            .await?;
        let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
            reply.body().deserialize()?;
        for item in unlocked.into_iter().chain(locked) {
            let reply = self
                .conn
                .call_method(Some(SERVICE), &item, Some(ITEM_IFACE), "Delete", &())
                .await?;
            let prompt: OwnedObjectPath = reply.body().deserialize()?;
            self.prompt(prompt).await?;
        }
        Ok(())
    }

    async fn item_key(&self, item: &OwnedObjectPath) -> Option<String> {
        let reply = self
            .conn
            .call_method(
                Some(SERVICE),
                item,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(ITEM_IFACE, "Attributes"),
            )
            .await
            .ok()?;
        let value: OwnedValue = reply.body().deserialize().ok()?;
        let attributes = HashMap::<String, String>::try_from(value).ok()?;
        attributes.get("setting-key").cloned()
    }

    async fn unlock(&self, items: Vec<OwnedObjectPath>) -> zbus::Result<Vec<OwnedObjectPath>> {
        let reply = self
            .conn
            .call_method(
                Some(SERVICE),
                SERVICE_PATH,
                Some(SERVICE_IFACE),
                "Unlock",
                &(&items,),
            )
            .await?;
        let (mut unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
            reply.body().deserialize()?;
        if let Some(result) = self.prompt(prompt).await?
            && let Ok(more) = Vec::<OwnedObjectPath>::try_from(result)
        {
            unlocked.extend(more);
        }
        Ok(unlocked)
    }

    /// Runs a Secret Service prompt (e.g. the keyring's unlock dialog) and
    /// returns its result, or `None` when no prompt was needed or it was
    /// dismissed.
    async fn prompt(&self, prompt: OwnedObjectPath) -> zbus::Result<Option<OwnedValue>> {
        if prompt.as_str() == "/" {
            return Ok(None);
        }
        let rule = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(PROMPT_IFACE)?
            .member("Completed")?
            .path(ObjectPath::from(&prompt))?
            .build();
        let mut completed = MessageStream::for_match_rule(rule, &self.conn, None).await?;
        self.conn
            .call_method(Some(SERVICE), &prompt, Some(PROMPT_IFACE), "Prompt", &("",))
            .await?;
        if let Some(msg) = completed.next().await {
            let msg = msg?;
            let (dismissed, result): (bool, OwnedValue) = msg.body().deserialize()?;
            return Ok((!dismissed).then_some(result));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_match_libnm_schema() {
        let all = attributes("u-1", "vpn", None);
        assert_eq!(
            all["xdg:schema"],
            "org.freedesktop.NetworkManager.Connection"
        );
        assert_eq!(all["connection-uuid"], "u-1");
        assert_eq!(all["setting-name"], "vpn");
        assert!(!all.contains_key("setting-key"));

        let one = attributes("u-1", "802-11-wireless-security", Some("psk"));
        assert_eq!(one["setting-key"], "psk");
        assert_eq!(one.len(), 4);
    }

    #[test]
    fn label_matches_nm_applet() {
        assert_eq!(
            label("Home", "802-11-wireless-security", "psk"),
            "Network secret for Home/802-11-wireless-security/psk"
        );
    }

    /// Round trip against the real keyring: store, look up, delete.
    /// `cargo test -- --ignored` in a desktop session.
    #[tokio::test]
    #[ignore = "needs a Secret Service on the session bus"]
    async fn live_round_trip() {
        let uuid = "cosmic-applet-network-test-0000";
        let keyring = Keyring::open().await.unwrap();
        keyring
            .store(uuid, "test", "vpn", "password", "s3cret")
            .await
            .unwrap();
        let found = keyring.lookup(uuid, "vpn").await.unwrap();
        assert_eq!(found.get("password").map(String::as_str), Some("s3cret"));
        keyring.delete(uuid).await.unwrap();
        assert!(keyring.lookup(uuid, "vpn").await.unwrap().is_empty());
    }
}
