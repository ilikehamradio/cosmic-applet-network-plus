// SPDX-License-Identifier: GPL-3.0-or-later

//! NetworkManager secret agent.
//!
//! NetworkManager asks the session's agents for secrets it does not keep
//! itself: Wi-Fi and 802.1X passwords marked "store for this user only", VPN
//! passwords and one-time codes, SIM PINs. This agent answers the way GNOME
//! Shell's does:
//!
//! - VPN secrets, when the user may be asked, come from the VPN plugin's own
//!   auth dialog, which also reads the keyring (see [`crate::auth_dialog`]).
//! - Other secrets come from the keyring unless NetworkManager says the saved
//!   ones are wrong (`REQUEST_NEW`) or the secret is "ask every time";
//!   only then, and only when interaction is allowed, is the user asked.
//! - Secrets NetworkManager hands back with `SaveSecrets` are saved in the
//!   keyring when they are agent-owned, and `DeleteSecrets` removes them.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use futures::{
    FutureExt,
    channel::{mpsc, oneshot},
    lock::Mutex as AsyncMutex,
};
use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue, Str, Value},
};

use crate::{
    auth_dialog::{self, DialogOutcome, DialogRequest},
    keyring::Keyring,
};

pub const OBJECT_PATH: &str = "/org/freedesktop/NetworkManager/SecretAgent";

/// `NMSecretAgentGetSecretsFlags`
pub mod flags {
    pub const ALLOW_INTERACTION: u32 = 0x1;
    pub const REQUEST_NEW: u32 = 0x2;
    pub const USER_REQUESTED: u32 = 0x4;
}

/// `NMSettingSecretFlags`
pub mod secret_flags {
    pub const AGENT_OWNED: u32 = 0x1;
    pub const NOT_SAVED: u32 = 0x2;
}

/// `NMSecretAgentCapabilities::VPN_HINTS`
const CAPABILITY_VPN_HINTS: u32 = 0x1;

pub const VPN: &str = "vpn";
pub const WIFI_SECURITY: &str = "802-11-wireless-security";
pub const IEEE_8021X: &str = "802-1x";

pub type ConnectionDict = HashMap<String, HashMap<String, OwnedValue>>;

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager.SecretAgent")]
pub enum AgentError {
    #[zbus(error)]
    ZBus(zbus::Error),
    UserCanceled(String),
    NoSecrets(String),
    AgentCanceled(String),
    Failed(String),
}

/// The reply to one `GetSecrets` call
#[derive(Debug)]
pub enum Reply {
    Secrets(ConnectionDict),
    UserCanceled,
    NoSecrets,
}

/// Answers one `GetSecrets` call, once. Cloned freely; the first reply wins
/// and later ones are dropped. Dropped unanswered, it replies "no secrets".
#[derive(Clone, Debug)]
pub struct Responder(Arc<AsyncMutex<Option<oneshot::Sender<Reply>>>>);

impl Responder {
    pub async fn reply(&self, reply: Reply) {
        if let Some(tx) = self.0.lock().await.take() {
            let _ = tx.send(reply);
        }
    }

    pub async fn secrets(&self, setting: &str, secrets: HashMap<String, String>) {
        self.reply(Reply::Secrets(secrets_reply(setting, secrets)))
            .await;
    }

    /// A responder nobody listens to, for tests
    #[cfg(test)]
    pub fn detached() -> Self {
        let (tx, _) = oneshot::channel();
        Self(Arc::new(AsyncMutex::new(Some(tx))))
    }

    #[cfg(test)]
    pub async fn is_answered(&self) -> bool {
        self.0
            .lock()
            .await
            .as_ref()
            .is_none_or(|tx| tx.is_canceled())
    }
}

/// What the request is about, read from the connection NetworkManager sent
#[derive(Debug, Clone, Default)]
pub struct ConnectionInfo {
    pub uuid: String,
    pub id: String,
    pub ssid: Option<String>,
    pub vpn_service: Option<String>,
    pub vpn_data: HashMap<String, String>,
    pub vpn_secrets: HashMap<String, String>,
    /// The connection's settings, for secret flags
    pub settings: Arc<ConnectionDict>,
}

#[derive(Debug, Clone)]
pub struct Request {
    pub connection: ConnectionInfo,
    pub path: OwnedObjectPath,
    pub setting: String,
    pub hints: Vec<String>,
    pub flags: u32,
    pub responder: Responder,
}

#[derive(Debug, Clone)]
pub enum Event {
    Request(Box<Request>),
    /// NetworkManager no longer needs the answer to the request for this
    /// connection and setting
    Cancelled {
        path: OwnedObjectPath,
        setting: String,
    },
    Failed(String),
}

// --- reading the connection dictionary ---

pub fn string(dict: &ConnectionDict, setting: &str, key: &str) -> Option<String> {
    let value = dict.get(setting)?.get(key)?;
    String::try_from(value.try_clone().ok()?).ok()
}

pub fn string_map(dict: &ConnectionDict, setting: &str, key: &str) -> HashMap<String, String> {
    dict.get(setting)
        .and_then(|s| s.get(key))
        .and_then(|value| value.try_clone().ok())
        .and_then(|value| HashMap::<String, String>::try_from(value).ok())
        .unwrap_or_default()
}

pub fn connection_info(dict: ConnectionDict) -> ConnectionInfo {
    let ssid = dict
        .get("802-11-wireless")
        .and_then(|s| s.get("ssid"))
        .and_then(|value| value.try_clone().ok())
        .and_then(|value| Vec::<u8>::try_from(value).ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    ConnectionInfo {
        uuid: string(&dict, "connection", "uuid").unwrap_or_default(),
        id: string(&dict, "connection", "id").unwrap_or_default(),
        ssid,
        vpn_service: string(&dict, VPN, "service-type"),
        vpn_data: string_map(&dict, VPN, "data"),
        vpn_secrets: string_map(&dict, VPN, "secrets"),
        settings: Arc::new(dict),
    }
}

/// A secret's `NMSettingSecretFlags`. VPN plugins keep them in `vpn.data`
/// as `<key>-flags`; other settings have a `<key>-flags` property.
pub fn secret_flags_of(connection: &ConnectionInfo, setting: &str, key: &str) -> u32 {
    let flags_key = format!("{key}-flags");
    if setting == VPN {
        return connection
            .vpn_data
            .get(&flags_key)
            .and_then(|flags| flags.parse().ok())
            .unwrap_or(0);
    }
    connection
        .settings
        .get(setting)
        .and_then(|s| s.get(&flags_key))
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0)
}

/// The secrets a setting needs, by key, when NetworkManager gave no usable
/// hints.
pub fn needed_keys(connection: &ConnectionInfo, setting: &str, hints: &[String]) -> Vec<String> {
    let hinted: Vec<String> = hints
        .iter()
        .filter(|hint| !hint.starts_with("x-"))
        .cloned()
        .collect();
    if !hinted.is_empty() {
        return hinted;
    }
    let get = |key: &str| string(&connection.settings, setting, key);
    let keys: Vec<&str> = match setting {
        WIFI_SECURITY => match get("key-mgmt").as_deref() {
            Some("none") => {
                let index = connection
                    .settings
                    .get(setting)
                    .and_then(|s| s.get("wep-tx-keyidx"))
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or(0);
                return vec![format!("wep-key{index}")];
            }
            Some("ieee8021x") if get("auth-alg").as_deref() == Some("leap") => {
                vec!["leap-password"]
            }
            _ => vec!["psk"],
        },
        IEEE_8021X => {
            if get("eap")
                .as_deref()
                .is_some_and(|eap| eap.contains("tls") && !eap.contains("ttls"))
            {
                vec!["private-key-password"]
            } else {
                vec!["password"]
            }
        }
        "gsm" | "cdma" | "pppoe" => vec!["password"],
        "wireguard" => vec!["private-key"],
        VPN => vec!["password"],
        _ => Vec::new(),
    };
    keys.into_iter().map(str::to_owned).collect()
}

/// How to answer a request
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// Ask the VPN plugin's auth dialog (which also reads the keyring)
    VpnDialog,
    /// Look in the keyring; if nothing is there, ask the user when
    /// `then_ask` is set, else reply "no secrets"
    Keyring { then_ask: bool },
    /// Ask the user straight away
    Ask,
}

/// GNOME Shell's rules (`shell-network-agent.c`): ask at once when the saved
/// secrets were rejected or the secret is "ask every time", else try the
/// keyring first; only ask the user when NetworkManager allows it.
pub fn plan(setting: &str, request_flags: u32, always_ask: bool) -> Plan {
    let interactive = request_flags & flags::ALLOW_INTERACTION != 0;
    let request_new = request_flags & flags::REQUEST_NEW != 0;
    if setting == VPN && interactive {
        return Plan::VpnDialog;
    }
    if interactive && (request_new || always_ask) {
        return Plan::Ask;
    }
    Plan::Keyring {
        then_ask: interactive,
    }
}

/// The reply dictionary for secrets of one setting. VPN secrets go in the
/// setting's `secrets` dictionary; others are properties of the setting.
pub fn secrets_reply(setting: &str, secrets: HashMap<String, String>) -> ConnectionDict {
    let mut properties = HashMap::new();
    if setting == VPN {
        if let Ok(value) = OwnedValue::try_from(Value::from(secrets)) {
            properties.insert("secrets".to_owned(), value);
        }
    } else {
        for (key, value) in secrets {
            properties.insert(key, OwnedValue::from(Str::from(value)));
        }
    }
    HashMap::from([(setting.to_owned(), properties)])
}

const SECRET_KEYS: [&str; 12] = [
    "psk",
    "wep-key0",
    "wep-key1",
    "wep-key2",
    "wep-key3",
    "leap-password",
    "password",
    "pin",
    "private-key-password",
    "phase2-private-key-password",
    "private-key",
    "password-raw",
];

/// The `(setting, key, value)` secrets of a `SaveSecrets` connection that
/// the agent keeps: agent-owned and not "ask every time".
pub fn secrets_to_save(connection: &ConnectionInfo) -> Vec<(String, String, String)> {
    let keep = |setting: &str, key: &str| {
        let flags = secret_flags_of(connection, setting, key);
        flags & secret_flags::AGENT_OWNED != 0 && flags & secret_flags::NOT_SAVED == 0
    };
    let mut saved = Vec::new();
    for (key, value) in &connection.vpn_secrets {
        if keep(VPN, key) && !value.is_empty() {
            saved.push((VPN.to_owned(), key.clone(), value.clone()));
        }
    }
    for (setting, properties) in connection.settings.iter() {
        if setting == VPN {
            continue;
        }
        for key in SECRET_KEYS {
            let Some(value) = properties
                .get(key)
                .and_then(|value| value.try_clone().ok())
                .and_then(|value| String::try_from(value).ok())
            else {
                continue;
            };
            if keep(setting, key) && !value.is_empty() {
                saved.push((setting.clone(), key.to_owned(), value));
            }
        }
    }
    saved.sort();
    saved
}

// --- the D-Bus object ---

struct PendingRequest {
    id: u64,
    cancel: oneshot::Sender<()>,
}

struct AgentObject {
    events: mpsc::UnboundedSender<Event>,
    pending: Arc<AsyncMutex<HashMap<(OwnedObjectPath, String), PendingRequest>>>,
    next_id: AtomicU64,
}

#[zbus::interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl AgentObject {
    async fn get_secrets(
        &self,
        connection: ConnectionDict,
        connection_path: OwnedObjectPath,
        setting_name: String,
        hints: Vec<String>,
        flags: u32,
    ) -> Result<ConnectionDict, AgentError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let key = (connection_path.clone(), setting_name.clone());

        // A repeated request for the same secrets replaces the earlier one
        let previous = self.pending.lock().await.insert(
            key.clone(),
            PendingRequest {
                id,
                cancel: cancel_tx,
            },
        );
        if let Some(previous) = previous {
            let _ = previous.cancel.send(());
        }

        let request = Request {
            connection: connection_info(connection),
            path: connection_path,
            setting: setting_name,
            hints,
            flags,
            responder: Responder(Arc::new(AsyncMutex::new(Some(reply_tx)))),
        };
        if self
            .events
            .unbounded_send(Event::Request(Box::new(request)))
            .is_err()
        {
            self.pending.lock().await.remove(&key);
            return Err(AgentError::Failed("the applet is shutting down".into()));
        }

        let result = futures::select! {
            reply = reply_rx.fuse() => reply.ok(),
            _ = cancel_rx.fuse() => None,
        };
        let mut pending = self.pending.lock().await;
        if pending.get(&key).is_some_and(|p| p.id == id) {
            pending.remove(&key);
        }
        drop(pending);

        match result {
            Some(Reply::Secrets(secrets)) => Ok(secrets),
            Some(Reply::UserCanceled) => Err(AgentError::UserCanceled("cancelled".into())),
            Some(Reply::NoSecrets) | None => Err(AgentError::NoSecrets("no secrets".into())),
        }
    }

    async fn cancel_get_secrets(&self, connection_path: OwnedObjectPath, setting_name: String) {
        let key = (connection_path, setting_name);
        if let Some(pending) = self.pending.lock().await.remove(&key) {
            let _ = pending.cancel.send(());
        }
        let _ = self.events.unbounded_send(Event::Cancelled {
            path: key.0,
            setting: key.1,
        });
    }

    async fn save_secrets(&self, connection: ConnectionDict, _connection_path: OwnedObjectPath) {
        let connection = connection_info(connection);
        tokio::spawn(async move {
            let saved = secrets_to_save(&connection);
            if saved.is_empty() {
                return;
            }
            let keyring = match Keyring::open().await {
                Ok(keyring) => keyring,
                Err(e) => {
                    tracing::warn!("keyring: {e}");
                    return;
                }
            };
            for (setting, key, value) in saved {
                if let Err(e) = keyring
                    .store(&connection.uuid, &connection.id, &setting, &key, &value)
                    .await
                {
                    tracing::warn!("saving {setting}.{key} of {}: {e}", connection.id);
                }
            }
        });
    }

    async fn delete_secrets(&self, connection: ConnectionDict, _connection_path: OwnedObjectPath) {
        let connection = connection_info(connection);
        tokio::spawn(async move {
            match Keyring::open().await {
                Ok(keyring) => {
                    if let Err(e) = keyring.delete(&connection.uuid).await {
                        tracing::warn!("deleting secrets of {}: {e}", connection.id);
                    }
                }
                Err(e) => tracing::warn!("keyring: {e}"),
            }
        });
    }
}

/// A registered agent. Dropping it closes its bus connection, which also
/// unregisters it.
pub struct Agent {
    conn: Connection,
    identifier: String,
}

impl Agent {
    pub async fn register(
        identifier: String,
    ) -> zbus::Result<(Self, mpsc::UnboundedReceiver<Event>)> {
        let (events, receiver) = mpsc::unbounded();
        let conn = Connection::system().await?;
        conn.object_server()
            .at(
                OBJECT_PATH,
                AgentObject {
                    events,
                    pending: Arc::default(),
                    next_id: AtomicU64::new(1),
                },
            )
            .await?;
        let agent = Self { conn, identifier };
        agent.reregister().await?;
        Ok((agent, receiver))
    }

    /// Registers with NetworkManager again, e.g. after it restarted. An
    /// earlier registration that NetworkManager still knows is dropped first,
    /// since it refuses a second one under the same identifier.
    pub async fn reregister(&self) -> zbus::Result<()> {
        let _ = self
            .conn
            .call_method(
                Some("org.freedesktop.NetworkManager"),
                "/org/freedesktop/NetworkManager/AgentManager",
                Some("org.freedesktop.NetworkManager.AgentManager"),
                "Unregister",
                &(),
            )
            .await;
        self.conn
            .call_method(
                Some("org.freedesktop.NetworkManager"),
                "/org/freedesktop/NetworkManager/AgentManager",
                Some("org.freedesktop.NetworkManager.AgentManager"),
                "RegisterWithCapabilities",
                &(&self.identifier, CAPABILITY_VPN_HINTS),
            )
            .await
            .map(|_| ())
    }
}

// --- answering without the user ---

/// What is left to do after the keyring and the VPN plugin had their say
#[derive(Debug, Clone)]
pub enum Resolution {
    /// Replied to NetworkManager
    Done,
    /// The user has to be asked for `keys`
    Ask {
        request: Box<Request>,
        keys: Vec<String>,
    },
}

/// Answers from the keyring or the VPN plugin's dialog where possible.
pub async fn resolve(request: Box<Request>) -> Resolution {
    let keys = needed_keys(&request.connection, &request.setting, &request.hints);
    let always_ask = keys.iter().any(|key| {
        secret_flags_of(&request.connection, &request.setting, key) & secret_flags::NOT_SAVED != 0
    });

    match plan(&request.setting, request.flags, always_ask) {
        Plan::VpnDialog => {
            let plugins = auth_dialog::installed_plugins();
            let plugin = request
                .connection
                .vpn_service
                .as_deref()
                .and_then(|service| auth_dialog::find_plugin(&plugins, service))
                .filter(|plugin| plugin.auth_dialog.as_ref().is_some_and(|p| p.exists()));
            let Some(plugin) = plugin else {
                // No dialog for this VPN: the applet asks itself
                return Resolution::Ask { request, keys };
            };
            let dialog = DialogRequest {
                uuid: request.connection.uuid.clone(),
                name: request.connection.id.clone(),
                allow_interaction: true,
                request_new: request.flags & flags::REQUEST_NEW != 0,
                hints: request.hints.clone(),
                data: request.connection.vpn_data.clone(),
                secrets: request.connection.vpn_secrets.clone(),
            };
            match auth_dialog::run(plugin, &dialog).await {
                DialogOutcome::Secrets(secrets) => {
                    request.responder.secrets(VPN, secrets).await;
                }
                DialogOutcome::Cancelled => request.responder.reply(Reply::UserCanceled).await,
                DialogOutcome::Failed(e) => {
                    tracing::warn!("VPN auth dialog: {e}");
                    return Resolution::Ask { request, keys };
                }
            }
            Resolution::Done
        }
        Plan::Keyring { then_ask } => {
            let saved = match Keyring::open().await {
                Ok(keyring) => keyring
                    .lookup(&request.connection.uuid, &request.setting)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!("keyring lookup: {e}");
                        HashMap::new()
                    }),
                Err(e) => {
                    tracing::warn!("keyring: {e}");
                    HashMap::new()
                }
            };
            if !saved.is_empty() {
                request.responder.secrets(&request.setting, saved).await;
                Resolution::Done
            } else if then_ask {
                Resolution::Ask { request, keys }
            } else {
                request.responder.reply(Reply::NoSecrets).await;
                Resolution::Done
            }
        }
        Plan::Ask => Resolution::Ask { request, keys },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value<'a>(v: impl Into<Value<'a>>) -> OwnedValue {
        OwnedValue::try_from(v.into()).unwrap()
    }

    fn dict(entries: &[(&str, &[(&str, OwnedValue)])]) -> ConnectionDict {
        entries
            .iter()
            .map(|(setting, props)| {
                (
                    (*setting).to_owned(),
                    props
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), v.try_clone().unwrap()))
                        .collect(),
                )
            })
            .collect()
    }

    fn vpn_connection(data: &[(&str, &str)], secrets: &[(&str, &str)]) -> ConnectionInfo {
        let data: HashMap<String, String> = data
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        let secrets: HashMap<String, String> = secrets
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect();
        connection_info(dict(&[
            (
                "connection",
                &[
                    ("uuid", value("vpn-uuid")),
                    ("id", value("Work VPN")),
                    ("type", value("vpn")),
                ],
            ),
            (
                "vpn",
                &[
                    (
                        "service-type",
                        value("org.freedesktop.NetworkManager.openvpn"),
                    ),
                    ("data", value(data)),
                    ("secrets", value(secrets)),
                ],
            ),
        ]))
    }

    fn wifi_connection(security: &[(&str, OwnedValue)]) -> ConnectionInfo {
        connection_info(dict(&[
            (
                "connection",
                &[("uuid", value("wifi-uuid")), ("id", value("Home"))],
            ),
            ("802-11-wireless", &[("ssid", value(b"Home".to_vec()))]),
            (WIFI_SECURITY, security),
        ]))
    }

    #[test]
    fn reads_connection_info() {
        let vpn = vpn_connection(&[("remote", "host")], &[("password", "pw")]);
        assert_eq!(vpn.uuid, "vpn-uuid");
        assert_eq!(vpn.id, "Work VPN");
        assert_eq!(
            vpn.vpn_service.as_deref(),
            Some("org.freedesktop.NetworkManager.openvpn")
        );
        assert_eq!(vpn.vpn_data["remote"], "host");
        assert_eq!(vpn.vpn_secrets["password"], "pw");

        let wifi = wifi_connection(&[]);
        assert_eq!(wifi.ssid.as_deref(), Some("Home"));
        assert!(wifi.vpn_service.is_none());
    }

    #[test]
    fn missing_settings_read_as_empty() {
        let info = connection_info(HashMap::new());
        assert_eq!(info.uuid, "");
        assert!(info.vpn_data.is_empty());
        assert_eq!(secret_flags_of(&info, WIFI_SECURITY, "psk"), 0);
    }

    #[test]
    fn vpn_secret_flags_come_from_data() {
        let vpn = vpn_connection(&[("password-flags", "1")], &[]);
        assert_eq!(secret_flags_of(&vpn, VPN, "password"), 1);
        assert_eq!(secret_flags_of(&vpn, VPN, "cert-pass"), 0);
    }

    #[test]
    fn setting_secret_flags_come_from_properties() {
        let wifi = wifi_connection(&[("psk-flags", value(2u32))]);
        assert_eq!(secret_flags_of(&wifi, WIFI_SECURITY, "psk"), 2);
    }

    #[test]
    fn needed_keys_follow_hints_then_security() {
        let wifi = wifi_connection(&[("key-mgmt", value("wpa-psk"))]);
        assert_eq!(needed_keys(&wifi, WIFI_SECURITY, &[]), ["psk"]);
        assert_eq!(
            needed_keys(&wifi, WIFI_SECURITY, &["wep-key0".into()]),
            ["wep-key0"]
        );
        // `x-` hints are instructions, not secret names
        assert_eq!(
            needed_keys(&wifi, WIFI_SECURITY, &["x-vpn-message:hi".into()]),
            ["psk"]
        );

        let wep = wifi_connection(&[("key-mgmt", value("none")), ("wep-tx-keyidx", value(2u32))]);
        assert_eq!(needed_keys(&wep, WIFI_SECURITY, &[]), ["wep-key2"]);

        let leap = wifi_connection(&[
            ("key-mgmt", value("ieee8021x")),
            ("auth-alg", value("leap")),
        ]);
        assert_eq!(needed_keys(&leap, WIFI_SECURITY, &[]), ["leap-password"]);

        let sae = wifi_connection(&[("key-mgmt", value("sae"))]);
        assert_eq!(needed_keys(&sae, WIFI_SECURITY, &[]), ["psk"]);

        let none = ConnectionInfo::default();
        assert_eq!(needed_keys(&none, "gsm", &[]), ["password"]);
        assert_eq!(needed_keys(&none, IEEE_8021X, &[]), ["password"]);
        assert!(needed_keys(&none, "unknown", &[]).is_empty());
    }

    #[test]
    fn tls_8021x_needs_the_key_password() {
        let tls = connection_info(dict(&[(IEEE_8021X, &[("eap", value(vec!["tls"]))])]));
        // `eap` is a list; a plain string list does not read as a string,
        // so it falls back to "password". A string `eap` is honoured:
        assert_eq!(needed_keys(&tls, IEEE_8021X, &[]), ["password"]);
        let tls = connection_info(dict(&[(IEEE_8021X, &[("eap", value("tls"))])]));
        assert_eq!(needed_keys(&tls, IEEE_8021X, &[]), ["private-key-password"]);
        let ttls = connection_info(dict(&[(IEEE_8021X, &[("eap", value("ttls"))])]));
        assert_eq!(needed_keys(&ttls, IEEE_8021X, &[]), ["password"]);
    }

    #[test]
    fn plan_matches_gnome_rules() {
        use flags::*;
        // VPN with interaction: the plugin's dialog, whatever else is set
        assert_eq!(plan(VPN, ALLOW_INTERACTION, false), Plan::VpnDialog);
        assert_eq!(
            plan(VPN, ALLOW_INTERACTION | REQUEST_NEW, true),
            Plan::VpnDialog
        );
        // VPN in the background: keyring only
        assert_eq!(plan(VPN, 0, false), Plan::Keyring { then_ask: false });

        // Rejected secrets or "ask every time": ask straight away
        assert_eq!(
            plan(WIFI_SECURITY, ALLOW_INTERACTION | REQUEST_NEW, false),
            Plan::Ask
        );
        assert_eq!(plan(WIFI_SECURITY, ALLOW_INTERACTION, true), Plan::Ask);
        // Otherwise keyring first, then ask
        assert_eq!(
            plan(WIFI_SECURITY, ALLOW_INTERACTION, false),
            Plan::Keyring { then_ask: true }
        );
        // Never ask without permission, even for rejected secrets
        assert_eq!(
            plan(WIFI_SECURITY, REQUEST_NEW, true),
            Plan::Keyring { then_ask: false }
        );
        assert_eq!(
            plan(WIFI_SECURITY, USER_REQUESTED, false),
            Plan::Keyring { then_ask: false }
        );
    }

    #[test]
    fn vpn_reply_nests_secrets() {
        let reply = secrets_reply(VPN, HashMap::from([("password".into(), "pw".into())]));
        let secrets =
            HashMap::<String, String>::try_from(reply["vpn"]["secrets"].try_clone().unwrap())
                .unwrap();
        assert_eq!(secrets["password"], "pw");
        assert_eq!(reply["vpn"].len(), 1);
    }

    #[test]
    fn setting_reply_has_properties() {
        let reply = secrets_reply(
            WIFI_SECURITY,
            HashMap::from([("psk".into(), "hunter22".into())]),
        );
        assert_eq!(
            String::try_from(reply[WIFI_SECURITY]["psk"].try_clone().unwrap()).unwrap(),
            "hunter22"
        );
    }

    #[test]
    fn saves_only_agent_owned_secrets() {
        let vpn = vpn_connection(
            &[
                ("password-flags", "1"),
                ("cert-pass-flags", "0"),
                ("otp-flags", "3"),
            ],
            &[("password", "pw"), ("cert-pass", "c"), ("otp", "123456")],
        );
        assert_eq!(
            secrets_to_save(&vpn),
            [("vpn".to_owned(), "password".to_owned(), "pw".to_owned())]
        );

        let wifi = wifi_connection(&[("psk", value("hunter22")), ("psk-flags", value(1u32))]);
        assert_eq!(
            secrets_to_save(&wifi),
            [(
                WIFI_SECURITY.to_owned(),
                "psk".to_owned(),
                "hunter22".to_owned()
            )]
        );

        let system_owned = wifi_connection(&[("psk", value("x")), ("psk-flags", value(0u32))]);
        assert!(secrets_to_save(&system_owned).is_empty());

        let empty = wifi_connection(&[("psk", value("")), ("psk-flags", value(1u32))]);
        assert!(secrets_to_save(&empty).is_empty());
    }

    #[tokio::test]
    async fn responder_answers_once() {
        let (tx, mut rx) = oneshot::channel();
        let responder = Responder(Arc::new(AsyncMutex::new(Some(tx))));
        let clone = responder.clone();
        assert!(!responder.is_answered().await);
        responder.reply(Reply::UserCanceled).await;
        clone.reply(Reply::NoSecrets).await;
        assert!(matches!(rx.try_recv(), Ok(Some(Reply::UserCanceled))));
        assert!(clone.is_answered().await);
    }

    /// Registers with the real NetworkManager and lets go again.
    #[tokio::test]
    #[ignore = "registers a secret agent with the system's NetworkManager"]
    async fn live_registers_with_network_manager() {
        let (agent, _events) = Agent::register("com.system76.CosmicSettings.Applet.Test".into())
            .await
            .expect("NetworkManager accepted the agent");
        agent.reregister().await.expect("re-registration works");
    }

    /// Serves the agent on a private bus pair and calls it like
    /// NetworkManager does: request, reply, cancel and dedupe.
    #[tokio::test]
    #[allow(deprecated)] // `unix_stream`: zbus is built with async-io here
    async fn get_secrets_round_trip_over_dbus() {
        let guid = zbus::Guid::generate();
        let (server_sock, client_sock) = std::os::unix::net::UnixStream::pair().unwrap();
        let (events, mut receiver) = mpsc::unbounded();
        let object = AgentObject {
            events,
            pending: Arc::default(),
            next_id: AtomicU64::new(1),
        };
        let server = zbus::connection::Builder::unix_stream(server_sock)
            .server(guid)
            .unwrap()
            .p2p()
            .serve_at(OBJECT_PATH, object)
            .unwrap()
            .build();
        let client = zbus::connection::Builder::unix_stream(client_sock)
            .p2p()
            .build();
        let (server, client) = futures::join!(server, client);
        let (_server, client) = (server.unwrap(), client.unwrap());

        let connection = dict(&[(
            "connection",
            &[("uuid", value("u-1")), ("id", value("Home"))],
        )]);
        let call = |setting: &'static str| {
            let client = client.clone();
            let connection = dict(&[(
                "connection",
                &[("uuid", value("u-1")), ("id", value("Home"))],
            )]);
            async move {
                client
                    .call_method(
                        None::<&str>,
                        OBJECT_PATH,
                        Some("org.freedesktop.NetworkManager.SecretAgent"),
                        "GetSecrets",
                        &(
                            connection,
                            OwnedObjectPath::try_from("/org/freedesktop/NetworkManager/Settings/1")
                                .unwrap(),
                            setting,
                            vec!["psk".to_owned()],
                            flags::ALLOW_INTERACTION,
                        ),
                    )
                    .await
            }
        };
        let _ = connection;

        // Answered with secrets
        let pending = tokio::spawn(call(WIFI_SECURITY));
        let Some(Event::Request(request)) = futures::StreamExt::next(&mut receiver).await else {
            panic!("no request")
        };
        assert_eq!(request.connection.uuid, "u-1");
        assert_eq!(request.hints, ["psk"]);
        request
            .responder
            .secrets(WIFI_SECURITY, HashMap::from([("psk".into(), "pw".into())]))
            .await;
        let reply = pending.await.unwrap().unwrap();
        let dict: ConnectionDict = reply.body().deserialize().unwrap();
        assert_eq!(
            String::try_from(dict[WIFI_SECURITY]["psk"].try_clone().unwrap()).unwrap(),
            "pw"
        );

        // User cancelled: the UserCanceled error NetworkManager expects
        let pending = tokio::spawn(call(WIFI_SECURITY));
        let Some(Event::Request(request)) = futures::StreamExt::next(&mut receiver).await else {
            panic!("no request")
        };
        request.responder.reply(Reply::UserCanceled).await;
        let err = pending.await.unwrap().unwrap_err();
        assert!(
            err.to_string().contains("UserCanceled"),
            "unexpected error {err}"
        );

        // A second request for the same secrets replaces the first
        let first = tokio::spawn(call(WIFI_SECURITY));
        let Some(Event::Request(first_request)) = futures::StreamExt::next(&mut receiver).await
        else {
            panic!("no request")
        };
        let second = tokio::spawn(call(WIFI_SECURITY));
        let Some(Event::Request(second_request)) = futures::StreamExt::next(&mut receiver).await
        else {
            panic!("no request")
        };
        let err = first.await.unwrap().unwrap_err();
        assert!(
            err.to_string().contains("NoSecrets"),
            "unexpected error {err}"
        );
        assert!(first_request.responder.is_answered().await);
        second_request.responder.reply(Reply::NoSecrets).await;
        assert!(second.await.unwrap().is_err());

        // NetworkManager cancels
        let pending = tokio::spawn(call(IEEE_8021X));
        let Some(Event::Request(request)) = futures::StreamExt::next(&mut receiver).await else {
            panic!("no request")
        };
        client
            .call_method(
                None::<&str>,
                OBJECT_PATH,
                Some("org.freedesktop.NetworkManager.SecretAgent"),
                "CancelGetSecrets",
                &(
                    OwnedObjectPath::try_from("/org/freedesktop/NetworkManager/Settings/1")
                        .unwrap(),
                    IEEE_8021X,
                ),
            )
            .await
            .unwrap();
        assert!(pending.await.unwrap().is_err());
        assert!(request.responder.is_answered().await);
        assert!(matches!(
            futures::StreamExt::next(&mut receiver).await,
            Some(Event::Cancelled { .. })
        ));
    }
}
