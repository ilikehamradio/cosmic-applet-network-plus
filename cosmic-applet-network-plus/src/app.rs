use indexmap::IndexMap;
use nmrs::{
    ActiveConnection, ActiveConnectionState, ConnectByUuidConfig, ConnectType, ConnectivityState,
    EapOptions, NetworkEvent, NetworkManager as NmrsManager, NetworkSnapshot, TimeoutConfig,
    WifiSecurity,
};
use rustc_hash::FxHashSet;
use secure_string::SecureString;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fmt,
    str::FromStr,
    sync::{Arc, LazyLock},
};

use cosmic::{
    Application, Element, Task, app,
    applet::{
        menu_button, menu_control_padding, padded_control,
        token::subscription::{TokenRequest, TokenUpdate, activation_token_subscription},
    },
    cctk::sctk::reexports::calloop,
    cosmic_theme::Spacing,
    iced::core::window,
    iced::{
        Alignment, Length, Subscription,
        platform_specific::shell::wayland::commands::popup::destroy_popup,
    },
    surface, theme,
    widget::{
        Id, button, column, container, divider,
        icon::{self, from_name},
        indeterminate_circular, row, scrollable, secure_input, text, text_input, toggler,
    },
};

use futures::{
    StreamExt,
    channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded},
};

use crate::{
    agent::{self as nm_agent, Resolution},
    auth_dialog, config,
    details::{self, Details, Traffic},
    fl, hotspot,
    modem::{self, Modem},
    nm_watch::{self, WatchEvent},
    notify::{self, Note},
    share,
};

pub fn run() -> cosmic::iced::Result {
    cosmic::applet::run::<CosmicNetworkApplet>(())
}

#[derive(Debug, Clone)]
enum NewConnectionState {
    EnterPassword {
        access_point: AccessPoint,
        description: Option<String>,
        identity: String,
        password: SecureString,
        password_hidden: bool,
    },
    Waiting(AccessPoint),
    Failure(AccessPoint),
}

impl From<NewConnectionState> for AccessPoint {
    fn from(connection_state: NewConnectionState) -> Self {
        match connection_state {
            NewConnectionState::EnterPassword { access_point, .. } => access_point,
            NewConnectionState::Waiting(access_point) => access_point,
            NewConnectionState::Failure(access_point) => access_point,
        }
    }
}

pub static SECURE_INPUT_WIFI: LazyLock<Id> = LazyLock::new(Id::unique);

const MAX_LIST_HEIGHT: f32 = 300.0;
/// How often to look for networks while the popup is open (GNOME)
const SCAN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
/// NetworkManager refuses scans asked for more often than this
const MIN_SCAN_GAP: std::time::Duration = std::time::Duration::from_secs(10);
const TRAFFIC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
/// Offer a search box above this many visible networks
const SEARCH_THRESHOLD: usize = 8;
const LIMITED_NOTICE_DELAY: std::time::Duration = std::time::Duration::from_secs(10);
const VPN_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

type Uuid = Arc<str>;
type Ssid = Arc<str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkType {
    Open,
    Password,
    Eap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Unknown,
    Unmanaged,
    Unavailable,
    Disconnected,
    NeedAuth,
    Activated,
    Failed,
    Other,
}

impl From<&nmrs::DeviceState> for DeviceState {
    fn from(state: &nmrs::DeviceState) -> Self {
        match state {
            nmrs::DeviceState::Unmanaged => Self::Unmanaged,
            nmrs::DeviceState::Unavailable => Self::Unavailable,
            nmrs::DeviceState::Disconnected => Self::Disconnected,
            nmrs::DeviceState::NeedAuth => Self::NeedAuth,
            nmrs::DeviceState::Activated => Self::Activated,
            nmrs::DeviceState::Failed => Self::Failed,
            nmrs::DeviceState::Other(_) => Self::Unknown,
            _ => Self::Other,
        }
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HwAddress([u8; 6]);

impl HwAddress {
    fn as_string(self) -> String {
        self.0
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}

impl FromStr for HwAddress {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 6];
        let mut parts = value.split(':');
        for byte in &mut bytes {
            let Some(part) = parts.next() else {
                return Err(());
            };
            *byte = u8::from_str_radix(part, 16).map_err(|_| ())?;
        }
        if parts.next().is_some() {
            return Err(());
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for HwAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_string())
    }
}

fn same_access_point(left: &AccessPoint, right: &AccessPoint) -> bool {
    left.ssid == right.ssid
        && left.hw_address == right.hw_address
        && left.interface == right.interface
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPoint {
    pub ssid: Ssid,
    pub network_type: NetworkType,
    pub hw_address: HwAddress,
    pub strength: u8,
    pub state: DeviceState,
    pub working: bool,
    pub wps_push: bool,
    pub interface: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ActiveConnectionInfo {
    Wired {
        name: String,
        uuid: Uuid,
        interface: Option<String>,
        state: ActiveConnectionState,
        hw_address: String,
        speed: u32,
        ip4_address: Option<String>,
        ip6_address: Option<String>,
    },
    WiFi {
        name: String,
        uuid: Uuid,
        interface: Option<String>,
        ip4_address: Option<String>,
        ip6_address: Option<String>,
        state: ActiveConnectionState,
        strength: u8,
        hw_address: String,
    },
    /// A VPN or WireGuard connection
    Vpn {
        name: String,
        uuid: Uuid,
        state: ActiveConnectionState,
        /// Its tunnel interface, when NetworkManager knows it
        interface: Option<String>,
        ip4_address: Option<String>,
        ip6_address: Option<String>,
    },
    /// Mobile broadband (GSM/CDMA)
    Mobile {
        name: String,
        uuid: Uuid,
        interface: Option<String>,
        state: ActiveConnectionState,
        ip4_address: Option<String>,
        ip6_address: Option<String>,
    },
}

impl ActiveConnectionInfo {
    fn name(&self) -> &str {
        match self {
            Self::Wired { name, .. }
            | Self::WiFi { name, .. }
            | Self::Vpn { name, .. }
            | Self::Mobile { name, .. } => name,
        }
    }

    fn uuid(&self) -> &Uuid {
        match self {
            Self::Wired { uuid, .. }
            | Self::WiFi { uuid, .. }
            | Self::Vpn { uuid, .. }
            | Self::Mobile { uuid, .. } => uuid,
        }
    }

    fn state(&self) -> ActiveConnectionState {
        match self {
            Self::Wired { state, .. }
            | Self::WiFi { state, .. }
            | Self::Vpn { state, .. }
            | Self::Mobile { state, .. } => *state,
        }
    }

    /// The interface whose counters show this connection's traffic
    fn traffic_interface(&self) -> Option<&str> {
        match self {
            Self::Wired { interface, .. }
            | Self::WiFi { interface, .. }
            | Self::Vpn { interface, .. }
            | Self::Mobile { interface, .. } => interface.as_deref(),
        }
    }

    /// The interface whose device carries this connection; `None` for VPNs,
    /// which are deactivated as connections rather than by disconnecting a
    /// device.
    fn device_interface(&self) -> Option<&str> {
        match self {
            Self::Wired { interface, .. }
            | Self::WiFi { interface, .. }
            | Self::Mobile { interface, .. } => interface.as_deref(),
            Self::Vpn { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionKind {
    Wired,
    Wifi,
    Vpn,
    Mobile,
}

impl ConnectionKind {
    fn of(conn: &ActiveConnectionInfo) -> Self {
        match conn {
            ActiveConnectionInfo::Wired { .. } => Self::Wired,
            ActiveConnectionInfo::WiFi { .. } => Self::Wifi,
            ActiveConnectionInfo::Vpn { .. } => Self::Vpn,
            ActiveConnectionInfo::Mobile { .. } => Self::Mobile,
        }
    }

    fn icon(self, connected: bool) -> &'static str {
        match (self, connected) {
            (Self::Wired, true) => "network-wired-symbolic",
            (Self::Wired, false) => "network-wired-disconnected-symbolic",
            (Self::Wifi, true) => "network-wireless-signal-excellent-symbolic",
            (Self::Wifi, false) => "network-wireless-disconnected-symbolic",
            (Self::Vpn, true) => "network-vpn-symbolic",
            (Self::Vpn, false) => "network-vpn-disconnected-symbolic",
            (Self::Mobile, true) => "network-cellular-signal-excellent-symbolic",
            (Self::Mobile, false) => "network-cellular-offline-symbolic",
        }
    }

    fn error_icon(self) -> &'static str {
        match self {
            Self::Wired => "network-wired-error-symbolic",
            Self::Wifi => "network-wireless-error-symbolic",
            Self::Vpn => "network-vpn-error-symbolic",
            Self::Mobile => "network-cellular-error-symbolic",
        }
    }
}

/// Notifications for connections that came up or went down between two
/// snapshots. Connections that failed are left out: their failure is
/// notified with its reason instead.
fn connection_notes(
    old: &[ActiveConnectionInfo],
    new: &[ActiveConnectionInfo],
    failed: impl Fn(&Uuid) -> bool,
) -> Vec<Note> {
    let state_in = |list: &[ActiveConnectionInfo], uuid: &Uuid| {
        list.iter()
            .find(|conn| conn.uuid() == uuid)
            .map(ActiveConnectionInfo::state)
    };
    let mut notes = Vec::new();
    for conn in new {
        let was_up = matches!(
            state_in(old, conn.uuid()),
            Some(ActiveConnectionState::Activated)
        );
        if matches!(conn.state(), ActiveConnectionState::Activated) && !was_up {
            notes.push(Note {
                summary: fl!("notify-connected", name = conn.name()),
                body: String::new(),
                icon: ConnectionKind::of(conn).icon(true),
                action: None,
                tag: format!("conn:{}", conn.uuid()),
            });
        }
    }
    for conn in old {
        if !matches!(conn.state(), ActiveConnectionState::Activated) || failed(conn.uuid()) {
            continue;
        }
        let gone = match state_in(new, conn.uuid()) {
            None | Some(ActiveConnectionState::Deactivated) => true,
            Some(_) => false,
        };
        if gone {
            notes.push(Note {
                summary: fl!("notify-disconnected", name = conn.name()),
                body: String::new(),
                icon: ConnectionKind::of(conn).icon(false),
                action: None,
                tag: format!("conn:{}", conn.uuid()),
            });
        }
    }
    notes
}

/// The notes that go out: all of them normally; when notifications are off
/// or it is too soon after start or resume, only requests for passwords,
/// which are not chatter but something NetworkManager is waiting on.
fn notes_to_send(notes: Vec<Note>, enabled: bool, quiet: bool) -> Vec<Note> {
    if enabled && !quiet {
        return notes;
    }
    notes
        .into_iter()
        .filter(|note| matches!(note.action, Some((notify::Action::OpenPopup, _))))
        .collect()
}

/// What NetworkManager is doing with a connection, from its state signals.
/// Used to say more than "connecting" while a connection activates, and why
/// it failed when it does.
#[derive(Debug, Clone, Default)]
pub struct ConnectionProgress {
    /// Last `NMVpnConnectionState`, for VPNs with a plugin
    vpn_state: Option<u32>,
    /// Last `NMActiveConnectionState`
    active_state: Option<u32>,
    /// Why the last attempt failed, ready to show
    failure: Option<String>,
}

// NMActiveConnectionState
const AC_STATE_ACTIVATING: u32 = 1;
const AC_STATE_ACTIVATED: u32 = 2;
const AC_STATE_DEACTIVATED: u32 = 4;
// NMVpnConnectionState
const VPN_STATE_FAILED: u32 = 6;
// NMActiveConnectionStateReason / NMVpnConnectionStateReason (same codes)
const REASON_NONE: u32 = 1;
const REASON_USER_DISCONNECTED: u32 = 2;
const REASON_NO_SECRETS: u32 = 9;

/// Text for a stage of activation, from the VPN state when the connection
/// has one, else from its device's state. `None` when there is no stage
/// worth naming.
fn stage_text(vpn_state: Option<u32>, device_state: Option<u32>) -> Option<String> {
    let text = match vpn_state {
        // PREPARE
        Some(1) => fl!("stage-preparing"),
        // NEED_AUTH
        Some(2) => fl!("stage-need-auth"),
        // CONNECT
        Some(3) => fl!("stage-vpn-connect"),
        // IP_CONFIG_GET
        Some(4) => fl!("stage-ip-config"),
        _ => match device_state? {
            40 => fl!("stage-preparing"),
            50 => fl!("stage-configuring"),
            60 => fl!("stage-need-auth"),
            70 => fl!("stage-ip-config"),
            80 => fl!("stage-ip-check"),
            90 => fl!("stage-secondaries"),
            _ => return None,
        },
    };
    Some(text)
}

/// Text for why a VPN or other connection failed, from an
/// `NMActiveConnectionStateReason` / `NMVpnConnectionStateReason` code.
fn failure_text(reason: u32) -> String {
    match reason {
        3 => fl!("failed-device-disconnected"),
        4 => fl!("failed-service-stopped"),
        5 => fl!("failed-ip-config-invalid"),
        6 => fl!("failed-connect-timeout"),
        7 => fl!("failed-service-start-timeout"),
        8 => fl!("failed-service-start-failed"),
        9 => fl!("failed-no-secrets"),
        10 => fl!("failed-login"),
        11 => fl!("failed-connection-removed"),
        12 => fl!("failed-dependency"),
        13 | 14 => fl!("failed-device-removed"),
        _ => fl!("failed-unknown"),
    }
}

#[derive(Debug, Clone)]
pub struct NetworkManagerState {
    pub wifi_enabled: bool,
    pub airplane_mode: bool,
    pub connectivity: ConnectivityState,
    pub active_conns: Vec<ActiveConnectionInfo>,
    pub known_access_points: Vec<AccessPoint>,
    pub wireless_access_points: Vec<AccessPoint>,
}

impl Default for NetworkManagerState {
    fn default() -> Self {
        Self {
            wifi_enabled: true,
            airplane_mode: false,
            connectivity: ConnectivityState::Unknown,
            active_conns: Vec::new(),
            known_access_points: Vec::new(),
            wireless_access_points: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceType {
    Wifi,
}

#[derive(Clone, Debug)]
pub struct DeviceConnection {
    pub id: String,
}

#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub interface: String,
    pub device_type: DeviceType,
    pub active_connection: Option<(DeviceConnection,)>,
    pub known_connections: Vec<DeviceConnection>,
}

#[derive(Debug, Clone)]
pub struct AppletSnapshot {
    pub state: NetworkManagerState,
    pub devices: Vec<DeviceInfo>,
    pub known_vpns: IndexMap<Uuid, ConnectionSettings>,
    pub ssid_to_uuid: BTreeMap<Box<str>, Box<str>>,
    pub captive_portal_url: Option<String>,
    pub extras: SnapshotExtras,
}

/// A saved connection the popup offers to connect
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub uuid: Uuid,
    pub name: String,
}

/// Saved wired, mobile and hotspot connections, and the hardware for them
#[derive(Debug, Clone, Default)]
pub struct SnapshotExtras {
    /// Most recently used first
    pub wired_profiles: Vec<Profile>,
    pub mobile_profiles: Vec<Profile>,
    pub hotspot: Option<Uuid>,
    pub has_wired_device: bool,
    pub wwan_present: bool,
    pub wwan_enabled: bool,
}

/// Picks the wired, mobile and hotspot connections from the saved ones
fn snapshot_extras(snapshot: &NetworkSnapshot) -> SnapshotExtras {
    let saved: Vec<SavedProfile<'_>> = snapshot
        .saved_connections
        .iter()
        .map(|c| SavedProfile {
            uuid: &c.uuid,
            id: &c.id,
            connection_type: &c.connection_type,
            timestamp: c.timestamp_unix,
        })
        .collect();
    let mut extras = extras_from(saved);
    extras.has_wired_device = !snapshot.wired_devices.is_empty();
    extras.wwan_present = snapshot.wwan.present;
    extras.wwan_enabled = snapshot.wwan.enabled;
    extras
}

/// What the popup needs from a saved connection
#[derive(Debug, Clone, Copy)]
struct SavedProfile<'a> {
    uuid: &'a str,
    id: &'a str,
    connection_type: &'a str,
    /// Last activation, Unix seconds; 0 if never
    timestamp: u64,
}

/// Wired and mobile profiles, most recently used first, and the hotspot
fn extras_from(mut saved: Vec<SavedProfile<'_>>) -> SnapshotExtras {
    saved.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| a.id.cmp(b.id)));
    let profiles = |types: &[&str]| -> Vec<Profile> {
        saved
            .iter()
            .filter(|c| types.contains(&c.connection_type))
            .map(|c| Profile {
                uuid: Arc::from(c.uuid),
                name: c.id.to_owned(),
            })
            .collect()
    };
    SnapshotExtras {
        wired_profiles: profiles(&["802-3-ethernet"]),
        mobile_profiles: profiles(&["gsm", "cdma"]),
        hotspot: saved
            .iter()
            .find(|c| c.connection_type == "802-11-wireless" && c.id == hotspot::CONNECTION_ID)
            .map(|c| Arc::from(c.uuid)),
        ..SnapshotExtras::default()
    }
}

#[derive(Default, Debug, Clone)]
pub struct MyNetworkState {
    pub known_vpns: IndexMap<Uuid, ConnectionSettings>,
    pub ssid_to_uuid: BTreeMap<Box<str>, Box<str>>,
    pub devices: Vec<Arc<DeviceInfo>>,
    pub nm_state: NetworkManagerState,
    pub secret_prompt: Option<SecretPrompt>,
    pub pending_vpn: Option<PendingVpn>,
}

/// The applet asking the user for secrets NetworkManager needs: in a
/// dialog of its own when `zenity` is installed, else in the popup.
#[derive(Debug, Clone)]
pub struct SecretPrompt {
    request: Box<nm_agent::Request>,
    /// Secret names the answer is sent under
    keys: Vec<String>,
    /// What the secrets are for
    title: String,
    /// The VPN plugin's message (e.g. an MFA challenge), or an explanation
    message: Option<String>,
    /// The user name too, for 802.1X
    identity: Option<String>,
    password: SecureString,
    password_hidden: bool,
}

impl SecretPrompt {
    fn new(request: Box<nm_agent::Request>, keys: Vec<String>) -> Self {
        let connection = &request.connection;
        let name = connection
            .ssid
            .clone()
            .filter(|ssid| !ssid.is_empty())
            .unwrap_or_else(|| connection.id.clone());
        let (keys, message, echo) = if request.setting == nm_agent::VPN {
            let (hinted, message, echo) = parse_vpn_hints(&request.hints);
            (if hinted.is_empty() { keys } else { hinted }, message, echo)
        } else {
            (keys, None, false)
        };
        let keys = if keys.is_empty() {
            vec!["password".to_owned()]
        } else {
            keys
        };
        let message = message.or_else(|| prompt_explanation(&request.setting, &keys));
        let identity = (request.setting == nm_agent::IEEE_8021X).then(|| {
            nm_agent::string(
                &request.connection.settings,
                nm_agent::IEEE_8021X,
                "identity",
            )
            .unwrap_or_default()
        });
        Self {
            title: name,
            message,
            identity,
            password: SecureString::from(String::new()),
            password_hidden: !echo,
            keys,
            request,
        }
    }

    fn answer(&self) -> HashMap<String, String> {
        let value = self.password.unsecure().to_owned();
        let mut secrets: HashMap<String, String> = self
            .keys
            .iter()
            .map(|key| (key.clone(), value.clone()))
            .collect();
        if let Some(identity) = self.identity.as_ref().filter(|i| !i.is_empty()) {
            secrets.insert("identity".to_owned(), identity.clone());
        }
        secrets
    }
}

/// Says what is being asked for when NetworkManager gives no message
fn prompt_explanation(setting: &str, keys: &[String]) -> Option<String> {
    let text = match setting {
        nm_agent::WIFI_SECURITY => fl!("prompt-wifi"),
        nm_agent::IEEE_8021X => fl!("prompt-8021x"),
        "gsm" | "cdma" if keys.iter().any(|k| k == "pin") => fl!("prompt-sim-pin"),
        "gsm" | "cdma" => fl!("prompt-mobile"),
        nm_agent::VPN => fl!("prompt-vpn"),
        _ => return None,
    };
    Some(text)
}

#[derive(Debug, Clone)]
pub struct PendingVpn {
    uuid: Arc<str>,
    action: PendingVpnAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingVpnAction {
    Activate,
    Deactivate,
}

#[derive(Clone, Debug)]
pub enum ConnectionSettings {
    Vpn { id: String },
    Wireguard { id: String },
}

#[derive(Default)]
struct CosmicNetworkApplet {
    core: cosmic::app::Core,
    icon_name: String,
    popup: Option<window::Id>,

    // NM state
    nm_state: MyNetworkState,

    // UI state
    show_visible_networks: bool,
    show_available_vpns: bool,
    new_connection: Option<NewConnectionState>,
    toggle_wifi_ctr: u128,
    token_tx: Option<calloop::channel::Sender<TokenRequest>>,
    secret_agent_reregister_tx: Option<UnboundedSender<()>>,
    failed_known_ssids: FxHashSet<Arc<str>>,
    /// Activation stage and last failure per connection UUID
    progress: HashMap<Uuid, ConnectionProgress>,
    /// Last `NMDeviceState` per interface
    device_states: HashMap<String, u32>,

    notifier: notify::Notifier,
    quiet: notify::Quiet,
    notifications_enabled: bool,
    /// Notifications to send once the current message is handled
    outbox: Vec<Note>,
    /// Names and kinds of the connections seen active, to name them in
    /// notifications after they are gone
    seen: HashMap<Uuid, (String, ConnectionKind)>,
    captive_portal_url: Option<String>,

    /// The active connection whose details are shown
    expanded: Option<Uuid>,
    details: Option<(Uuid, Details)>,
    traffic: Option<Traffic>,
    /// A saved connection the user asked to forget, waiting for "yes"
    confirm_forget: Option<(Uuid, String)>,
    /// The QR code of a Wi-Fi network being shared
    qr: Option<(Uuid, cosmic::iced::widget::qr_code::Data)>,
    last_scan: Option<std::time::Instant>,
    /// Filter for the visible networks
    search: String,
    /// Saved VPNs whose plugin is not installed, with the package to install
    missing_plugins: HashMap<Uuid, String>,
    /// The saved VPNs plugins were last checked for
    plugins_checked_for: Vec<Uuid>,
    extras: SnapshotExtras,
    modems: Vec<Modem>,
    /// What is typed to unlock a SIM: the PIN or PUK, and a new PIN
    sim_code: Option<SecureString>,
    sim_new_pin: Option<SecureString>,
    sim_error: Option<String>,
    /// Whether the Wi-Fi device can run a hotspot, once known
    ap_supported: Option<bool>,
    /// Turning on the hotspot ends this Wi-Fi connection: asked first
    confirm_hotspot: Option<String>,

    /// When defined, displays connections for the specific device.
    active_device: Option<Arc<DeviceInfo>>,
}

fn wifi_icon(strength: u8) -> &'static str {
    if strength < 25 {
        "network-wireless-signal-weak-symbolic"
    } else if strength < 50 {
        "network-wireless-signal-ok-symbolic"
    } else if strength < 75 {
        "network-wireless-signal-good-symbolic"
    } else {
        "network-wireless-signal-excellent-symbolic"
    }
}

fn scrollable_list<'a>(
    items: impl IntoIterator<Item = Element<'a, Message>>,
) -> Element<'a, Message> {
    container(scrollable(column::with_children(items)).height(Length::Shrink))
        .max_height(MAX_LIST_HEIGHT)
        .into()
}

fn vpn_section<'a>(
    applet: &'a CosmicNetworkApplet,
    space_xxs: u16,
    space_s: u16,
) -> cosmic::iced::widget::Column<'a, Message, cosmic::Theme> {
    let nm_state = &applet.nm_state;
    let show_available_vpns = applet.show_available_vpns;
    let mut vpn_col = cosmic::widget::column::with_capacity::<'_, Message, cosmic::Theme, _>(4);

    if !nm_state.known_vpns.is_empty() {
        let dropdown_icon = if show_available_vpns {
            "go-up-symbolic"
        } else {
            "go-down-symbolic"
        };

        vpn_col = vpn_col
            .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]));

        let vpn_toggle_btn = menu_button(row::with_children([
            Element::from(
                text::body(fl!("vpn-connections"))
                    .width(Length::Fill)
                    .height(Length::Fixed(24.0))
                    .align_y(Alignment::Center),
            ),
            container(icon::from_name(dropdown_icon).size(16).symbolic(true))
                .center(Length::Fixed(24.0))
                .into(),
        ]))
        .on_press(Message::ToggleVpnList);

        vpn_col = vpn_col.push(vpn_toggle_btn);

        if show_available_vpns {
            let mut vpn_list = Vec::with_capacity(nm_state.known_vpns.len());
            for (uuid, connection) in &nm_state.known_vpns {
                let id = match connection {
                    ConnectionSettings::Vpn { id } | ConnectionSettings::Wireguard { id } => {
                        id.as_str()
                    }
                };
                // Matched by UUID: names need not be unique
                let active = nm_state
                    .nm_state
                    .active_conns
                    .iter()
                    .find(|conn| conn.uuid() == uuid);
                if let Some(active) = active {
                    vpn_list.push(applet.active_connection_row(
                        active,
                        "network-vpn-symbolic",
                        24,
                        Vec::new(),
                        None,
                    ));
                    continue;
                }

                let pending = nm_state
                    .pending_vpn
                    .as_ref()
                    .is_some_and(|pending| pending.uuid.as_ref() == uuid.as_ref());
                let missing = applet.missing_plugins.get(uuid);
                let mut info = vec![text::body(id).into()];
                if let Some(package) = missing {
                    info.push(
                        text(fl!("vpn-plugin-missing", package = package.as_str()))
                            .size(12)
                            .into(),
                    );
                } else if pending {
                    info.push(text(fl!("connecting")).size(12).into());
                } else if let Some(failure) = applet.failure(uuid) {
                    info.push(text(failure.to_owned()).size(12).into());
                }
                let icon_name = if missing.is_some() || (applet.failure(uuid).is_some() && !pending)
                {
                    "network-vpn-error-symbolic"
                } else {
                    "network-vpn-symbolic"
                };
                let mut btn_content = vec![
                    icon::from_name(icon_name).size(24).symbolic(true).into(),
                    column::with_children(info).width(Length::Fill).into(),
                ];
                if pending {
                    btn_content.push(indeterminate_circular().size(24.0).into());
                }
                let mut btn = menu_button(
                    row::with_children(btn_content)
                        .align_y(Alignment::Center)
                        .spacing(8),
                );
                if !pending && missing.is_none() {
                    btn = btn.on_press(Message::ActivateVpn(uuid.clone()));
                }
                vpn_list.push(btn.into());
            }
            if !vpn_list.is_empty() {
                vpn_col = vpn_col.push(scrollable_list(vpn_list));
            }
        }
    }

    vpn_col
}

/// The saved profiles that are not up or coming up
fn inactive_profiles<'a>(
    profiles: &'a [Profile],
    active: &[ActiveConnectionInfo],
) -> Vec<&'a Profile> {
    profiles
        .iter()
        .filter(|p| !active.iter().any(|conn| conn.uuid() == &p.uuid))
        .collect()
}

/// Rows that connect saved wired or mobile profiles
fn profile_rows<'a>(
    applet: &'a CosmicNetworkApplet,
    profiles: Vec<&'a Profile>,
    kind: ConnectionKind,
) -> Vec<Element<'a, Message>> {
    profiles
        .into_iter()
        .map(|profile| {
            let failure = applet.failure(&profile.uuid);
            let mut info = vec![Element::from(text::body(profile.name.as_str()))];
            if let Some(failure) = failure {
                info.push(text(failure.to_owned()).size(12).into());
            }
            let icon_name = if failure.is_some() {
                kind.error_icon()
            } else {
                kind.icon(false)
            };
            menu_button(
                row::with_children([
                    Element::from(icon::from_name(icon_name).size(24).symbolic(true)),
                    column::with_children(info).width(Length::Fill).into(),
                ])
                .align_y(Alignment::Center)
                .spacing(8),
            )
            .on_press(Message::ActivateProfile(profile.uuid.clone()))
            .into()
        })
        .collect()
}

/// Whether the popup offers a hotspot
fn shows_hotspot(ap_supported: Option<bool>, wifi_enabled: bool, airplane_mode: bool) -> bool {
    ap_supported == Some(true) && wifi_enabled && !airplane_mode
}

/// The SIM unlock form for a locked modem
fn sim_unlock_view<'a>(
    modem: &'a Modem,
    lock: modem::Lock,
    code: Option<&'a SecureString>,
    new_pin: Option<&'a SecureString>,
    error: Option<&'a str>,
) -> Element<'a, Message> {
    let empty = || String::new();
    let code = code.map_or_else(empty, |c| c.unsecure().to_owned());
    let new_pin = new_pin.map_or_else(empty, |p| p.unsecure().to_owned());
    let (explain, code_label) = match lock {
        modem::Lock::Pin => (fl!("sim-locked-pin"), fl!("sim-pin")),
        modem::Lock::Puk => (fl!("sim-locked-puk"), fl!("sim-puk")),
    };
    let mut col = column::with_capacity(6)
        .push(
            row::with_children([
                Element::from(
                    icon::from_name("network-cellular-error-symbolic")
                        .size(24)
                        .symbolic(true),
                ),
                text::body(fl!("sim-locked")).width(Length::Fill).into(),
            ])
            .align_y(Alignment::Center)
            .spacing(8),
        )
        .push(text(explain).size(12));
    if let Some(retries) = modem.retries {
        col = col.push(text(fl!("sim-retries", count = retries)).size(12));
    }
    col = col.push(
        cosmic::widget::secure_input(code_label.clone(), code, None, true)
            .on_input(|c| Message::SimCodeUpdate(SecureString::from(c)))
            .on_submit(|_| Message::UnlockSim),
    );
    if lock == modem::Lock::Puk {
        col = col.push(
            cosmic::widget::secure_input(fl!("sim-new-pin"), new_pin, None, true)
                .on_input(|p| Message::SimNewPinUpdate(SecureString::from(p)))
                .on_submit(|_| Message::UnlockSim),
        );
    }
    if let Some(error) = error {
        col = col.push(text(error).size(12));
    }
    col = col.push(button::suggested(fl!("unlock")).on_press(Message::UnlockSim));
    padded_control(col.spacing(8)).into()
}

fn link_speed_text(speed: u32) -> String {
    if speed >= 1_000_000 {
        let tbps = speed as f64 / 1_000_000.0;
        if tbps.fract() == 0.0 {
            format!("{} {}", tbps as u32, fl!("terabits-per-second"))
        } else {
            format!("{:.1} {}", tbps, fl!("terabits-per-second"))
        }
    } else if speed >= 1_000 {
        let gbps = speed as f64 / 1_000.0;
        if gbps.fract() == 0.0 {
            format!("{} {}", gbps as u32, fl!("gigabits-per-second"))
        } else {
            format!("{:.1} {}", gbps, fl!("gigabits-per-second"))
        }
    } else {
        format!("{speed} {}", fl!("megabits-per-second"))
    }
}

fn secret_prompt_view(prompt: &SecretPrompt) -> Element<'_, Message> {
    let mut col = column::with_capacity(6)
        .push(text::body(prompt.title.as_str()).width(Length::Fill))
        .push_maybe(
            prompt
                .message
                .as_deref()
                .map(|message| text(message).size(12).width(Length::Fill)),
        );
    if let Some(identity) = prompt.identity.as_deref() {
        col = col.push(text::body(fl!("identity"))).push(
            text_input::text_input("", identity)
                .on_input(Message::PromptIdentityUpdate)
                .width(Length::Fill),
        );
    }
    padded_control(
        col.push(
            secure_input(
                "",
                Cow::Borrowed(prompt.password.unsecure()),
                Some(Message::TogglePromptVisibility),
                prompt.password_hidden,
            )
            .on_input(|s| Message::PromptPasswordUpdate(s.into()))
            .on_paste(|s| Message::PromptPasswordUpdate(s.into()))
            .on_submit(|_| Message::SubmitPrompt)
            .width(Length::Fill),
        )
        .push(
            row::with_children([
                button::standard(fl!("cancel"))
                    .on_press(Message::CancelPrompt)
                    .into(),
                button::suggested(fl!("connect"))
                    .on_press(Message::SubmitPrompt)
                    .into(),
            ])
            .spacing(24),
        )
        .spacing(8)
        .align_x(Alignment::Center),
    )
    .into()
}

fn ip_address_elements<'a>(
    ip4_address: &Option<String>,
    _ip6_address: &Option<String>,
) -> Vec<Element<'a, Message>> {
    let mut elements = Vec::with_capacity(1);
    if let Some(addr) = ip4_address {
        // Strip the subnet mask (e.g. "10.0.0.2/24" -> "10.0.0.2"); the drop-down
        // only needs the address itself for glancing at the host on a local network.
        let addr = addr.split('/').next().unwrap_or(addr.as_str());
        elements.push(text(format!("{}: {}", fl!("ipv4"), addr)).size(12).into());
    }
    elements
}

fn network_type(security: nmrs::SecurityFeatures) -> NetworkType {
    match security.preferred_connect_type() {
        ConnectType::Open | ConnectType::Owe => NetworkType::Open,
        ConnectType::Eap => NetworkType::Eap,
        ConnectType::Psk | ConnectType::Sae => NetworkType::Password,
        _ => NetworkType::Password,
    }
}

fn wifi_security(
    access_point: &AccessPoint,
    identity: Option<String>,
    password: Option<SecureString>,
) -> WifiSecurity {
    match access_point.network_type {
        NetworkType::Open => WifiSecurity::Open,
        NetworkType::Eap => WifiSecurity::WpaEap {
            opts: EapOptions::new(
                identity.unwrap_or_default(),
                password
                    .as_ref()
                    .map(|password| password.unsecure().to_owned())
                    .unwrap_or_default(),
            ),
        },
        NetworkType::Password => WifiSecurity::WpaPsk {
            psk: password
                .as_ref()
                .map(|password| password.unsecure().to_owned())
                .unwrap_or_default(),
        },
    }
}

fn connect_access_point_task(
    access_point: AccessPoint,
    identity: Option<String>,
    password: Option<SecureString>,
) -> Task<cosmic::Action<Message>> {
    cosmic::task::future(async move {
        let ssid = access_point.ssid.to_string();
        let interface = access_point.interface.clone();
        let bssid = access_point.hw_address.as_string();
        let security = wifi_security(&access_point, identity, password);
        match NmrsManager::new().await {
            Ok(nm) => {
                match nm
                    .connect_to_bssid(&ssid, Some(&bssid), interface.as_deref(), security)
                    .await
                {
                    Ok(()) => Message::ConnectionAttemptFinished {
                        access_point,
                        success: true,
                        error: None,
                    },
                    Err(e) => Message::ConnectionAttemptFinished {
                        access_point,
                        success: false,
                        error: Some(e.to_string()),
                    },
                }
            }
            Err(e) => Message::Error(format!("nmrs init: {e}")),
        }
    })
    .map(cosmic::Action::App)
}

fn snapshot_task() -> Task<Message> {
    cosmic::task::future(async move {
        let nm = match NmrsManager::new().await {
            Ok(nm) => nm,
            Err(e) => return Message::Error(format!("nmrs init: {e}")),
        };

        match nm.snapshot().await {
            Ok(snapshot) => Message::Snapshot(snapshot_to_applet(snapshot)),
            Err(e) => Message::Error(format!("snapshot: {e}")),
        }
    })
}

fn network_events_task() -> Task<Message> {
    cosmic::Task::stream(async_fn_stream::fn_stream(|emitter| async move {
        let nm = match NmrsManager::new().await {
            Ok(nm) => nm,
            Err(e) => {
                let _ = emitter
                    .emit(Message::Error(format!("nmrs init: {e}")))
                    .await;
                return;
            }
        };
        let mut events = match nm.network_events().await {
            Ok(events) => events,
            Err(e) => {
                let _ = emitter
                    .emit(Message::Error(format!("network events: {e}")))
                    .await;
                return;
            }
        };

        while let Some(event) = events.next().await {
            match event {
                Ok(event) => {
                    let _ = emitter.emit(Message::NetworkEvent(event)).await;
                }
                Err(e) => {
                    let _ = emitter
                        .emit(Message::Error(format!("network event: {e}")))
                        .await;
                }
            }
        }
    }))
}

fn snapshot_to_applet(snapshot: NetworkSnapshot) -> AppletSnapshot {
    let summary = snapshot.applet_summary();
    let mut known_vpns = IndexMap::new();
    for vpn in summary.saved_vpns.values() {
        let uuid: Uuid = Arc::from(vpn.uuid.as_str());
        let entry = match vpn.kind {
            Some(nmrs::VpnKind::WireGuard) => ConnectionSettings::Wireguard { id: vpn.id.clone() },
            _ => ConnectionSettings::Vpn { id: vpn.id.clone() },
        };
        known_vpns.insert(uuid, entry);
    }

    let mut ssid_to_uuid = BTreeMap::new();
    for (ssid, profiles) in &summary.known_wifi {
        if let Some(profile) = profiles.first() {
            ssid_to_uuid.insert(
                ssid.clone().into_boxed_str(),
                profile.uuid.clone().into_boxed_str(),
            );
        }
    }

    let active_conns = snapshot
        .active_connections
        .iter()
        .filter_map(|conn| match conn {
            ActiveConnection::Wired(wired) => Some(ActiveConnectionInfo::Wired {
                name: wired.id.clone(),
                uuid: Arc::from(wired.uuid.as_str()),
                interface: wired.interface.clone(),
                state: wired.state,
                hw_address: wired.hw_address.clone().unwrap_or_default(),
                speed: wired.speed_mbps.unwrap_or_default(),
                ip4_address: wired.ip4_address.clone(),
                ip6_address: wired.ip6_address.clone(),
            }),
            ActiveConnection::Wifi(wifi)
                if known_vpns.values().any(|connection| {
                    matches!(
                        connection,
                        ConnectionSettings::Vpn { id } | ConnectionSettings::Wireguard { id }
                            if id == &wifi.ssid
                    )
                }) =>
            {
                Some(ActiveConnectionInfo::Vpn {
                    name: wifi.ssid.clone(),
                    uuid: Arc::from(wifi.uuid.as_str()),
                    state: wifi.state,
                    interface: wifi.interface.clone(),
                    ip4_address: wifi.ip4_address.clone(),
                    ip6_address: wifi.ip6_address.clone(),
                })
            }
            ActiveConnection::Wifi(wifi) => Some(ActiveConnectionInfo::WiFi {
                name: wifi.ssid.clone(),
                uuid: Arc::from(wifi.uuid.as_str()),
                interface: wifi.interface.clone(),
                ip4_address: wifi.ip4_address.clone(),
                ip6_address: wifi.ip6_address.clone(),
                state: wifi.state,
                strength: wifi.strength.unwrap_or_default(),
                hw_address: wifi.bssid.clone().unwrap_or_default(),
            }),
            ActiveConnection::Vpn(vpn) => Some(ActiveConnectionInfo::Vpn {
                name: vpn.id.clone(),
                uuid: Arc::from(vpn.uuid.as_str()),
                state: vpn.state,
                interface: vpn.interface.clone(),
                ip4_address: vpn.ip4_address.clone(),
                ip6_address: vpn.ip6_address.clone(),
            }),
            ActiveConnection::Other(other)
                if matches!(other.connection_type.as_deref(), Some("gsm" | "cdma")) =>
            {
                Some(ActiveConnectionInfo::Mobile {
                    name: other.id.clone(),
                    uuid: Arc::from(other.uuid.as_str()),
                    interface: other.interface.clone(),
                    state: other.state,
                    ip4_address: other.ip4_address.clone(),
                    ip6_address: other.ip6_address.clone(),
                })
            }
            ActiveConnection::Other(_) | _ => None,
        })
        .collect();

    let mut wireless_access_points = summary
        .wifi_groups
        .iter()
        .filter(|group| !group.ssid.is_empty() && !group.strongest.ssid_bytes.is_empty())
        .map(|group| {
            let strongest = &group.strongest;
            AccessPoint {
                ssid: Arc::from(group.ssid.as_str()),
                network_type: network_type(strongest.security),
                hw_address: HwAddress::from_str(&strongest.bssid).unwrap_or_default(),
                strength: strongest.strength,
                state: DeviceState::from(&strongest.device_state),
                working: false,
                wps_push: strongest.security.wps,
                interface: Some(group.interface.clone()),
            }
        })
        .collect::<Vec<_>>();
    sort_access_points(&mut wireless_access_points);

    let mut known_access_points = summary
        .wifi_groups
        .iter()
        .filter(|group| group.known || group.active)
        .map(|group| {
            let strongest = &group.strongest;
            let device_state = DeviceState::from(&strongest.device_state);
            AccessPoint {
                ssid: Arc::from(group.ssid.as_str()),
                network_type: network_type(strongest.security),
                hw_address: HwAddress::from_str(&strongest.bssid).unwrap_or_default(),
                strength: strongest.strength,
                state: if group.active {
                    DeviceState::Activated
                } else if matches!(device_state, DeviceState::Activated) {
                    DeviceState::Disconnected
                } else {
                    device_state
                },
                working: false,
                wps_push: strongest.security.wps,
                interface: Some(group.interface.clone()),
            }
        })
        .collect::<Vec<_>>();

    sort_access_points(&mut known_access_points);

    let devices = snapshot
        .wifi_devices
        .iter()
        .map(|device| {
            let known_connections = summary
                .known_wifi
                .iter()
                .filter(|(ssid, _)| {
                    summary
                        .wifi_groups
                        .iter()
                        .any(|group| group.interface == device.interface && group.ssid == **ssid)
                })
                .map(|(ssid, _)| DeviceConnection { id: ssid.clone() })
                .collect();
            DeviceInfo {
                interface: device.interface.clone(),
                device_type: DeviceType::Wifi,
                active_connection: device
                    .active_ssid
                    .as_ref()
                    .map(|ssid| (DeviceConnection { id: ssid.clone() },)),
                known_connections,
            }
        })
        .collect();

    AppletSnapshot {
        state: NetworkManagerState {
            wifi_enabled: snapshot.wifi.enabled,
            airplane_mode: summary.airplane_mode.is_airplane_mode(),
            connectivity: summary.connectivity.state,
            active_conns,
            known_access_points,
            wireless_access_points,
        },
        devices,
        known_vpns,
        ssid_to_uuid,
        captive_portal_url: summary.connectivity.captive_portal_url.clone(),
        extras: snapshot_extras(&snapshot),
    }
}

impl CosmicNetworkApplet {
    fn apply_snapshot(&mut self, snapshot: AppletSnapshot) -> Task<cosmic::Action<Message>> {
        let previous_connectivity = self.nm_state.nm_state.connectivity;
        let previous_conns = self.nm_state.nm_state.active_conns.clone();
        self.nm_state.devices = snapshot.devices.into_iter().map(Arc::new).collect();
        self.nm_state.known_vpns = snapshot.known_vpns;
        self.nm_state.ssid_to_uuid = snapshot.ssid_to_uuid;
        self.captive_portal_url = snapshot.captive_portal_url;
        let wwan_was_present = self.extras.wwan_present;
        self.extras = snapshot.extras;
        self.update_nm_state(snapshot.state);
        let mut hardware_checks = Vec::new();
        if self.extras.wwan_present {
            hardware_checks.push(
                cosmic::task::future(async { Message::Modems(modem::modems().await) })
                    .map(cosmic::Action::App),
            );
        } else if wwan_was_present {
            self.modems.clear();
        }
        if self.ap_supported.is_none()
            && let Some(device) = self.nm_state.devices.first()
        {
            let interface = device.interface.clone();
            // Asked once; `Some(false)` meanwhile so it is not asked again
            self.ap_supported = Some(false);
            hardware_checks.push(
                cosmic::task::future(async move {
                    Message::ApSupport(hotspot::device_supports_ap(&interface).await)
                })
                .map(cosmic::Action::App),
            );
        }
        self.clear_completed_pending_vpn();

        for conn in &self.nm_state.nm_state.active_conns {
            self.seen.insert(
                conn.uuid().clone(),
                (conn.name().to_owned(), ConnectionKind::of(conn)),
            );
        }
        let notes = connection_notes(
            &previous_conns,
            &self.nm_state.nm_state.active_conns,
            |uuid| self.failure(uuid).is_some(),
        );
        self.outbox.extend(notes);

        let plugin_check =
            Task::batch(std::iter::once(self.check_vpn_plugins()).chain(hardware_checks));

        let connectivity = self.nm_state.nm_state.connectivity;
        if !previous_connectivity.is_captive() && connectivity.is_captive() {
            // Ask, rather than open a browser out of the blue
            self.outbox.push(Note {
                summary: fl!("notify-portal"),
                body: fl!("notify-portal-body"),
                icon: "network-wireless-no-route-symbolic",
                action: Some((
                    notify::Action::SignIn(self.portal_url()),
                    fl!("notify-sign-in"),
                )),
                tag: "portal".to_owned(),
            });
        }
        if previous_connectivity != ConnectivityState::Limited
            && connectivity == ConnectivityState::Limited
        {
            // Often a passing state while a connection comes up: only
            // notify when it lasts
            return Task::batch([
                plugin_check,
                cosmic::task::future(async {
                    tokio::time::sleep(LIMITED_NOTICE_DELAY).await;
                    Message::CheckLimited
                })
                .map(cosmic::Action::App),
            ]);
        }
        plugin_check
    }

    /// Looks for saved VPNs whose plugin is missing, when the saved VPNs
    /// changed since the last look
    fn check_vpn_plugins(&mut self) -> Task<cosmic::Action<Message>> {
        let plugin_vpns: Vec<Uuid> = self
            .nm_state
            .known_vpns
            .iter()
            .filter(|(_, settings)| matches!(settings, ConnectionSettings::Vpn { .. }))
            .map(|(uuid, _)| uuid.clone())
            .collect();
        if plugin_vpns == self.plugins_checked_for {
            return Task::none();
        }
        self.plugins_checked_for = plugin_vpns.clone();
        cosmic::task::future(async move {
            let types = auth_dialog::service_types(
                plugin_vpns.iter().map(|uuid| uuid.to_string()).collect(),
            )
            .await;
            let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
            Message::MissingPlugins(auth_dialog::missing_plugins(
                &types,
                &auth_dialog::installed_plugins(),
                &os_release,
            ))
        })
        .map(cosmic::Action::App)
    }

    /// The hotspot's connection, when it is up or coming up
    fn active_hotspot(&self) -> Option<Uuid> {
        let hotspot = self.extras.hotspot.as_ref()?;
        self.nm_state
            .nm_state
            .active_conns
            .iter()
            .find(|conn| conn.uuid() == hotspot)
            .map(|conn| conn.uuid().clone())
    }

    /// The Wi-Fi network in use, other than the hotspot
    fn active_wifi_client_name(&self) -> Option<String> {
        self.nm_state
            .nm_state
            .active_conns
            .iter()
            .filter(|conn| Some(conn.uuid()) != self.extras.hotspot.as_ref())
            .find(|conn| matches!(conn, ActiveConnectionInfo::WiFi { .. }))
            .map(|conn| conn.name().to_owned())
    }

    fn start_hotspot(&self) -> Task<cosmic::Action<Message>> {
        let Some(interface) = self.nm_state.devices.first().map(|d| d.interface.clone()) else {
            return Task::none();
        };
        let saved = self.extras.hotspot.as_ref().map(|uuid| uuid.to_string());
        cosmic::task::future(async move {
            match hotspot::start(&interface, saved.as_deref()).await {
                Ok(()) => Message::Refresh,
                Err(e) => Message::Error(format!("hotspot: {e}")),
            }
        })
        .map(cosmic::Action::App)
    }

    fn sample_traffic(&mut self) {
        if let Some(traffic) = self.traffic.as_mut()
            && let Some((rx, tx)) = details::read_counters(&traffic.interface)
        {
            traffic.sample(std::time::Instant::now(), rx, tx);
        }
    }

    fn portal_url(&self) -> String {
        self.captive_portal_url
            .clone()
            .unwrap_or_else(|| "http://204.pop-os.org/".to_owned())
    }

    /// The connection that carries traffic, to name in notifications
    fn primary_connection_name(&self) -> Option<&str> {
        self.nm_state
            .nm_state
            .active_conns
            .iter()
            .filter(|conn| matches!(conn.state(), ActiveConnectionState::Activated))
            .find(|conn| !matches!(conn, ActiveConnectionInfo::Vpn { .. }))
            .map(ActiveConnectionInfo::name)
    }

    /// Sends what is in the outbox, unless notifications are off or it is
    /// too soon after start or resume
    fn flush_outbox(&mut self) -> Task<cosmic::Action<Message>> {
        let notes = notes_to_send(
            std::mem::take(&mut self.outbox),
            self.notifications_enabled,
            self.quiet.is_quiet_at(std::time::Instant::now()),
        );
        self.send_notes(notes)
    }

    fn send_notes(&self, notes: Vec<Note>) -> Task<cosmic::Action<Message>> {
        Task::batch(notes.into_iter().map(|note| {
            let replaces = self.notifier.previous_id(&note.tag);
            cosmic::task::future(async move {
                match notify::send(&note, replaces).await {
                    Ok(id) => Message::NotificationSent {
                        tag: note.tag,
                        id,
                        action: note.action.map(|(action, _)| action),
                    },
                    Err(e) => Message::Error(format!("notification: {e}")),
                }
            })
            .map(cosmic::Action::App)
        }))
    }

    fn clear_completed_pending_vpn(&mut self) {
        let Some(pending) = self.nm_state.pending_vpn.as_ref() else {
            return;
        };
        if !self.nm_state.known_vpns.contains_key(&pending.uuid) {
            self.nm_state.pending_vpn = None;
            self.update_icon_name();
            return;
        }
        // Once NetworkManager has an active connection for the VPN, its state
        // says whether it is still connecting, so the pending marker is no
        // longer needed. It must not be read as "connected".
        let state = self
            .nm_state
            .nm_state
            .active_conns
            .iter()
            .find(|conn| conn.uuid() == &pending.uuid)
            .map(ActiveConnectionInfo::state);
        let completed = match pending.action {
            PendingVpnAction::Activate => state.is_some(),
            PendingVpnAction::Deactivate => {
                state.is_none_or(|state| matches!(state, ActiveConnectionState::Deactivated))
            }
        };
        if completed {
            self.nm_state.pending_vpn = None;
            self.update_icon_name();
        }
    }

    fn update_nm_state(&mut self, mut new_state: NetworkManagerState) {
        self.update_togglers(&new_state);
        // check for failed conns that can be reset
        for new_s in &mut new_state.active_conns {
            let ActiveConnectionInfo::WiFi { state, .. } = new_s else {
                continue;
            };

            if matches!(state, ActiveConnectionState::Activated) {
                self.failed_known_ssids.remove(new_s.name());
                continue;
            }
            if matches!(
                state,
                ActiveConnectionState::Activating | ActiveConnectionState::Deactivating
            ) {
                continue;
            }

            if self.nm_state.nm_state.active_conns.iter().any(|old_s| {
                matches!(
                    old_s,
                    ActiveConnectionInfo::WiFi {
                        state: ActiveConnectionState::Activating,
                        ..
                    } if new_s.name() == old_s.name()
                )
            }) {
                self.failed_known_ssids.insert(new_s.name().into());
            }
        }
        self.nm_state.nm_state = new_state;
        self.update_icon_name();
    }

    fn update_icon_name(&mut self) {
        let vpn_states = || {
            self.nm_state
                .nm_state
                .active_conns
                .iter()
                .filter(|conn| matches!(conn, ActiveConnectionInfo::Vpn { .. }))
                .map(ActiveConnectionInfo::state)
        };
        // The VPN icon only once a VPN is up; until then, the "acquiring" one
        if vpn_states().any(|state| matches!(state, ActiveConnectionState::Activated)) {
            self.icon_name = "network-vpn-symbolic".to_string();
            return;
        }
        if self
            .nm_state
            .pending_vpn
            .as_ref()
            .is_some_and(|pending| pending.action == PendingVpnAction::Activate)
            || vpn_states().any(|state| matches!(state, ActiveConnectionState::Activating))
        {
            self.icon_name = "network-vpn-acquiring-symbolic".to_string();
            return;
        }

        let no_internet = matches!(
            self.nm_state.nm_state.connectivity,
            ConnectivityState::Limited | ConnectivityState::Portal
        );
        self.icon_name =
            self.nm_state
                .nm_state
                .active_conns
                .iter()
                .fold(
                    "network-wired-disconnected-symbolic",
                    |icon_name, conn| match (icon_name, conn) {
                        (
                            "network-wired-disconnected-symbolic",
                            ActiveConnectionInfo::WiFi {
                                state: ActiveConnectionState::Activating,
                                ..
                            },
                        ) => "network-wireless-acquiring-symbolic",
                        (
                            "network-wired-disconnected-symbolic",
                            ActiveConnectionInfo::WiFi { .. },
                        ) if no_internet => "network-wireless-no-route-symbolic",
                        (
                            "network-wired-disconnected-symbolic",
                            ActiveConnectionInfo::WiFi { strength, .. },
                        ) => wifi_icon(*strength),

                        (
                            _,
                            ActiveConnectionInfo::Wired {
                                state: ActiveConnectionState::Activating,
                                ..
                            },
                        ) => "network-wired-acquiring-symbolic",
                        (_, ActiveConnectionInfo::Wired { .. }) => {
                            match self.nm_state.nm_state.connectivity {
                                ConnectivityState::Full => "network-wired-symbolic",
                                ConnectivityState::Limited | ConnectivityState::Portal => {
                                    "network-wired-no-route-symbolic"
                                }
                                _ => "network-wired-disconnected-symbolic",
                            }
                        }
                        _ => icon_name,
                    },
                )
                .to_string();
    }

    fn update_togglers(&mut self, state: &NetworkManagerState) {
        if self.nm_state.nm_state.wifi_enabled != state.wifi_enabled {
            self.nm_state.nm_state.wifi_enabled = state.wifi_enabled;
        }

        if self.nm_state.nm_state.airplane_mode != state.airplane_mode {
            self.nm_state.nm_state.airplane_mode = state.airplane_mode;
        }
    }

    /// Keeps the activation stage and the failure, if any, of each
    /// connection from NetworkManager's state signals
    fn record_watch_event(&mut self, event: WatchEvent) {
        let failed = match event {
            WatchEvent::Device { interface, state } => {
                self.device_states.insert(interface, state);
                None
            }
            WatchEvent::Resumed => {
                self.quiet.resumed_at(std::time::Instant::now());
                None
            }
            WatchEvent::Vpn {
                uuid,
                state,
                reason,
            } => {
                let uuid: Uuid = Arc::from(uuid);
                let progress = self.progress.entry(uuid.clone()).or_default();
                // PREPARE..IP_CONFIG_GET: a new attempt
                if (1..=4).contains(&state) {
                    progress.failure = None;
                }
                progress.vpn_state = Some(state);
                (state == VPN_STATE_FAILED
                    && reason != REASON_USER_DISCONNECTED
                    && reason != REASON_NO_SECRETS
                    && progress.failure.is_none())
                .then(|| {
                    progress.failure = Some(failure_text(reason));
                    uuid
                })
            }
            WatchEvent::Active {
                uuid,
                state,
                reason,
            } => {
                let uuid: Uuid = Arc::from(uuid);
                let progress = self.progress.entry(uuid.clone()).or_default();
                if state == AC_STATE_ACTIVATING {
                    progress.failure = None;
                }
                let mut failed = None;
                if state == AC_STATE_DEACTIVATED {
                    // Ended before it ever came up, and not because the
                    // user stopped it or cancelled a prompt
                    if progress.active_state != Some(AC_STATE_ACTIVATED)
                        && progress.failure.is_none()
                        && ![REASON_NONE, REASON_USER_DISCONNECTED, REASON_NO_SECRETS]
                            .contains(&reason)
                    {
                        progress.failure = Some(failure_text(reason));
                        failed = Some(uuid);
                    }
                    progress.vpn_state = None;
                }
                progress.active_state = Some(state);
                failed
            }
        };
        if let Some(uuid) = failed {
            self.note_failure(uuid);
        }
    }

    /// Queues the notification for a connection that failed to come up
    /// The name and kind of a saved wired or mobile profile
    fn profile_name(&self, uuid: &Uuid) -> Option<(String, ConnectionKind)> {
        let find = |profiles: &[Profile]| {
            profiles
                .iter()
                .find(|p| &p.uuid == uuid)
                .map(|p| p.name.clone())
        };
        find(&self.extras.wired_profiles)
            .map(|name| (name, ConnectionKind::Wired))
            .or_else(|| {
                find(&self.extras.mobile_profiles).map(|name| (name, ConnectionKind::Mobile))
            })
    }

    fn note_failure(&mut self, uuid: Uuid) {
        let reason = self.failure(&uuid).unwrap_or_default().to_owned();
        let known_vpn = self
            .nm_state
            .known_vpns
            .get(&uuid)
            .map(|settings| match settings {
                ConnectionSettings::Vpn { id } | ConnectionSettings::Wireguard { id } => id.clone(),
            });
        let (name, kind) = match (self.seen.get(&uuid), known_vpn) {
            (Some((name, kind)), _) => (name.clone(), *kind),
            (None, Some(name)) => (name, ConnectionKind::Vpn),
            (None, None) => match self.profile_name(&uuid) {
                Some(named) => named,
                // Not one the applet shows (e.g. a bridge): stay quiet
                None => return,
            },
        };
        let action = (kind == ConnectionKind::Vpn).then(|| {
            (
                notify::Action::RetryVpn(uuid.to_string()),
                fl!("notify-retry"),
            )
        });
        self.outbox.push(Note {
            summary: fl!("notify-failed", name = name.as_str()),
            body: reason,
            icon: kind.error_icon(),
            action,
            tag: format!("conn:{uuid}"),
        });
    }

    /// What an active connection is doing, in words: "Connected" only once
    /// NetworkManager says it is activated, else the stage it is in.
    fn status_text(&self, conn: &ActiveConnectionInfo) -> String {
        match conn.state() {
            ActiveConnectionState::Activated => fl!("connected"),
            ActiveConnectionState::Deactivating => fl!("disconnecting"),
            ActiveConnectionState::Activating => {
                let vpn_state = self
                    .progress
                    .get(conn.uuid())
                    .and_then(|progress| progress.vpn_state);
                let device_state = conn
                    .device_interface()
                    .and_then(|interface| self.device_states.get(interface).copied());
                stage_text(vpn_state, device_state).unwrap_or_else(|| fl!("connecting"))
            }
            _ => fl!("disconnected"),
        }
    }

    /// The last failure of a connection, if it has not been retried since
    fn failure(&self, uuid: &Uuid) -> Option<&str> {
        self.progress
            .get(uuid)
            .and_then(|progress| progress.failure.as_deref())
    }

    /// A row for a connection NetworkManager has active (or is activating):
    /// icon, name, the real status, extra detail lines, and a button to
    /// disconnect it, or to cancel it while it is still connecting.
    fn active_connection_row<'a>(
        &'a self,
        conn: &'a ActiveConnectionInfo,
        icon_name: &'static str,
        icon_size: u16,
        details: Vec<Element<'a, Message>>,
        trailing: Option<Element<'a, Message>>,
    ) -> Element<'a, Message> {
        let state = conn.state();
        let transitioning = matches!(
            state,
            ActiveConnectionState::Activating | ActiveConnectionState::Deactivating
        );

        let mut info = Vec::with_capacity(details.len() + 2);
        info.push(text::body(conn.name()).into());
        info.push(text(self.status_text(conn)).size(12).into());
        info.extend(details);

        let mut items = vec![
            Element::from(icon::from_name(icon_name).size(icon_size).symbolic(true)),
            column::with_children(info).width(Length::Fill).into(),
        ];
        if transitioning {
            items.push(indeterminate_circular().size(24.0).into());
        }
        if let Some(trailing) = trailing {
            items.push(trailing);
        }
        let expanded = self.expanded.as_ref() == Some(conn.uuid());
        items.push(
            button::icon(
                icon::from_name(if expanded {
                    "go-up-symbolic"
                } else {
                    "go-down-symbolic"
                })
                .size(16),
            )
            .on_press(Message::ToggleDetails(conn.uuid().clone()))
            .into(),
        );
        if !matches!(state, ActiveConnectionState::Deactivating) {
            let label = if matches!(state, ActiveConnectionState::Activating) {
                fl!("cancel")
            } else {
                fl!("disconnect")
            };
            items.push(
                button::standard(label)
                    .on_press(Message::DisconnectConnection(conn.uuid().clone()))
                    .into(),
            );
        }

        let row = container(
            row::with_children(items)
                .align_y(Alignment::Center)
                .spacing(8),
        )
        .padding(menu_control_padding())
        .width(Length::Fill);
        if !expanded {
            return row.into();
        }
        column::with_capacity(2)
            .push(row)
            .push(self.details_view(conn))
            .into()
    }

    /// Addresses, link, traffic and actions of an expanded connection
    fn details_view<'a>(&'a self, conn: &'a ActiveConnectionInfo) -> Element<'a, Message> {
        let kind = ConnectionKind::of(conn);
        let mut lines: Vec<(String, String)> = Vec::new();
        if let Some((_, details)) = self.details.as_ref().filter(|(u, _)| u == conn.uuid()) {
            lines = detail_lines(details);
        }
        if kind == ConnectionKind::Mobile
            && let Some(modem) = self.modems.first()
        {
            lines.splice(0..0, modem_lines(modem));
        }

        let mut col = column::with_capacity(lines.len() + 4).spacing(4);
        if lines.is_empty() && self.details.is_none() {
            col = col.push(text(fl!("loading")).size(12));
        }
        for (label, value) in lines {
            col = col.push(
                row::with_children([
                    text(label).size(12).width(Length::FillPortion(2)).into(),
                    text(value).size(12).width(Length::FillPortion(3)).into(),
                ])
                .spacing(8),
            );
        }

        if let Some(traffic) = self.traffic.as_ref() {
            let (down, up) = traffic.current().unwrap_or((0.0, 0.0));
            col = col
                .push(
                    text(format!(
                        "↓ {}   ↑ {}",
                        details::format_rate(down),
                        details::format_rate(up)
                    ))
                    .size(12),
                )
                .push(traffic_graph(traffic));
        }

        if let Some((_, data)) = self.qr.as_ref().filter(|(u, _)| u == conn.uuid()) {
            col = col.push(
                column::with_capacity(3)
                    .push(text(fl!("share-scan")).size(12))
                    .push(cosmic::widget::qr_code::QRCode::new(data).cell_size(4))
                    .push(button::standard(fl!("close")).on_press(Message::CloseQr))
                    .spacing(8)
                    .align_x(Alignment::Center)
                    .width(Length::Fill),
            );
        }

        let mut actions = vec![Element::from(
            button::standard(fl!("configure"))
                .on_press(Message::Configure(conn.uuid().clone(), kind)),
        )];
        if kind == ConnectionKind::Wifi {
            actions.push(
                button::standard(fl!("share"))
                    .on_press(Message::ShareWifi(conn.uuid().clone()))
                    .into(),
            );
            actions.push(
                button::destructive(fl!("forget"))
                    .on_press(Message::AskForget(
                        conn.uuid().clone(),
                        conn.name().to_owned(),
                    ))
                    .into(),
            );
        }
        col = col.push(row::with_children(actions).spacing(8));

        container(col)
            .padding([0, 16, 8, 48])
            .width(Length::Fill)
            .into()
    }

    fn view_window_return<'a>(
        &'a self,
        mut content: cosmic::iced::widget::Column<'a, Message, cosmic::Theme>,
    ) -> Element<'a, Message> {
        let Spacing {
            space_xxs, space_s, ..
        } = theme::active().cosmic().spacing;

        content = content
            .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]))
            .push(padded_control(
                toggler(self.notifications_enabled)
                    .label(fl!("notifications"))
                    .on_toggle(Message::ToggleNotifications)
                    .text_size(14)
                    .width(Length::Fill),
            ))
            .push(menu_button(text::body(fl!("settings"))).on_press(Message::OpenSettings));

        // The internet is not reachable through the connection
        let connectivity = self.nm_state.nm_state.connectivity;
        let banner: Option<Element<'a, Message>> = if connectivity.is_captive() {
            Some(
                padded_control(
                    row::with_children([
                        Element::from(
                            icon::from_name("network-wireless-no-route-symbolic")
                                .size(24)
                                .symbolic(true),
                        ),
                        text::body(fl!("banner-portal")).width(Length::Fill).into(),
                        button::suggested(fl!("notify-sign-in"))
                            .on_press(Message::SignInToNetwork)
                            .into(),
                    ])
                    .align_y(Alignment::Center)
                    .spacing(8),
                )
                .into(),
            )
        } else if connectivity == ConnectivityState::Limited
            && self.primary_connection_name().is_some()
        {
            Some(
                padded_control(
                    row::with_children([
                        Element::from(
                            icon::from_name("network-no-route-symbolic")
                                .size(24)
                                .symbolic(true),
                        ),
                        text::body(fl!("banner-limited")).width(Length::Fill).into(),
                    ])
                    .align_y(Alignment::Center)
                    .spacing(8),
                )
                .into(),
            )
        } else {
            None
        };
        if let Some(banner) = banner {
            content = column::with_capacity(3)
                .push(banner)
                .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]))
                .push(content);
        }

        if let Some(name) = self.confirm_hotspot.as_ref() {
            content = column::with_capacity(3)
                .push(padded_control(
                    column::with_capacity(3)
                        .push(text::body(fl!("hotspot-confirm")))
                        .push(text(fl!("hotspot-explain", network = name.as_str())).size(12))
                        .push(
                            row::with_children([
                                button::standard(fl!("cancel"))
                                    .on_press(Message::CancelHotspot)
                                    .into(),
                                button::suggested(fl!("turn-on"))
                                    .on_press(Message::ConfirmHotspot)
                                    .into(),
                            ])
                            .spacing(24),
                        )
                        .spacing(8)
                        .align_x(Alignment::Center),
                ))
                .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]))
                .push(content);
        }

        if let Some((modem, lock)) = self
            .modems
            .iter()
            .find_map(|m| m.sim.as_ref().and(m.lock).map(|lock| (m, lock)))
        {
            content = column::with_capacity(3)
                .push(sim_unlock_view(
                    modem,
                    lock,
                    self.sim_code.as_ref(),
                    self.sim_new_pin.as_ref(),
                    self.sim_error.as_deref(),
                ))
                .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]))
                .push(content);
        }

        if let Some((_, name)) = self.confirm_forget.as_ref() {
            content = column::with_capacity(3)
                .push(padded_control(
                    column::with_capacity(2)
                        .push(text::body(fl!("forget-confirm", name = name.as_str())))
                        .push(text(fl!("forget-explain")).size(12))
                        .push(
                            row::with_children([
                                button::standard(fl!("cancel"))
                                    .on_press(Message::CancelForget)
                                    .into(),
                                button::destructive(fl!("forget"))
                                    .on_press(Message::ConfirmForget)
                                    .into(),
                            ])
                            .spacing(24),
                        )
                        .spacing(8)
                        .align_x(Alignment::Center),
                ))
                .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]))
                .push(content);
        }

        // Secrets NetworkManager is waiting for come first
        if let Some(prompt) = self.nm_state.secret_prompt.as_ref() {
            content = column::with_capacity(3)
                .push(secret_prompt_view(prompt))
                .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]))
                .push(content);
        }

        self.core
            .applet
            .popup_container(content.padding([8, 0, 8, 0]))
            .into()
    }

    fn connect_vpn(&mut self, uuid: Arc<str>) -> Task<cosmic::Action<Message>> {
        cosmic::task::future(async move {
            // The user may have to answer a password or MFA prompt, which takes
            // longer than nmrs's default 30 s. Its state signals show progress
            // meanwhile, so this only bounds how long the call is waited for.
            let timeouts = TimeoutConfig::default().with_connection_timeout(VPN_CONNECT_TIMEOUT);
            let error = match NmrsManager::with_config(timeouts).await {
                Ok(nm) => nm
                    .connect_by_uuid(&uuid, ConnectByUuidConfig::default())
                    .await
                    .err()
                    .map(|e| format!("activate VPN {uuid}: {e}")),
                Err(e) => Some(format!("nmrs init: {e}")),
            };
            Message::VpnOperationFinished {
                uuid,
                action: PendingVpnAction::Activate,
                error,
            }
        })
        .map(cosmic::Action::App)
    }
}

/// Registers the applet's secret agent with NetworkManager and yields its
/// events for the applet to handle.
fn secret_agent_task(
    identifier: String,
    mut reregister_requests: UnboundedReceiver<()>,
) -> Task<nm_agent::Event> {
    cosmic::Task::stream(async_fn_stream::fn_stream(move |emitter| async move {
        let (agent, mut events) = match nm_agent::Agent::register(identifier).await {
            Ok(pair) => pair,
            Err(e) => {
                emitter.emit(nm_agent::Event::Failed(e.to_string())).await;
                return;
            }
        };
        loop {
            tokio::select! {
                event = events.next() => match event {
                    Some(event) => emitter.emit(event).await,
                    None => break,
                },
                Some(()) = reregister_requests.next() => {
                    if let Err(e) = agent.reregister().await {
                        tracing::warn!("failed to re-register secret agent: {e}");
                    }
                },
            }
        }
    }))
}

/// Splits NetworkManager's VPN hints into the secret names to reply with, the
/// plugin's message, and whether the answer may be echoed. Besides plain
/// secret names (`password`), plugins send `x-vpn-message:<text>` and, for an
/// MFA challenge, `x-dynamic-challenge[-echo]:<secret name>`. Replying under
/// the raw hint makes the plugin ask again forever.
fn parse_vpn_hints(hints: &[String]) -> (Vec<String>, Option<String>, bool) {
    let mut keys = Vec::new();
    let mut message = None;
    let mut echo = false;
    for hint in hints {
        if let Some(text) = hint.strip_prefix("x-vpn-message:") {
            message = Some(text.to_owned());
        } else if let Some(key) = hint.strip_prefix("x-dynamic-challenge-echo:") {
            keys.push(key.to_owned());
            echo = true;
        } else if let Some(key) = hint.strip_prefix("x-dynamic-challenge:") {
            keys.push(key.to_owned());
        } else {
            keys.push(hint.clone());
        }
    }
    (keys, message, echo)
}

/// How the standalone prompt dialog ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptDialogResult {
    /// The prompt carries the answer
    Answered,
    Cancelled,
    /// No dialog could be shown: prompt in the popup instead
    Unavailable,
}

/// The `zenity` command for a prompt
fn prompt_dialog_command(prompt: &SecretPrompt) -> std::process::Command {
    let mut text = prompt.title.clone();
    if let Some(message) = &prompt.message {
        text.push('\n');
        text.push_str(message);
    }
    let mut cmd = std::process::Command::new("zenity");
    cmd.args(["--title", &fl!("network"), "--timeout", "180"]);
    if prompt.identity.is_some() {
        cmd.args(["--password", "--username"]);
    } else {
        cmd.args(["--entry", "--text", &text]);
        if prompt.password_hidden {
            cmd.arg("--hide-text");
        }
    }
    cmd
}

/// Reads `zenity`'s answer into the prompt: the entry, or `user|password`.
fn read_prompt_answer(prompt: &mut SecretPrompt, output: &str) {
    let output = output.trim_end_matches('\n');
    if prompt.identity.is_some()
        && let Some((user, password)) = output.split_once('|')
    {
        prompt.identity = Some(user.to_owned());
        prompt.password = SecureString::from(password.to_owned());
    } else {
        prompt.password = SecureString::from(output.to_owned());
    }
}

/// Asks for secrets in a `zenity` dialog of its own, so the prompt appears
/// without the applet being open.
async fn prompt_dialog(mut prompt: SecretPrompt) -> Message {
    let mut cmd = prompt_dialog_command(&prompt);
    let result = match tokio::task::spawn_blocking(move || cmd.output()).await {
        Ok(Ok(output)) if output.status.success() => {
            read_prompt_answer(&mut prompt, &String::from_utf8_lossy(&output.stdout));
            PromptDialogResult::Answered
        }
        // Closed, cancelled or timed out
        Ok(Ok(_)) => PromptDialogResult::Cancelled,
        // zenity is missing or could not start
        _ => PromptDialogResult::Unavailable,
    };
    Message::PromptDialog(prompt, result)
}

#[derive(Debug, Clone)]
pub(crate) enum Message {
    TogglePopup,
    CloseRequested(window::Id),
    ToggleAirplaneMode(bool),
    ToggleVisibleNetworks,
    SelectWirelessAccessPoint(AccessPoint),
    CancelNewConnection,
    Token(TokenUpdate),
    OpenSettings,
    ResetFailedKnownSsid(String, HwAddress),
    TogglePasswordVisibility,
    FocusSecureInput,
    NoOp,
    #[allow(dead_code)] // required by `cosmic::applet` surface path; not always emitted
    Surface(surface::Action<Message>),
    ActivateVpn(Arc<str>), // UUID of VPN to activate
    VpnOperationFinished {
        uuid: Arc<str>,
        action: PendingVpnAction,
        error: Option<String>,
    },
    ToggleVpnList, // Show/hide available VPNs
    /// An event from the secret agent
    Agent(nm_agent::Event),
    /// The agent did what it could without the user
    Resolved(Resolution),
    /// Connect to a WiFi network access point.
    Connect(Ssid, HwAddress),
    /// Connect with a password
    ConnectWithPassword,
    ConnectionAttemptFinished {
        access_point: AccessPoint,
        success: bool,
        error: Option<String>,
    },
    /// An error occurred.
    Error(String),
    /// Identity update from the dialog
    IdentityUpdate(String),
    /// An update from NetworkManager.
    NetworkEvent(NetworkEvent),
    /// Update the password from the dialog
    PasswordUpdate(SecureString),
    /// Update applet state from NetworkManager.
    Snapshot(AppletSnapshot),
    /// Toggle WiFi access
    WiFiEnable(bool),
    /// Refresh state
    Refresh,
    TogglePromptVisibility,
    SubmitPrompt,
    /// The answer from the prompt dialog
    PromptDialog(SecretPrompt, PromptDialogResult),
    PromptPasswordUpdate(SecureString),
    PromptIdentityUpdate(String),
    CancelPrompt,
    /// Selects a device to display connections from
    SelectDevice(Option<Arc<DeviceInfo>>),
    /// A connection or device state change from NetworkManager
    Watch(WatchEvent),
    /// Disconnect an active connection, or cancel it while it connects
    DisconnectConnection(Uuid),
    NotificationSent {
        tag: String,
        id: u32,
        action: Option<notify::Action>,
    },
    NotificationSignal(notify::Signal),
    /// Connectivity went limited a while ago: notify if it still is
    CheckLimited,
    ToggleNotifications(bool),
    SignInToNetwork,
    /// Show or hide the details of an active connection
    ToggleDetails(Uuid),
    Details(Uuid, Option<Details>),
    TrafficTick,
    ScanTick,
    /// Open the editor for a saved connection
    Configure(Uuid, ConnectionKind),
    AskForget(Uuid, String),
    ConfirmForget,
    CancelForget,
    ShareWifi(Uuid),
    WifiQr(Uuid, Option<String>),
    CloseQr,
    SearchChanged(String),
    MissingPlugins(HashMap<String, String>),
    /// Connect a saved wired or mobile connection
    ActivateProfile(Uuid),
    WwanEnable(bool),
    Modems(Vec<Modem>),
    SimCodeUpdate(SecureString),
    SimNewPinUpdate(SecureString),
    UnlockSim,
    SimUnlocked(Result<(), String>),
    ApSupport(bool),
    ToggleHotspot(bool),
    ConfirmHotspot,
    CancelHotspot,
}

impl cosmic::Application for CosmicNetworkApplet {
    type Message = Message;
    type Executor = cosmic::SingleThreadExecutor;
    type Flags = ();
    const APP_ID: &'static str = config::APP_ID;

    fn init(core: cosmic::app::Core, _flags: ()) -> (Self, app::Task<Message>) {
        let applet = Self {
            core,
            icon_name: "network-wired-disconnected-symbolic".to_string(),
            token_tx: None,
            notifications_enabled: config::notifications_enabled(),
            ..Default::default()
        };

        let uuid = uuid::Uuid::new_v4().to_string().replace("-", "_");
        let my_id = format!("io.github.ilikehamradio.CosmicAppletNetworkPlus._{uuid}.SecretAgent");
        let (secret_agent_reregister_tx, secret_agent_reregister_rx) = unbounded();

        (
            Self {
                secret_agent_reregister_tx: Some(secret_agent_reregister_tx),
                ..applet
            },
            Task::batch(vec![
                snapshot_task(),
                network_events_task(),
                Task::stream(nm_watch::watch()).map(Message::Watch),
                Task::stream(notify::signals()).map(Message::NotificationSignal),
                secret_agent_task(my_id, secret_agent_reregister_rx).map(Message::Agent),
            ])
            .map(cosmic::Action::App),
        )
    }

    fn core(&self) -> &cosmic::app::Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut cosmic::app::Core {
        &mut self.core
    }

    fn update(&mut self, message: Message) -> app::Task<Message> {
        let task = self.handle(message);
        let notes = self.flush_outbox();
        Task::batch([task, notes])
    }

    fn view(&self) -> Element<'_, Message> {
        self.core
            .applet
            .autosize_window(
                self.core
                    .applet
                    .icon_button(&self.icon_name)
                    .on_press(Message::TogglePopup),
            )
            .into()
    }

    fn view_window(&self, _id: window::Id) -> Element<'_, Message> {
        let Spacing {
            space_xxs, space_s, ..
        } = theme::active().cosmic().spacing;

        let mut vpn_ethernet_col: cosmic::iced::widget::Column<Message, cosmic::Theme> =
            cosmic::widget::column::with_capacity(1);
        let mut known_wifi = Vec::new();
        for conn in &self.nm_state.nm_state.active_conns {
            if self.active_device.as_ref().is_some_and(|d| {
                d.active_connection
                    .as_ref()
                    .is_none_or(|a| a.0.id != conn.name())
            }) {
                continue;
            }
            match conn {
                ActiveConnectionInfo::Vpn {
                    ip4_address,
                    ip6_address,
                    ..
                } => {
                    let row = self.active_connection_row(
                        conn,
                        "network-vpn-symbolic",
                        40,
                        ip_address_elements(ip4_address, ip6_address),
                        None,
                    );
                    vpn_ethernet_col = vpn_ethernet_col.push(row).push(
                        padded_control(divider::horizontal::default())
                            .padding([space_xxs, space_s]),
                    );
                }
                ActiveConnectionInfo::Wired {
                    speed,
                    ip4_address,
                    ip6_address,
                    ..
                } => {
                    let mut details = ip_address_elements(ip4_address, ip6_address);
                    // Only show speed if it's greater than 0
                    if *speed > 0 {
                        details.push(text(link_speed_text(*speed)).size(12).into());
                    }
                    let row = self.active_connection_row(
                        conn,
                        "network-wired-symbolic",
                        40,
                        details,
                        None,
                    );
                    vpn_ethernet_col = vpn_ethernet_col.push(row).push(
                        padded_control(divider::horizontal::default())
                            .padding([space_xxs, space_s]),
                    );
                }
                ActiveConnectionInfo::Mobile {
                    ip4_address,
                    ip6_address,
                    ..
                } => {
                    let row = self.active_connection_row(
                        conn,
                        "network-cellular-signal-excellent-symbolic",
                        40,
                        ip_address_elements(ip4_address, ip6_address),
                        None,
                    );
                    vpn_ethernet_col = vpn_ethernet_col.push(row).push(
                        padded_control(divider::horizontal::default())
                            .padding([space_xxs, space_s]),
                    );
                }
                ActiveConnectionInfo::WiFi {
                    name,
                    ip4_address,
                    ip6_address,
                    strength,
                    hw_address,
                    ..
                } => {
                    let retry = self.failed_known_ssids.contains(name.as_str()).then(|| {
                        Element::from(
                            cosmic::widget::button::icon(
                                from_name("view-refresh-symbolic").size(16),
                            )
                            .icon_size(16)
                            .on_press(Message::ResetFailedKnownSsid(
                                name.clone(),
                                HwAddress::from_str(hw_address).unwrap_or_default(),
                            )),
                        )
                    });
                    let icon_name = match conn.state() {
                        ActiveConnectionState::Activating => "network-wireless-acquiring-symbolic",
                        _ => wifi_icon(*strength),
                    };
                    known_wifi.push(self.active_connection_row(
                        conn,
                        icon_name,
                        24,
                        ip_address_elements(ip4_address, ip6_address),
                        retry,
                    ));
                }
            }
        }

        let mut content = cosmic::widget::column::with_capacity(known_wifi.len() + 1);

        if let Some(active_device) = self.active_device.as_ref() {
            let menu_row = row::with_children::<'_, Message, cosmic::Theme, _>([
                Element::<'_, Message>::from(
                    container(
                        icon::from_name("go-previous-symbolic")
                            .size(16)
                            .symbolic(true),
                    )
                    .align_x(Alignment::Start)
                    .align_y(Alignment::Center)
                    .width(Length::Fixed(24.0))
                    .height(Length::Fixed(24.0)),
                ),
                text::body(&active_device.interface)
                    .width(Length::Fill)
                    .height(Length::Fixed(24.0))
                    .align_y(Alignment::Center)
                    .into(),
            ]);
            content = content
                .push(vpn_ethernet_col)
                .push(menu_button(menu_row).on_press(Message::SelectDevice(None)));
        } else {
            let active = &self.nm_state.nm_state.active_conns;
            let mut profiles = Vec::new();
            if self.extras.has_wired_device {
                profiles.extend(profile_rows(
                    self,
                    inactive_profiles(&self.extras.wired_profiles, active),
                    ConnectionKind::Wired,
                ));
            }
            if self.extras.wwan_present && self.extras.wwan_enabled {
                profiles.extend(profile_rows(
                    self,
                    inactive_profiles(&self.extras.mobile_profiles, active),
                    ConnectionKind::Mobile,
                ));
            }
            if !profiles.is_empty() {
                vpn_ethernet_col = vpn_ethernet_col.push(column::with_children(profiles)).push(
                    padded_control(divider::horizontal::default()).padding([space_xxs, space_s]),
                );
            }
            if self.extras.wwan_present && !self.nm_state.nm_state.airplane_mode {
                vpn_ethernet_col = vpn_ethernet_col.push(padded_control(
                    toggler(self.extras.wwan_enabled)
                        .label(fl!("mobile-broadband"))
                        .on_toggle(Message::WwanEnable)
                        .text_size(14)
                        .width(Length::Fill),
                ));
            }
            let menu_column = column::with_children([
                Element::from(vpn_ethernet_col),
                padded_control(
                    toggler(self.nm_state.nm_state.airplane_mode)
                        .label(fl!("airplane-mode"))
                        .on_toggle(Message::ToggleAirplaneMode)
                        .text_size(14)
                        .width(Length::Fill),
                )
                .into(),
                padded_control(divider::horizontal::default())
                    .padding([space_xxs, space_s])
                    .into(),
            ])
            .align_x(Alignment::Center);
            content = content
                .push(Element::from(menu_column))
                .push(padded_control(
                    toggler(self.nm_state.nm_state.wifi_enabled)
                        .label(fl!("wifi"))
                        .on_toggle(Message::WiFiEnable)
                        .text_size(14)
                        .width(Length::Fill),
                ))
                .align_x(Alignment::Center);
            if shows_hotspot(
                self.ap_supported,
                self.nm_state.nm_state.wifi_enabled,
                self.nm_state.nm_state.airplane_mode,
            ) {
                content = content.push(padded_control(
                    toggler(self.active_hotspot().is_some())
                        .label(fl!("hotspot"))
                        .on_toggle(Message::ToggleHotspot)
                        .text_size(14)
                        .width(Length::Fill),
                ));
            }
        }
        if self.nm_state.nm_state.airplane_mode {
            content = content.push(
                column::with_children([
                    Element::from(
                        padded_control(divider::horizontal::default())
                            .padding([space_xxs, space_s]),
                    ),
                    icon::from_name("airplane-mode-symbolic")
                        .size(48)
                        .symbolic(true)
                        .into(),
                    text::body(fl!("airplane-mode-on")).into(),
                    text(fl!("turn-off-airplane-mode")).size(12).into(),
                ])
                .spacing(8)
                .padding([0, 0, 8, 0])
                .align_x(Alignment::Center)
                .width(Length::Fill),
            );

            // Show VPN connections even in airplane mode
            if !self.nm_state.known_vpns.is_empty() {
                content = content.push(vpn_section(self, space_xxs, space_s));
            }

            return self.view_window_return(content);
        }

        if !self.nm_state.nm_state.wifi_enabled && !self.nm_state.known_vpns.is_empty() {
            // Add VPN connections section when WiFi is disabled
            content = content.push(vpn_section(self, space_xxs, space_s));

            return self.view_window_return(content);
        }

        content = content
            .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]));

        // TODO sorting?
        let wireless_hw_devices = self
            .nm_state
            .devices
            .iter()
            .filter(|d| matches!(d.device_type, DeviceType::Wifi))
            .collect::<Vec<_>>();

        if wireless_hw_devices.len() > 1 && self.active_device.is_none() {
            for interface in wireless_hw_devices {
                let display_name = interface.interface.to_string();

                let is_connected = interface.active_connection.is_some();
                let mut btn_content = vec![
                    column::with_children([
                        text::body(display_name).into(),
                        column::with_children([text("Adapter").size(10).into()]).into(),
                    ])
                    .width(Length::Fill)
                    .into(),
                ];
                if is_connected {
                    btn_content.push(
                        text::body(fl!("connected"))
                            .width(Length::Fill)
                            .align_x(Alignment::End)
                            .into(),
                    );
                }
                btn_content.push(
                    icon::from_name("go-next-symbolic")
                        .size(16)
                        .symbolic(true)
                        .into(),
                );
                content = content.push(Element::from(
                    menu_button(
                        row::with_children(btn_content)
                            .align_y(Alignment::Center)
                            .spacing(8),
                    )
                    .on_press(Message::SelectDevice(Some(interface.clone()))),
                ));
            }

            return self.view_window_return(content);
        }

        for known in &self.nm_state.nm_state.known_access_points {
            if matches!(known.state, DeviceState::Activated) {
                continue;
            }
            if let Some(active_device) = self.active_device.as_ref()
                && active_device
                    .known_connections
                    .iter()
                    .all(|c| c.id != *known.ssid)
            {
                continue;
            }
            let mut btn_content = Vec::with_capacity(2);
            let ssid = text::body(known.ssid.as_ref()).width(Length::Fill);
            if known.working {
                btn_content.push(
                    icon::from_name("network-wireless-acquiring-symbolic")
                        .size(24)
                        .symbolic(true)
                        .into(),
                );
                btn_content.push(ssid.into());
                btn_content.push(indeterminate_circular().size(24.0).into());
            } else if matches!(known.state, DeviceState::Unavailable) {
                btn_content.push(
                    icon::from_name("network-wireless-disconnected-symbolic")
                        .size(24)
                        .symbolic(true)
                        .into(),
                );
                btn_content.push(ssid.into());
            } else {
                btn_content.push(
                    icon::from_name(wifi_icon(known.strength))
                        .size(24)
                        .symbolic(true)
                        .into(),
                );
                btn_content.push(ssid.into());
            }

            if let Some(uuid) = self.nm_state.ssid_to_uuid.get(known.ssid.as_ref()) {
                btn_content.push(
                    cosmic::widget::button::icon(from_name("user-trash-symbolic").size(16))
                        .icon_size(16)
                        .on_press(Message::AskForget(
                            Arc::from(uuid.as_ref()),
                            known.ssid.to_string(),
                        ))
                        .into(),
                );
            }
            if self.failed_known_ssids.contains(known.ssid.as_ref()) {
                btn_content.push(
                    cosmic::widget::button::icon(from_name("view-refresh-symbolic").size(16))
                        .icon_size(16)
                        .on_press(Message::ResetFailedKnownSsid(
                            known.ssid.to_string(),
                            known.hw_address,
                        ))
                        .into(),
                );
            }

            let mut btn = menu_button(
                row::with_children(btn_content)
                    .align_y(Alignment::Center)
                    .spacing(8),
            );
            btn = match known.state {
                // Activated entries are skipped above (shown in the active
                // connections section instead), so no Disconnect arm is needed here.
                DeviceState::Failed
                | DeviceState::Unknown
                | DeviceState::Unmanaged
                | DeviceState::Disconnected
                | DeviceState::NeedAuth => {
                    btn.on_press(Message::Connect(known.ssid.clone(), known.hw_address))
                }
                _ => btn,
            };
            known_wifi.push(Element::from(
                row::with_capacity(1).push(btn).align_y(Alignment::Center),
            ));
        }
        let has_known_wifi = !known_wifi.is_empty();
        content = content.push(column::with_children(known_wifi));
        if has_known_wifi {
            content = content
                .push(padded_control(divider::horizontal::default()).padding([space_xxs, space_s]));
        }

        let dropdown_icon = if self.show_visible_networks {
            "go-up-symbolic"
        } else {
            "go-down-symbolic"
        };
        let available_connections_btn = menu_button(row::with_children([
            Element::from(
                text::body(fl!("visible-wireless-networks"))
                    .width(Length::Fill)
                    .height(Length::Fixed(24.0))
                    .align_y(Alignment::Center),
            ),
            container(icon::from_name(dropdown_icon).size(16).symbolic(true))
                .center(Length::Fixed(24.0))
                .into(),
        ]))
        .on_press(Message::ToggleVisibleNetworks);
        content = content.push(available_connections_btn);

        if !self.show_visible_networks {
            if !self.nm_state.known_vpns.is_empty() {
                content = content.push(vpn_section(self, space_xxs, space_s));
            }
            return self.view_window_return(content);
        }

        if let Some(new_conn_state) = self.new_connection.as_ref() {
            match new_conn_state {
                NewConnectionState::EnterPassword {
                    access_point,
                    description,
                    identity,
                    password,
                    password_hidden,
                } => {
                    let id = padded_control(
                        row::with_children([
                            Element::from(
                                icon::from_name("network-wireless-acquiring-symbolic")
                                    .size(24)
                                    .symbolic(true),
                            ),
                            text::body(access_point.ssid.as_ref()).into(),
                        ])
                        .align_y(Alignment::Center)
                        .spacing(12),
                    );
                    content = content.push(id);

                    let is_enterprise = matches!(access_point.network_type, NetworkType::Eap);
                    let enter_password_col = cosmic::widget::column::with_capacity(4)
                        .push_maybe(is_enterprise.then(|| text::body(fl!("identity"))))
                        .push_maybe(is_enterprise.then(|| {
                            text_input::text_input("", identity).on_input(Message::IdentityUpdate)
                        }))
                        .push(text::body(fl!("enter-password")))
                        .push_maybe(description.as_ref().map(|d| text::body(d.clone())))
                        .push(
                            text_input::secure_input(
                                "",
                                password.unsecure(),
                                Some(Message::TogglePasswordVisibility),
                                *password_hidden,
                            )
                            .id(SECURE_INPUT_WIFI.clone())
                            .on_input(|s| Message::PasswordUpdate(SecureString::from(s)))
                            .on_paste(|s| Message::PasswordUpdate(SecureString::from(s)))
                            .on_submit(|_| Message::ConnectWithPassword),
                        )
                        .push_maybe(
                            access_point.wps_push.then(|| {
                                container(text::body(fl!("router-wps-button"))).padding(8)
                            }),
                        )
                        .push(
                            row::with_children([
                                Element::from(
                                    button::standard(fl!("cancel"))
                                        .on_press(Message::CancelNewConnection),
                                ),
                                Element::from(
                                    button::suggested(fl!("connect"))
                                        .on_press(Message::ConnectWithPassword),
                                ),
                            ])
                            .spacing(24),
                        );
                    let col =
                        padded_control(enter_password_col.spacing(8).align_x(Alignment::Center))
                            .align_x(Alignment::Center);
                    content = content.push(col);
                }
                NewConnectionState::Waiting(access_point) => {
                    let id = row::with_children([
                        Element::from(
                            icon::from_name("network-wireless-acquiring-symbolic")
                                .size(24)
                                .symbolic(true),
                        ),
                        text::body(access_point.ssid.as_ref()).into(),
                    ])
                    .align_y(Alignment::Center)
                    .width(Length::Fill)
                    .spacing(12);
                    let connecting = padded_control(
                        row::with_children([
                            Element::from(id),
                            indeterminate_circular().size(24.0).into(),
                        ])
                        .spacing(8),
                    );
                    content = content.push(connecting);
                }
                NewConnectionState::Failure(access_point) => {
                    let id = padded_control(
                        row::with_children([
                            Element::from(
                                icon::from_name("network-wireless-error-symbolic")
                                    .size(24)
                                    .symbolic(true),
                            ),
                            text::body(access_point.ssid.as_ref()).into(),
                        ])
                        .align_y(Alignment::Center)
                        .spacing(12),
                    )
                    .align_x(Alignment::Center);
                    content = content.push(id);
                    let col = padded_control(
                        column::with_children([
                            Element::from(text(fl!("unable-to-connect"))),
                            text(fl!("check-wifi-connection")).into(),
                            row::with_children([
                                Element::from(
                                    button::standard(fl!("cancel"))
                                        .on_press(Message::CancelNewConnection),
                                ),
                                button::suggested(fl!("connect"))
                                    .on_press(Message::SelectWirelessAccessPoint(
                                        access_point.clone(),
                                    ))
                                    .into(),
                            ])
                            .spacing(24)
                            .into(),
                        ])
                        .spacing(16)
                        .align_x(Alignment::Center),
                    )
                    .align_x(Alignment::Center);
                    content = content.push(col);
                }
            }
        } else {
            let list_col = self
                .nm_state
                .nm_state
                .wireless_access_points
                .iter()
                .filter(|ap| matches_search(&ap.ssid, &self.search))
                .filter(|ap| {
                    let among_active = self.nm_state.nm_state.active_conns.iter().any(|a| {
                        let hw_address = active_conn_hw_address(a);
                        ap.ssid.as_ref() == a.name() && ap.hw_address == hw_address
                    });
                    let among_known =
                        self.nm_state
                            .nm_state
                            .known_access_points
                            .iter()
                            .any(|known_ap| {
                                ap.network_type == known_ap.network_type
                                    && ap.hw_address == known_ap.hw_address
                                    && ap.ssid == known_ap.ssid
                            });
                    !among_active && !among_known
                })
                .map(|ap| {
                    let button = menu_button(
                        row::with_children([
                            Element::from(
                                icon::from_name(wifi_icon(ap.strength))
                                    .size(16)
                                    .symbolic(true),
                            ),
                            text::body(ap.ssid.as_ref())
                                .align_y(Alignment::Center)
                                .into(),
                        ])
                        .align_y(Alignment::Center)
                        .spacing(12),
                    )
                    .on_press(Message::SelectWirelessAccessPoint(ap.clone()));
                    button.into()
                });
            if self.nm_state.nm_state.wireless_access_points.len() > SEARCH_THRESHOLD {
                content = content.push(padded_control(
                    text_input::search_input(fl!("search"), &self.search)
                        .on_input(Message::SearchChanged)
                        .on_clear(Message::SearchChanged(String::new()))
                        .width(Length::Fill),
                ));
            }
            content = content.push(scrollable_list(list_col));
        }

        // Add VPN connections section after wireless networks when they are expanded
        if !self.nm_state.known_vpns.is_empty() && self.nm_state.nm_state.wifi_enabled {
            content = content.push(vpn_section(self, space_xxs, space_s));
        }

        self.view_window_return(content)
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subscriptions = vec![activation_token_subscription(0).map(Message::Token)];
        if self.popup.is_some() {
            subscriptions.push(cosmic::iced::time::every(SCAN_INTERVAL).map(|_| Message::ScanTick));
            if self.traffic.is_some() {
                subscriptions.push(
                    cosmic::iced::time::every(TRAFFIC_INTERVAL).map(|_| Message::TrafficTick),
                );
            }
        }
        Subscription::batch(subscriptions)
    }

    fn style(&self) -> Option<cosmic::iced::theme::Style> {
        Some(cosmic::applet::style())
    }

    fn on_close_requested(&self, id: window::Id) -> Option<Message> {
        Some(Message::CloseRequested(id))
    }
}

impl CosmicNetworkApplet {
    fn handle(&mut self, message: Message) -> app::Task<Message> {
        match message {
            Message::TogglePopup => {
                if let Some(p) = self.popup.take() {
                    self.show_visible_networks = false;
                    self.expanded = None;
                    self.details = None;
                    self.traffic = None;
                    self.qr = None;
                    self.confirm_forget = None;
                    self.confirm_hotspot = None;
                    self.sim_error = None;
                    self.search.clear();
                    return destroy_popup(p);
                } else {
                    let mut tasks = Vec::with_capacity(3);
                    tasks.push(snapshot_task().map(cosmic::Action::App));
                    tasks.push(cosmic::task::message(cosmic::Action::App(
                        Message::ScanTick,
                    )));
                    tasks.push(cosmic::surface::surface_task(
                        cosmic::surface::action::app_popup(
                            |_| Default::default(),
                            |app: &mut Self| {
                                let new_id = window::Id::unique();
                                app.popup.replace(new_id);

                                app.core.applet.get_popup_settings(
                                    app.core.main_window_id().unwrap(),
                                    new_id,
                                    None,
                                    None,
                                    None,
                                )
                            },
                            None,
                        ),
                    ));

                    return Task::batch(tasks);
                }
            }
            Message::ToggleAirplaneMode(enabled) => {
                self.toggle_wifi_ctr += 1;
                self.nm_state.nm_state.airplane_mode = enabled;
                return cosmic::task::future(async move {
                    match NmrsManager::new().await {
                        Ok(nm) => match nm.set_airplane_mode(enabled).await {
                            Ok(()) => Message::Refresh,
                            Err(e) => {
                                tracing::warn!("set_airplane_mode partial failure: {e}");
                                Message::Refresh
                            }
                        },
                        Err(e) => Message::Error(format!("nmrs init: {e}")),
                    }
                })
                .map(cosmic::Action::App);
            }
            Message::SelectWirelessAccessPoint(access_point) => {
                if matches!(access_point.network_type, NetworkType::Open) {
                    self.new_connection = Some(NewConnectionState::Waiting(access_point.clone()));
                    return connect_access_point_task(access_point, None, None);
                } else {
                    let known = self
                        .nm_state
                        .nm_state
                        .known_access_points
                        .iter()
                        .any(|known| same_access_point(known, &access_point));
                    if known {
                        self.new_connection =
                            Some(NewConnectionState::Waiting(access_point.clone()));
                        return connect_access_point_task(access_point, None, None);
                    }
                    self.new_connection = Some(NewConnectionState::EnterPassword {
                        access_point,
                        description: None,
                        identity: String::new(),
                        password: String::new().into(),
                        password_hidden: true,
                    });
                    return cosmic::task::message(cosmic::Action::App(Message::FocusSecureInput));
                }
            }
            Message::ToggleVisibleNetworks => {
                self.new_connection = None;
                self.show_visible_networks = !self.show_visible_networks;
            }
            Message::TogglePasswordVisibility => {
                if let Some(NewConnectionState::EnterPassword {
                    password_hidden, ..
                }) = &mut self.new_connection
                {
                    *password_hidden = !*password_hidden;
                }
            }
            Message::FocusSecureInput => {
                return text_input::focus(SECURE_INPUT_WIFI.clone())
                    .map(|_: ()| cosmic::Action::App(Message::NoOp));
            }
            Message::NoOp => {}
            Message::CancelNewConnection => {
                self.new_connection = None;
            }
            Message::CloseRequested(id) => {
                if Some(id) == self.popup {
                    self.popup = None;
                }
            }
            Message::OpenSettings => {
                let exec = "cosmic-settings network".to_string();
                if let Some(tx) = self.token_tx.as_ref() {
                    let _ = tx.send(TokenRequest {
                        app_id: Self::APP_ID.to_string(),
                        exec,
                    });
                }
            }
            Message::Token(u) => match u {
                TokenUpdate::Init(tx) => {
                    self.token_tx = Some(tx);
                }
                TokenUpdate::Finished => {
                    self.token_tx = None;
                }
                TokenUpdate::ActivationToken { token, .. } => {
                    let mut cmd = std::process::Command::new("cosmic-settings");
                    cmd.arg("network");
                    if let Some(token) = token {
                        cmd.env("XDG_ACTIVATION_TOKEN", &token);
                        cmd.env("DESKTOP_STARTUP_ID", &token);
                    }
                    tokio::spawn(cosmic_launch::process::spawn(cmd));
                }
            },
            Message::SelectDevice(device) => {
                self.active_device = device;
            }
            Message::ResetFailedKnownSsid(ssid, hw_address) => {
                let ap = if let Some(pos) = self
                    .nm_state
                    .nm_state
                    .known_access_points
                    .iter()
                    .position(|ap| ap.ssid.as_ref() == ssid.as_str() && ap.hw_address == hw_address)
                {
                    self.nm_state.nm_state.known_access_points.remove(pos)
                } else if let Some((pos, ap)) = self
                    .nm_state
                    .nm_state
                    .active_conns
                    .iter()
                    .position(|conn| {
                        conn.name() == ssid && active_conn_hw_address(conn) == hw_address
                    })
                    .zip(
                        self.nm_state
                            .nm_state
                            .wireless_access_points
                            .iter()
                            .find(|ap| {
                                ap.ssid.as_ref() == ssid.as_str() && ap.hw_address == hw_address
                            }),
                    )
                {
                    self.nm_state.nm_state.active_conns.remove(pos);
                    ap.clone()
                } else {
                    tracing::warn!("Failed to find known access point with ssid: {}", ssid);
                    return Task::none();
                };
                self.show_visible_networks = true;
                let ssid_for_task = ssid.clone();
                let forget_task = cosmic::task::future(async move {
                    match NmrsManager::new().await {
                        Ok(nm) => match nm.forget(&ssid_for_task).await {
                            Ok(()) => Message::Refresh,
                            Err(e) => {
                                tracing::warn!("forget {ssid_for_task} failed: {e}");
                                Message::Refresh
                            }
                        },
                        Err(e) => Message::Error(format!("nmrs init: {e}")),
                    }
                })
                .map(cosmic::Action::App);
                let reconnect_task = connect_access_point_task(ap, None, None);
                return Task::batch(vec![forget_task, reconnect_task]);
            }
            Message::Surface(a) => {
                return cosmic::task::message(cosmic::Action::Surface(a));
            }
            Message::ActivateVpn(uuid) => {
                if let Some(progress) = self.progress.get_mut(&uuid) {
                    progress.failure = None;
                }
                self.nm_state.pending_vpn = Some(PendingVpn {
                    uuid: uuid.clone(),
                    action: PendingVpnAction::Activate,
                });
                self.update_icon_name();
                return Task::batch(vec![
                    snapshot_task().map(cosmic::Action::App),
                    self.connect_vpn(uuid.clone()),
                ]);
            }
            Message::VpnOperationFinished {
                uuid,
                action,
                error,
            } => {
                if self.nm_state.pending_vpn.as_ref().is_some_and(|pending| {
                    pending.uuid.as_ref() == uuid.as_ref() && pending.action == action
                }) {
                    self.nm_state.pending_vpn = None;
                    self.update_icon_name();
                }
                if let Some(error) = error {
                    tracing::error!("{error}");
                    let still_active = self
                        .nm_state
                        .nm_state
                        .active_conns
                        .iter()
                        .any(|conn| conn.uuid() == &uuid);
                    if action == PendingVpnAction::Activate && !still_active {
                        let progress = self.progress.entry(uuid).or_default();
                        if progress.failure.is_none() {
                            progress.failure = Some(fl!("failed-unknown"));
                        }
                    }
                }
                return snapshot_task().map(cosmic::Action::App);
            }
            Message::Watch(event) => {
                self.record_watch_event(event);
                return snapshot_task().map(cosmic::Action::App);
            }
            Message::DisconnectConnection(uuid) => {
                self.new_connection = None;
                let Some(conn) = self
                    .nm_state
                    .nm_state
                    .active_conns
                    .iter_mut()
                    .find(|conn| conn.uuid() == &uuid)
                else {
                    return Task::none();
                };
                // A device connection is ended by disconnecting the device, as
                // GNOME, Plasma and nm-applet do: NetworkManager then also
                // holds off autoconnecting that device until the user picks a
                // connection again. A VPN has no device of its own and is
                // deactivated as a connection. Both also cancel an attempt
                // that is still connecting.
                let interface = conn.device_interface().map(str::to_owned);
                let is_vpn = matches!(conn, ActiveConnectionInfo::Vpn { .. });
                match conn {
                    ActiveConnectionInfo::Wired { state, .. }
                    | ActiveConnectionInfo::WiFi { state, .. }
                    | ActiveConnectionInfo::Vpn { state, .. }
                    | ActiveConnectionInfo::Mobile { state, .. } => {
                        *state = ActiveConnectionState::Deactivating;
                    }
                }
                if is_vpn {
                    self.nm_state.pending_vpn = Some(PendingVpn {
                        uuid: uuid.clone(),
                        action: PendingVpnAction::Deactivate,
                    });
                }
                self.update_icon_name();
                return cosmic::task::future(async move {
                    let nm = match NmrsManager::new().await {
                        Ok(nm) => nm,
                        Err(e) => return Message::Error(format!("nmrs init: {e}")),
                    };
                    let result = match interface {
                        Some(interface) => nm.disconnect(Some(&interface)).await,
                        None => nm.disconnect_by_uuid(&uuid).await,
                    };
                    match result {
                        Ok(()) => Message::Refresh,
                        Err(e) => Message::Error(format!("disconnect {uuid}: {e}")),
                    }
                })
                .map(cosmic::Action::App);
            }
            Message::NotificationSent { tag, id, action } => {
                self.notifier.sent(tag, id, action);
            }
            Message::NotificationSignal(signal) => match signal {
                notify::Signal::Closed(id) => self.notifier.closed(id),
                notify::Signal::ActionInvoked(id) => match self.notifier.invoked(id) {
                    Some(notify::Action::SignIn(url)) => open_url(&url),
                    Some(notify::Action::OpenPopup) if self.popup.is_none() => {
                        return self.update(Message::TogglePopup);
                    }
                    Some(notify::Action::RetryVpn(uuid)) => {
                        return self.update(Message::ActivateVpn(Arc::from(uuid)));
                    }
                    _ => {}
                },
            },
            Message::CheckLimited => {
                if self.nm_state.nm_state.connectivity == ConnectivityState::Limited
                    && let Some(name) = self.primary_connection_name()
                {
                    let note = Note {
                        summary: fl!("notify-limited"),
                        body: fl!("notify-limited-body", name = name),
                        icon: "network-no-route-symbolic",
                        action: None,
                        tag: "limited".to_owned(),
                    };
                    self.outbox.push(note);
                }
            }
            Message::ToggleNotifications(enabled) => {
                self.notifications_enabled = enabled;
                config::set_notifications_enabled(enabled);
            }
            Message::SignInToNetwork => open_url(&self.portal_url()),
            Message::ToggleDetails(uuid) => {
                if self.expanded.as_ref() == Some(&uuid) {
                    self.expanded = None;
                    self.details = None;
                    self.traffic = None;
                    self.qr = None;
                    return Task::none();
                }
                self.expanded = Some(uuid.clone());
                self.details = None;
                self.qr = None;
                self.traffic = self
                    .nm_state
                    .nm_state
                    .active_conns
                    .iter()
                    .find(|conn| conn.uuid() == &uuid)
                    .and_then(ActiveConnectionInfo::traffic_interface)
                    .map(|interface| Traffic::new(interface.to_owned()));
                self.sample_traffic();
                return cosmic::task::future(async move {
                    let details = details::fetch(&uuid).await.unwrap_or_else(|e| {
                        tracing::warn!("connection details: {e}");
                        None
                    });
                    Message::Details(uuid, details)
                })
                .map(cosmic::Action::App);
            }
            Message::Details(uuid, details) => {
                if self.expanded.as_ref() == Some(&uuid)
                    && let Some(details) = details
                {
                    {
                        if self.traffic.is_none()
                            && let Some(interface) = details.interface.clone()
                        {
                            self.traffic = Some(Traffic::new(interface));
                            self.sample_traffic();
                        }
                        self.details = Some((uuid, details));
                    }
                }
            }
            Message::TrafficTick => self.sample_traffic(),
            Message::ScanTick => {
                let now = std::time::Instant::now();
                if self.popup.is_some() && should_scan(self.last_scan, now) {
                    self.last_scan = Some(now);
                    return cosmic::task::future(async {
                        if let Ok(nm) = NmrsManager::new().await
                            && let Err(e) = nm.scan_networks(None).await
                        {
                            // NetworkManager limits how often it scans
                            tracing::debug!("scan: {e}");
                        }
                        Message::NoOp
                    })
                    .map(cosmic::Action::App);
                }
            }
            Message::Configure(uuid, kind) => {
                let path = std::env::var_os("PATH").unwrap_or_default();
                let (program, args) = configure_command(&uuid, kind, installed_editor(&path));
                let mut cmd = std::process::Command::new(program);
                cmd.args(args);
                tokio::spawn(cosmic_launch::process::spawn(cmd));
            }
            Message::AskForget(uuid, name) => self.confirm_forget = Some((uuid, name)),
            Message::CancelForget => self.confirm_forget = None,
            Message::ConfirmForget => {
                if let Some((uuid, _)) = self.confirm_forget.take() {
                    if self.expanded.as_ref() == Some(&uuid) {
                        self.expanded = None;
                        self.details = None;
                        self.traffic = None;
                        self.qr = None;
                    }
                    return cosmic::task::future(async move {
                        match NmrsManager::new().await {
                            Ok(nm) => match nm.delete_saved_connection(&uuid).await {
                                Ok(()) => Message::Refresh,
                                Err(e) => Message::Error(format!("forget {uuid}: {e}")),
                            },
                            Err(e) => Message::Error(format!("nmrs init: {e}")),
                        }
                    })
                    .map(cosmic::Action::App);
                }
            }
            Message::ShareWifi(uuid) => {
                return cosmic::task::future(async move {
                    let payload = share::wifi_payload(&uuid).await.unwrap_or_else(|e| {
                        tracing::warn!("reading the Wi-Fi password to share: {e}");
                        None
                    });
                    Message::WifiQr(uuid, payload)
                })
                .map(cosmic::Action::App);
            }
            Message::WifiQr(uuid, payload) => {
                self.qr = payload
                    .and_then(|payload| cosmic::iced::widget::qr_code::Data::new(payload).ok())
                    .map(|data| (uuid, data));
                if self.qr.is_none() {
                    self.outbox.push(Note {
                        summary: fl!("share-unavailable"),
                        body: String::new(),
                        icon: "dialog-information-symbolic",
                        action: None,
                        tag: "share".to_owned(),
                    });
                }
            }
            Message::CloseQr => self.qr = None,
            Message::ActivateProfile(uuid) => {
                if let Some(progress) = self.progress.get_mut(&uuid) {
                    progress.failure = None;
                }
                return cosmic::task::future(async move {
                    match NmrsManager::new().await {
                        Ok(nm) => match nm
                            .connect_by_uuid(&uuid, ConnectByUuidConfig::default())
                            .await
                        {
                            Ok(()) => Message::Refresh,
                            // The reason arrives with the state signals
                            Err(e) => Message::Error(format!("activate {uuid}: {e}")),
                        },
                        Err(e) => Message::Error(format!("nmrs init: {e}")),
                    }
                })
                .map(cosmic::Action::App);
            }
            Message::WwanEnable(enabled) => {
                self.extras.wwan_enabled = enabled;
                return cosmic::task::future(async move {
                    match NmrsManager::new().await {
                        Ok(nm) => match nm.set_wwan_enabled(enabled).await {
                            Ok(()) => Message::Refresh,
                            Err(e) => Message::Error(format!("set_wwan_enabled: {e}")),
                        },
                        Err(e) => Message::Error(format!("nmrs init: {e}")),
                    }
                })
                .map(cosmic::Action::App);
            }
            Message::Modems(modems) => {
                if modems.iter().all(|m| m.lock.is_none()) {
                    self.sim_code = None;
                    self.sim_new_pin = None;
                }
                self.modems = modems;
            }
            Message::SimCodeUpdate(code) => self.sim_code = Some(code),
            Message::SimNewPinUpdate(pin) => self.sim_new_pin = Some(pin),
            Message::UnlockSim => {
                let Some((sim, lock)) = self
                    .modems
                    .iter()
                    .find_map(|m| Some((m.sim.clone()?, m.lock?)))
                else {
                    return Task::none();
                };
                let code = self
                    .sim_code
                    .as_ref()
                    .map_or("", |c| c.unsecure())
                    .to_owned();
                let new_pin = self
                    .sim_new_pin
                    .as_ref()
                    .map_or("", |p| p.unsecure())
                    .to_owned();
                if let Some(error) = sim_input_error(lock, &code, &new_pin) {
                    self.sim_error = Some(error);
                    return Task::none();
                }
                self.sim_error = None;
                return cosmic::task::future(async move {
                    Message::SimUnlocked(
                        modem::unlock(&sim, lock, &code, &new_pin)
                            .await
                            .map_err(|e| e.to_string()),
                    )
                })
                .map(cosmic::Action::App);
            }
            Message::SimUnlocked(result) => {
                self.sim_code = None;
                self.sim_new_pin = None;
                self.sim_error = result.err().map(|_| fl!("sim-wrong"));
                return cosmic::task::future(async { Message::Modems(modem::modems().await) })
                    .map(cosmic::Action::App);
            }
            Message::ApSupport(supported) => self.ap_supported = Some(supported),
            Message::ToggleHotspot(on) => {
                if !on {
                    if let Some(uuid) = self.active_hotspot() {
                        return self.update(Message::DisconnectConnection(uuid));
                    }
                    return Task::none();
                }
                // One radio: an access point ends the Wi-Fi connection
                if let Some(name) = self.active_wifi_client_name() {
                    self.confirm_hotspot = Some(name);
                    return Task::none();
                }
                return self.start_hotspot();
            }
            Message::ConfirmHotspot => {
                self.confirm_hotspot = None;
                return self.start_hotspot();
            }
            Message::CancelHotspot => self.confirm_hotspot = None,
            Message::MissingPlugins(missing) => {
                self.missing_plugins = missing
                    .into_iter()
                    .map(|(uuid, package)| (Arc::from(uuid), package))
                    .collect();
            }
            Message::SearchChanged(search) => self.search = search,
            Message::ToggleVpnList => {
                self.show_available_vpns = !self.show_available_vpns;
            }
            Message::Connect(ssid, hw_address) => {
                if let Some(ap) = self
                    .nm_state
                    .nm_state
                    .known_access_points
                    .iter_mut()
                    .find(|c| c.ssid == ssid && c.hw_address == hw_address)
                {
                    ap.working = true;
                    return connect_access_point_task(ap.clone(), None, None);
                }
            }
            Message::ConnectWithPassword => {
                if let Some(NewConnectionState::EnterPassword {
                    password,
                    access_point,
                    identity,
                    ..
                }) = self.new_connection.take()
                {
                    self.new_connection
                        .replace(NewConnectionState::Waiting(access_point.clone()));
                    return connect_access_point_task(access_point, Some(identity), Some(password));
                }
            }
            Message::Error(error) => {
                tracing::error!("error: {error:?}")
            }
            Message::IdentityUpdate(new_identity) => {
                if let Some(NewConnectionState::EnterPassword { identity, .. }) =
                    &mut self.new_connection
                {
                    *identity = new_identity;
                }
            }
            Message::ConnectionAttemptFinished {
                access_point,
                success,
                error,
            } => {
                if success {
                    self.failed_known_ssids.remove(access_point.ssid.as_ref());
                    self.new_connection = None;
                    self.show_visible_networks = false;
                } else {
                    if let Some(error) = error {
                        tracing::warn!("connect {} failed: {error}", access_point.ssid);
                    }
                    self.failed_known_ssids.insert(access_point.ssid.clone());
                    self.new_connection = Some(NewConnectionState::Failure(access_point));
                }
                return snapshot_task().map(cosmic::Action::App);
            }
            Message::NetworkEvent(event) => {
                if matches!(event, NetworkEvent::NetworkManagerRestarted) {
                    tracing::debug!(
                        "NetworkManager restarted; refreshing network snapshot and secret agent"
                    );
                    if let Some(tx) = self.secret_agent_reregister_tx.clone()
                        && let Err(e) = tx.unbounded_send(())
                    {
                        tracing::warn!("secret agent re-registration task stopped: {e}");
                        self.secret_agent_reregister_tx = None;
                    }
                }
                return snapshot_task().map(cosmic::Action::App);
            }
            Message::PasswordUpdate(entered_pw) => {
                if let Some(NewConnectionState::EnterPassword { password, .. }) =
                    &mut self.new_connection
                {
                    *password = entered_pw;
                }
            }
            Message::Snapshot(snapshot) => {
                return self.apply_snapshot(snapshot);
            }
            Message::WiFiEnable(enable) => {
                self.nm_state.nm_state.wifi_enabled = enable;
                return cosmic::task::future(async move {
                    match NmrsManager::new().await {
                        Ok(nm) => match nm.set_wireless_enabled(enable).await {
                            Ok(()) => Message::Refresh,
                            Err(e) => Message::Error(format!("set_wireless_enabled: {e}")),
                        },
                        Err(e) => Message::Error(format!("nmrs init: {e}")),
                    }
                })
                .map(cosmic::Action::App);
            }
            Message::Agent(event) => match event {
                nm_agent::Event::Request(request) => {
                    // The applet's own Wi-Fi flow for this network asks in
                    // the popup and connects again with the password, so
                    // free NetworkManager rather than keep it waiting.
                    if let Some(state) = self.new_connection.as_mut() {
                        let access_point = match state {
                            NewConnectionState::EnterPassword { access_point, .. }
                            | NewConnectionState::Waiting(access_point)
                            | NewConnectionState::Failure(access_point) => access_point.clone(),
                        };
                        let matches_ssid = request.setting == nm_agent::WIFI_SECURITY
                            && request.connection.ssid.as_deref()
                                == Some(access_point.ssid.as_ref());
                        let matches_uuid = self
                            .nm_state
                            .ssid_to_uuid
                            .get(access_point.ssid.as_ref())
                            .is_some_and(|uuid| uuid.as_ref() == request.connection.uuid);
                        if matches_ssid || matches_uuid {
                            *state = NewConnectionState::EnterPassword {
                                access_point,
                                description: None,
                                identity: String::new(),
                                password: String::new().into(),
                                password_hidden: true,
                            };
                            return cosmic::task::future(async move {
                                request.responder.reply(nm_agent::Reply::NoSecrets).await;
                                Message::NoOp
                            })
                            .map(cosmic::Action::App);
                        }
                    }
                    return cosmic::task::future(async move {
                        Message::Resolved(nm_agent::resolve(request).await)
                    })
                    .map(cosmic::Action::App);
                }
                nm_agent::Event::Cancelled { path, setting } => {
                    if self.nm_state.secret_prompt.as_ref().is_some_and(|prompt| {
                        prompt.request.path == path && prompt.request.setting == setting
                    }) {
                        self.nm_state.secret_prompt = None;
                    }
                }
                nm_agent::Event::Failed(error) => {
                    tracing::error!("Error from secret agent: {error}");
                }
            },
            Message::Resolved(resolution) => match resolution {
                Resolution::Done => return snapshot_task().map(cosmic::Action::App),
                Resolution::Ask { request, keys } => {
                    let user_requested = request.flags & nm_agent::flags::USER_REQUESTED != 0;
                    let prompt = SecretPrompt::new(request, keys);
                    // NetworkManager reconnecting on its own: do not pop a
                    // dialog at the user, offer it in a notification (GNOME)
                    if !user_requested && prompt.request.setting != nm_agent::VPN {
                        self.outbox.push(Note {
                            summary: fl!("notify-password", name = prompt.title.as_str()),
                            body: fl!("notify-password-body"),
                            icon: "dialog-password-symbolic",
                            action: Some((notify::Action::OpenPopup, fl!("notify-open"))),
                            tag: format!("secrets:{}", prompt.request.connection.uuid),
                        });
                        self.nm_state.secret_prompt = Some(prompt);
                        return Task::none();
                    }
                    return Task::future(prompt_dialog(prompt)).map(cosmic::Action::App);
                }
            },
            Message::Refresh => {
                return snapshot_task().map(cosmic::Action::App);
            }
            Message::TogglePromptVisibility => {
                if let Some(prompt) = self.nm_state.secret_prompt.as_mut() {
                    prompt.password_hidden = !prompt.password_hidden;
                }
            }
            Message::PromptPasswordUpdate(password) => {
                if let Some(prompt) = self.nm_state.secret_prompt.as_mut() {
                    prompt.password = password;
                }
            }
            Message::PromptIdentityUpdate(identity) => {
                if let Some(prompt) = self.nm_state.secret_prompt.as_mut() {
                    prompt.identity = Some(identity);
                }
            }
            Message::SubmitPrompt => {
                if let Some(prompt) = self.nm_state.secret_prompt.take() {
                    return Task::future(async move {
                        let secrets = prompt.answer();
                        prompt
                            .request
                            .responder
                            .secrets(&prompt.request.setting, secrets)
                            .await;
                        Message::Refresh
                    })
                    .map(cosmic::Action::App);
                }
            }
            Message::PromptDialog(prompt, result) => match result {
                PromptDialogResult::Answered => {
                    self.nm_state.secret_prompt = Some(prompt);
                    return self.update(Message::SubmitPrompt);
                }
                PromptDialogResult::Cancelled => {
                    self.nm_state.secret_prompt = Some(prompt);
                    return self.update(Message::CancelPrompt);
                }
                PromptDialogResult::Unavailable => {
                    // NetworkManager may have given up meanwhile
                    self.nm_state.secret_prompt = Some(prompt);
                    if self.popup.is_none() {
                        return self.update(Message::TogglePopup);
                    }
                }
            },
            Message::CancelPrompt => {
                if let Some(prompt) = self.nm_state.secret_prompt.take() {
                    return Task::future(async move {
                        prompt
                            .request
                            .responder
                            .reply(nm_agent::Reply::UserCanceled)
                            .await;
                        Message::NoOp
                    })
                    .map(cosmic::Action::App);
                }
            }
        }
        Task::none()
    }
}

/// Label and value lines for the details of a connection
fn detail_lines(details: &Details) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    let mut push = |label: String, values: &[String]| {
        if !values.is_empty() {
            lines.push((label, values.join(", ")));
        }
    };
    push(fl!("ipv4"), &details.ip4);
    push(fl!("gateway"), details.gateway4.as_slice());
    push(fl!("dns"), &details.dns4);
    push(fl!("ipv6"), &details.ip6);
    push(fl!("gateway-ipv6"), details.gateway6.as_slice());
    push(fl!("dns-ipv6"), &details.dns6);
    if let Some(speed) = details.speed_mbps {
        lines.push((fl!("link-speed"), link_speed_text(speed)));
    }
    if let Some(frequency) = details.frequency_mhz {
        let value = match details::channel(frequency) {
            Some((band, channel)) => format!("{band}, {} {channel}", fl!("channel")),
            None => format!("{frequency} MHz"),
        };
        lines.push((fl!("frequency"), value));
    }
    if let Some(security) = details.security {
        lines.push((fl!("security"), security.to_owned()));
    }
    if let Some(bssid) = &details.bssid {
        lines.push((fl!("bssid"), bssid.clone()));
    }
    if let Some(mac) = &details.mac {
        lines.push((fl!("mac"), mac.clone()));
    }
    if let Some(interface) = &details.interface {
        lines.push((fl!("interface"), interface.clone()));
    }
    lines
}

/// Bar heights, 0..=max, for the samples of the graph
fn graph_heights(values: &[f64], peak: f64, max: f32) -> Vec<f32> {
    values
        .iter()
        .map(|v| {
            if peak <= 0.0 {
                0.0
            } else {
                ((v / peak) as f32 * max).clamp(0.0, max)
            }
        })
        .collect()
}

/// Download (accent) and upload (neutral) bars over the last minute
fn traffic_graph(traffic: &Traffic) -> Element<'_, Message> {
    const HEIGHT: f32 = 32.0;
    let peak = traffic.peak();
    let bars = |values: Vec<f64>, accent: bool| {
        let heights = graph_heights(&values, peak, HEIGHT);
        row::with_children(heights.into_iter().map(move |height| {
            container(
                cosmic::widget::Space::new()
                    .width(Length::Fixed(4.0))
                    .height(Length::Fixed(height.max(1.0))),
            )
            .class(cosmic::theme::Container::custom(
                move |theme: &cosmic::Theme| {
                    let color = if accent {
                        theme.cosmic().accent_color()
                    } else {
                        theme.cosmic().palette.neutral_6
                    };
                    cosmic::iced::widget::container::Style {
                        background: Some(cosmic::iced::Color::from(color).into()),
                        ..Default::default()
                    }
                },
            ))
            .into()
        }))
        .spacing(1)
        .height(Length::Fixed(HEIGHT))
        .align_y(Alignment::End)
    };
    column::with_capacity(2)
        .push(bars(
            traffic.history.iter().map(|(d, _)| *d).collect(),
            true,
        ))
        .push(bars(
            traffic.history.iter().map(|(_, u)| *u).collect(),
            false,
        ))
        .spacing(2)
        .into()
}

/// What is wrong with what was typed to unlock a SIM, if anything
fn sim_input_error(lock: modem::Lock, code: &str, new_pin: &str) -> Option<String> {
    let digits = |s: &str, min: usize, max: usize| {
        (min..=max).contains(&s.len()) && s.chars().all(|c| c.is_ascii_digit())
    };
    match lock {
        modem::Lock::Pin if !digits(code, 4, 8) => Some(fl!("sim-pin-format")),
        modem::Lock::Puk if !digits(code, 8, 8) => Some(fl!("sim-puk-format")),
        modem::Lock::Puk if !digits(new_pin, 4, 8) => Some(fl!("sim-pin-format")),
        _ => None,
    }
}

/// Operator, signal and technology lines for a modem
fn modem_lines(modem: &Modem) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    if let Some(operator) = &modem.operator {
        lines.push((fl!("operator"), operator.clone()));
    }
    if let Some(signal) = modem.signal {
        lines.push((fl!("signal"), format!("{signal}%")));
    }
    if let Some(technology) = modem.technology {
        lines.push((fl!("technology"), technology.to_owned()));
    }
    lines
}

fn should_scan(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    last.is_none_or(|last| now.duration_since(last) >= MIN_SCAN_GAP)
}

/// The editor for a saved connection: NetworkManager's own editor opened on
/// it when installed, else the matching page of COSMIC Settings
/// Editors that open one connection by `--edit=UUID`, preferred first
const CONNECTION_EDITORS: [&str; 2] = ["cosmic-connection-editor", "nm-connection-editor"];

/// The first connection editor found on `PATH`
fn installed_editor(path: &std::ffi::OsStr) -> Option<&'static str> {
    CONNECTION_EDITORS
        .into_iter()
        .find(|editor| std::env::split_paths(path).any(|dir| dir.join(editor).is_file()))
}

fn configure_command(
    uuid: &str,
    kind: ConnectionKind,
    editor: Option<&'static str>,
) -> (&'static str, Vec<String>) {
    if let Some(editor) = editor {
        return (editor, vec![format!("--edit={uuid}")]);
    }
    let page = match kind {
        ConnectionKind::Wired => "wired",
        ConnectionKind::Wifi => "wireless",
        ConnectionKind::Vpn => "vpn",
        ConnectionKind::Mobile => "network",
    };
    ("cosmic-settings", vec![page.to_owned()])
}

/// Visible networks: strongest first, then secured before open, then by
/// name, as GNOME and Plasma sort them
fn sort_access_points(access_points: &mut [AccessPoint]) {
    access_points.sort_by(|a, b| {
        b.strength
            .cmp(&a.strength)
            .then_with(|| {
                (a.network_type == NetworkType::Open).cmp(&(b.network_type == NetworkType::Open))
            })
            .then_with(|| a.ssid.to_lowercase().cmp(&b.ssid.to_lowercase()))
    });
}

/// Whether a network matches the search, ignoring case
fn matches_search(ssid: &str, search: &str) -> bool {
    let search = search.trim();
    search.is_empty() || ssid.to_lowercase().contains(&search.to_lowercase())
}

fn open_url(url: &str) {
    let mut browser = std::process::Command::new("xdg-open");
    browser.arg(url);
    tokio::spawn(cosmic_launch::process::spawn(browser));
}

fn active_conn_hw_address(conn: &ActiveConnectionInfo) -> HwAddress {
    match conn {
        ActiveConnectionInfo::Wired { hw_address, .. }
        | ActiveConnectionInfo::WiFi { hw_address, .. } => {
            HwAddress::from_str(hw_address).unwrap_or_default()
        }
        ActiveConnectionInfo::Vpn { .. } | ActiveConnectionInfo::Mobile { .. } => {
            HwAddress::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent as nm_agent;
    use cosmic::Application;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

    fn vpn(uuid: &str, state: ActiveConnectionState) -> ActiveConnectionInfo {
        ActiveConnectionInfo::Vpn {
            name: format!("VPN {uuid}"),
            uuid: Arc::from(uuid),
            state,
            interface: Some("tun0".into()),
            ip4_address: None,
            ip6_address: None,
        }
    }

    fn wired(uuid: &str, state: ActiveConnectionState) -> ActiveConnectionInfo {
        ActiveConnectionInfo::Wired {
            name: "Wired".into(),
            uuid: Arc::from(uuid),
            interface: Some("eth0".into()),
            state,
            hw_address: String::new(),
            speed: 1000,
            ip4_address: Some("10.0.0.2/24".into()),
            ip6_address: None,
        }
    }

    fn applet_with(conns: Vec<ActiveConnectionInfo>) -> CosmicNetworkApplet {
        let mut applet = CosmicNetworkApplet::default();
        for conn in &conns {
            if let ActiveConnectionInfo::Vpn { uuid, name, .. } = conn {
                applet
                    .nm_state
                    .known_vpns
                    .insert(uuid.clone(), ConnectionSettings::Vpn { id: name.clone() });
            }
        }
        applet.nm_state.nm_state.active_conns = conns;
        applet
    }

    fn request(
        setting: &str,
        hints: &[&str],
        dict: nm_agent::ConnectionDict,
    ) -> Box<nm_agent::Request> {
        Box::new(nm_agent::Request {
            connection: nm_agent::connection_info(dict),
            path: OwnedObjectPath::try_from("/org/freedesktop/NetworkManager/Settings/7").unwrap(),
            setting: setting.to_owned(),
            hints: hints.iter().map(|h| (*h).to_owned()).collect(),
            flags: nm_agent::flags::ALLOW_INTERACTION,
            responder: nm_agent::Responder::detached(),
        })
    }

    fn props(entries: &[(&str, Value<'static>)]) -> HashMap<String, OwnedValue> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OwnedValue::try_from(v.clone()).unwrap()))
            .collect()
    }

    // --- stage and failure text ---

    #[test]
    fn stage_text_prefers_vpn_state() {
        assert_eq!(stage_text(Some(2), Some(70)), Some(fl!("stage-need-auth")));
        assert_eq!(stage_text(Some(4), None), Some(fl!("stage-ip-config")));
        assert_eq!(stage_text(Some(3), None), Some(fl!("stage-vpn-connect")));
        assert_eq!(stage_text(Some(1), None), Some(fl!("stage-preparing")));
    }

    #[test]
    fn stage_text_from_device_state() {
        assert_eq!(stage_text(None, Some(40)), Some(fl!("stage-preparing")));
        assert_eq!(stage_text(None, Some(50)), Some(fl!("stage-configuring")));
        assert_eq!(stage_text(None, Some(60)), Some(fl!("stage-need-auth")));
        assert_eq!(stage_text(None, Some(70)), Some(fl!("stage-ip-config")));
        assert_eq!(stage_text(None, Some(80)), Some(fl!("stage-ip-check")));
        assert_eq!(stage_text(None, Some(90)), Some(fl!("stage-secondaries")));
        // Activated, disconnected and unknown say nothing
        assert_eq!(stage_text(None, Some(100)), None);
        assert_eq!(stage_text(None, Some(30)), None);
        assert_eq!(stage_text(None, None), None);
        // A finished VPN state falls through to the device
        assert_eq!(stage_text(Some(5), Some(70)), Some(fl!("stage-ip-config")));
    }

    #[test]
    fn failure_text_for_reasons() {
        assert_eq!(failure_text(10), fl!("failed-login"));
        assert_eq!(failure_text(6), fl!("failed-connect-timeout"));
        assert_eq!(failure_text(9), fl!("failed-no-secrets"));
        assert_eq!(failure_text(13), failure_text(14));
        assert_eq!(failure_text(0), fl!("failed-unknown"));
        assert_eq!(failure_text(999), fl!("failed-unknown"));
        for reason in 0..=14 {
            assert!(!failure_text(reason).is_empty());
        }
    }

    // --- regression: "Connected" before connected (issue 2) ---

    #[test]
    fn activating_vpn_is_not_connected() {
        let applet = applet_with(vec![vpn("v1", ActiveConnectionState::Activating)]);
        let conn = &applet.nm_state.nm_state.active_conns[0];
        assert_ne!(applet.status_text(conn), fl!("connected"));
        assert_eq!(applet.status_text(conn), fl!("connecting"));
    }

    #[test]
    fn activated_vpn_is_connected() {
        let applet = applet_with(vec![vpn("v1", ActiveConnectionState::Activated)]);
        let conn = &applet.nm_state.nm_state.active_conns[0];
        assert_eq!(applet.status_text(conn), fl!("connected"));
    }

    #[test]
    fn status_shows_vpn_stage_and_disconnecting() {
        let mut applet = applet_with(vec![
            vpn("v1", ActiveConnectionState::Activating),
            vpn("v2", ActiveConnectionState::Deactivating),
        ]);
        applet.record_watch_event(WatchEvent::Vpn {
            uuid: "v1".into(),
            state: 2,
            reason: 0,
        });
        let conns = applet.nm_state.nm_state.active_conns.clone();
        assert_eq!(applet.status_text(&conns[0]), fl!("stage-need-auth"));
        assert_eq!(applet.status_text(&conns[1]), fl!("disconnecting"));
    }

    #[test]
    fn status_shows_device_stage_for_wired() {
        let mut applet = applet_with(vec![wired("w1", ActiveConnectionState::Activating)]);
        applet.record_watch_event(WatchEvent::Device {
            interface: "eth0".into(),
            state: 70,
        });
        let conn = applet.nm_state.nm_state.active_conns[0].clone();
        assert_eq!(applet.status_text(&conn), fl!("stage-ip-config"));
    }

    #[test]
    fn pending_activation_clears_when_connection_appears_but_stays_connecting() {
        let mut applet = applet_with(vec![]);
        applet.nm_state.known_vpns.insert(
            Arc::from("v1"),
            ConnectionSettings::Vpn {
                id: "VPN v1".into(),
            },
        );
        applet.nm_state.pending_vpn = Some(PendingVpn {
            uuid: Arc::from("v1"),
            action: PendingVpnAction::Activate,
        });
        // Not active yet: still pending
        applet.clear_completed_pending_vpn();
        assert!(applet.nm_state.pending_vpn.is_some());

        // NetworkManager has it, activating: pending is done, and it shows
        // as connecting, not connected
        applet.nm_state.nm_state.active_conns = vec![vpn("v1", ActiveConnectionState::Activating)];
        applet.clear_completed_pending_vpn();
        assert!(applet.nm_state.pending_vpn.is_none());
        let conn = applet.nm_state.nm_state.active_conns[0].clone();
        assert_eq!(applet.status_text(&conn), fl!("connecting"));
    }

    #[test]
    fn pending_deactivation_clears_when_gone_or_deactivated() {
        let mut applet = applet_with(vec![vpn("v1", ActiveConnectionState::Activated)]);
        applet.nm_state.pending_vpn = Some(PendingVpn {
            uuid: Arc::from("v1"),
            action: PendingVpnAction::Deactivate,
        });
        applet.clear_completed_pending_vpn();
        assert!(applet.nm_state.pending_vpn.is_some());
        applet.nm_state.nm_state.active_conns = vec![vpn("v1", ActiveConnectionState::Deactivated)];
        applet.clear_completed_pending_vpn();
        assert!(applet.nm_state.pending_vpn.is_none());
    }

    #[test]
    fn icon_waits_for_vpn_to_come_up() {
        let mut applet = applet_with(vec![vpn("v1", ActiveConnectionState::Activating)]);
        applet.update_icon_name();
        assert_eq!(applet.icon_name, "network-vpn-acquiring-symbolic");
        applet.nm_state.nm_state.active_conns = vec![vpn("v1", ActiveConnectionState::Activated)];
        applet.update_icon_name();
        assert_eq!(applet.icon_name, "network-vpn-symbolic");
    }

    #[test]
    fn icon_shows_acquiring_wired() {
        let mut applet = applet_with(vec![wired("w1", ActiveConnectionState::Activating)]);
        applet.update_icon_name();
        assert_eq!(applet.icon_name, "network-wired-acquiring-symbolic");
    }

    // --- failures from state signals ---

    #[test]
    fn vpn_login_failure_is_recorded_and_cleared_on_retry() {
        let mut applet = applet_with(vec![]);
        applet.record_watch_event(WatchEvent::Vpn {
            uuid: "v1".into(),
            state: 6,
            reason: 10,
        });
        assert_eq!(
            applet.failure(&Arc::from("v1")),
            Some(fl!("failed-login").as_str())
        );
        // A new attempt starts
        applet.record_watch_event(WatchEvent::Vpn {
            uuid: "v1".into(),
            state: 1,
            reason: 1,
        });
        assert_eq!(applet.failure(&Arc::from("v1")), None);
    }

    #[test]
    fn user_disconnect_and_cancelled_prompt_are_not_failures() {
        let mut applet = applet_with(vec![]);
        for reason in [REASON_USER_DISCONNECTED, REASON_NO_SECRETS] {
            applet.record_watch_event(WatchEvent::Vpn {
                uuid: "v1".into(),
                state: VPN_STATE_FAILED,
                reason,
            });
            applet.record_watch_event(WatchEvent::Active {
                uuid: "v1".into(),
                state: AC_STATE_DEACTIVATED,
                reason,
            });
            assert_eq!(applet.failure(&Arc::from("v1")), None);
        }
    }

    #[test]
    fn deactivated_before_activation_is_a_failure() {
        let mut applet = applet_with(vec![]);
        applet.record_watch_event(WatchEvent::Active {
            uuid: "wg".into(),
            state: AC_STATE_ACTIVATING,
            reason: 0,
        });
        applet.record_watch_event(WatchEvent::Active {
            uuid: "wg".into(),
            state: AC_STATE_DEACTIVATED,
            reason: 6,
        });
        assert_eq!(
            applet.failure(&Arc::from("wg")),
            Some(fl!("failed-connect-timeout").as_str())
        );
    }

    #[test]
    fn deactivated_after_activation_is_not_a_failure() {
        let mut applet = applet_with(vec![]);
        for (state, reason) in [
            (AC_STATE_ACTIVATING, 0),
            (AC_STATE_ACTIVATED, 0),
            (AC_STATE_DEACTIVATED, 3),
        ] {
            applet.record_watch_event(WatchEvent::Active {
                uuid: "w".into(),
                state,
                reason,
            });
        }
        assert_eq!(applet.failure(&Arc::from("w")), None);
    }

    #[test]
    fn deactivation_clears_vpn_stage() {
        let mut applet = applet_with(vec![]);
        applet.record_watch_event(WatchEvent::Vpn {
            uuid: "v1".into(),
            state: 3,
            reason: 0,
        });
        applet.record_watch_event(WatchEvent::Active {
            uuid: "v1".into(),
            state: AC_STATE_DEACTIVATED,
            reason: REASON_USER_DISCONNECTED,
        });
        assert_eq!(applet.progress[&Arc::<str>::from("v1")].vpn_state, None);
    }

    // --- disconnect (issue 1) ---

    #[test]
    fn disconnecting_a_vpn_marks_it_and_waits() {
        let mut applet = applet_with(vec![vpn("v1", ActiveConnectionState::Activated)]);
        let _task = applet.update(Message::DisconnectConnection(Arc::from("v1")));
        assert!(matches!(
            applet.nm_state.nm_state.active_conns[0].state(),
            ActiveConnectionState::Deactivating
        ));
        assert!(matches!(
            applet.nm_state.pending_vpn,
            Some(PendingVpn {
                action: PendingVpnAction::Deactivate,
                ..
            })
        ));
    }

    #[test]
    fn disconnecting_a_device_connection_uses_its_interface() {
        let mut applet = applet_with(vec![wired("w1", ActiveConnectionState::Activating)]);
        assert_eq!(
            applet.nm_state.nm_state.active_conns[0].device_interface(),
            Some("eth0")
        );
        let _task = applet.update(Message::DisconnectConnection(Arc::from("w1")));
        assert!(matches!(
            applet.nm_state.nm_state.active_conns[0].state(),
            ActiveConnectionState::Deactivating
        ));
        // Devices are not tracked as pending VPNs
        assert!(applet.nm_state.pending_vpn.is_none());
    }

    #[test]
    fn vpns_have_no_device_to_disconnect() {
        assert_eq!(
            vpn("v", ActiveConnectionState::Activated).device_interface(),
            None
        );
    }

    #[test]
    fn disconnecting_unknown_connection_does_nothing() {
        let mut applet = applet_with(vec![vpn("v1", ActiveConnectionState::Activated)]);
        let _task = applet.update(Message::DisconnectConnection(Arc::from("nope")));
        assert!(matches!(
            applet.nm_state.nm_state.active_conns[0].state(),
            ActiveConnectionState::Activated
        ));
    }

    #[test]
    fn link_speeds() {
        assert_eq!(
            link_speed_text(100),
            format!("100 {}", fl!("megabits-per-second"))
        );
        assert_eq!(
            link_speed_text(1000),
            format!("1 {}", fl!("gigabits-per-second"))
        );
        assert_eq!(
            link_speed_text(2500),
            format!("2.5 {}", fl!("gigabits-per-second"))
        );
        assert_eq!(
            link_speed_text(1_000_000),
            format!("1 {}", fl!("terabits-per-second"))
        );
    }

    // --- secrets prompts ---

    #[test]
    fn vpn_hints() {
        let hints =
            |h: &[&str]| parse_vpn_hints(&h.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(
            hints(&["password"]),
            (vec!["password".to_owned()], None, false)
        );
        assert_eq!(
            hints(&[
                "x-vpn-message:Enter your code",
                "x-dynamic-challenge-echo:challenge-response"
            ]),
            (
                vec!["challenge-response".to_owned()],
                Some("Enter your code".to_owned()),
                true
            )
        );
        assert_eq!(
            hints(&["x-dynamic-challenge:challenge-response"]),
            (vec!["challenge-response".to_owned()], None, false)
        );
        assert_eq!(hints(&[]), (vec![], None, false));
    }

    #[test]
    fn vpn_prompt_uses_challenge_and_message() {
        let request = request(
            nm_agent::VPN,
            &[
                "x-vpn-message:Type p for push",
                "x-dynamic-challenge-echo:challenge-response",
            ],
            HashMap::from([(
                "connection".to_owned(),
                props(&[("id", Value::from("Work")), ("uuid", Value::from("u"))]),
            )]),
        );
        let mut prompt = SecretPrompt::new(request, vec!["password".into()]);
        assert_eq!(prompt.title, "Work");
        assert_eq!(prompt.keys, ["challenge-response"]);
        assert_eq!(prompt.message.as_deref(), Some("Type p for push"));
        assert!(
            !prompt.password_hidden,
            "echo challenges show what is typed"
        );
        assert!(prompt.identity.is_none());
        prompt.password = SecureString::from("p".to_owned());
        assert_eq!(
            prompt.answer(),
            HashMap::from([("challenge-response".into(), "p".into())])
        );
    }

    #[test]
    fn vpn_prompt_without_hints_asks_for_password() {
        let request = request(nm_agent::VPN, &[], HashMap::new());
        let prompt = SecretPrompt::new(request, vec![]);
        assert_eq!(prompt.keys, ["password"]);
        assert!(prompt.password_hidden);
        assert_eq!(prompt.message, Some(fl!("prompt-vpn")));
    }

    #[test]
    fn wifi_prompt_titles_with_ssid() {
        let request = request(
            nm_agent::WIFI_SECURITY,
            &[],
            HashMap::from([
                (
                    "connection".to_owned(),
                    props(&[("id", Value::from("Home 1")), ("uuid", Value::from("u"))]),
                ),
                (
                    "802-11-wireless".to_owned(),
                    props(&[("ssid", Value::from(b"HomeNet".to_vec()))]),
                ),
            ]),
        );
        let prompt = SecretPrompt::new(request, vec!["psk".into()]);
        assert_eq!(prompt.title, "HomeNet");
        assert_eq!(prompt.keys, ["psk"]);
        assert_eq!(prompt.message, Some(fl!("prompt-wifi")));
    }

    #[test]
    fn enterprise_prompt_asks_for_identity_too() {
        let request = request(
            nm_agent::IEEE_8021X,
            &[],
            HashMap::from([(
                "802-1x".to_owned(),
                props(&[("identity", Value::from("alice"))]),
            )]),
        );
        let mut prompt = SecretPrompt::new(request, vec!["password".into()]);
        assert_eq!(prompt.identity.as_deref(), Some("alice"));
        prompt.password = SecureString::from("pw".to_owned());
        let answer = prompt.answer();
        assert_eq!(answer["identity"], "alice");
        assert_eq!(answer["password"], "pw");
    }

    #[test]
    fn sim_pin_prompt() {
        let request = request("gsm", &["pin"], HashMap::new());
        let prompt = SecretPrompt::new(request, vec!["pin".into()]);
        assert_eq!(prompt.message, Some(fl!("prompt-sim-pin")));
    }

    #[test]
    fn dialog_answers() {
        let base = SecretPrompt::new(request(nm_agent::IEEE_8021X, &[], HashMap::new()), vec![]);

        let mut prompt = base.clone();
        read_prompt_answer(&mut prompt, "bob|pa|ss\n");
        assert_eq!(prompt.identity.as_deref(), Some("bob"));
        assert_eq!(prompt.password.unsecure(), "pa|ss");

        let mut prompt = SecretPrompt::new(request(nm_agent::VPN, &[], HashMap::new()), vec![]);
        read_prompt_answer(&mut prompt, "a|b\n");
        assert_eq!(
            prompt.password.unsecure(),
            "a|b",
            "no user name asked: keep the bar"
        );
    }

    #[test]
    fn dialog_command_hides_secrets_unless_echo() {
        let args = |prompt: &SecretPrompt| {
            prompt_dialog_command(prompt)
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let hidden = SecretPrompt::new(request(nm_agent::VPN, &[], HashMap::new()), vec![]);
        assert!(args(&hidden).contains(&"--hide-text".to_owned()));
        assert!(args(&hidden).contains(&"--entry".to_owned()));

        let echo = SecretPrompt::new(
            request(
                nm_agent::VPN,
                &["x-dynamic-challenge-echo:challenge-response"],
                HashMap::new(),
            ),
            vec![],
        );
        assert!(!args(&echo).contains(&"--hide-text".to_owned()));

        let enterprise =
            SecretPrompt::new(request(nm_agent::IEEE_8021X, &[], HashMap::new()), vec![]);
        assert!(args(&enterprise).contains(&"--username".to_owned()));
    }

    #[test]
    fn cancelled_request_clears_matching_prompt_only() {
        let mut applet = applet_with(vec![]);
        let prompt = SecretPrompt::new(request(nm_agent::VPN, &[], HashMap::new()), vec![]);
        let path = prompt.request.path.clone();
        applet.nm_state.secret_prompt = Some(prompt);

        let _ = applet.update(Message::Agent(nm_agent::Event::Cancelled {
            path: path.clone(),
            setting: nm_agent::WIFI_SECURITY.into(),
        }));
        assert!(applet.nm_state.secret_prompt.is_some());

        let _ = applet.update(Message::Agent(nm_agent::Event::Cancelled {
            path,
            setting: nm_agent::VPN.into(),
        }));
        assert!(applet.nm_state.secret_prompt.is_none());
    }

    #[test]
    fn prompt_edits_apply() {
        let mut applet = applet_with(vec![]);
        applet.nm_state.secret_prompt = Some(SecretPrompt::new(
            request(nm_agent::IEEE_8021X, &[], HashMap::new()),
            vec![],
        ));
        let _ = applet.update(Message::PromptIdentityUpdate("carol".into()));
        let _ = applet.update(Message::PromptPasswordUpdate(SecureString::from(
            "x".to_owned(),
        )));
        let _ = applet.update(Message::TogglePromptVisibility);
        let prompt = applet.nm_state.secret_prompt.as_ref().unwrap();
        assert_eq!(prompt.identity.as_deref(), Some("carol"));
        assert_eq!(prompt.password.unsecure(), "x");
        assert!(!prompt.password_hidden);
    }
}

#[cfg(test)]
mod notification_tests {
    use super::*;
    use crate::agent as nm_agent;
    use zbus::zvariant::OwnedObjectPath;

    fn conn(
        kind: ConnectionKind,
        uuid: &str,
        state: ActiveConnectionState,
    ) -> ActiveConnectionInfo {
        let name = format!("{kind:?} {uuid}");
        match kind {
            ConnectionKind::Vpn => ActiveConnectionInfo::Vpn {
                name,
                uuid: Arc::from(uuid),
                state,
                interface: None,
                ip4_address: None,
                ip6_address: None,
            },
            ConnectionKind::Wired => ActiveConnectionInfo::Wired {
                name,
                uuid: Arc::from(uuid),
                interface: Some("eth0".into()),
                state,
                hw_address: String::new(),
                speed: 0,
                ip4_address: None,
                ip6_address: None,
            },
            ConnectionKind::Wifi => ActiveConnectionInfo::WiFi {
                name,
                uuid: Arc::from(uuid),
                interface: Some("wlan0".into()),
                ip4_address: None,
                ip6_address: None,
                state,
                strength: 80,
                hw_address: String::new(),
            },
            ConnectionKind::Mobile => ActiveConnectionInfo::Mobile {
                name,
                uuid: Arc::from(uuid),
                interface: Some("wwan0".into()),
                state,
                ip4_address: None,
                ip6_address: None,
            },
        }
    }

    fn snapshot(
        conns: Vec<ActiveConnectionInfo>,
        connectivity: ConnectivityState,
    ) -> AppletSnapshot {
        AppletSnapshot {
            state: NetworkManagerState {
                connectivity,
                active_conns: conns,
                ..Default::default()
            },
            devices: Vec::new(),
            known_vpns: IndexMap::new(),
            ssid_to_uuid: BTreeMap::new(),
            captive_portal_url: Some("http://portal.example/login".into()),
            extras: SnapshotExtras::default(),
        }
    }

    fn summaries(notes: &[Note]) -> Vec<String> {
        notes.iter().map(|n| n.summary.clone()).collect()
    }

    use ActiveConnectionState::{Activated, Activating, Deactivated, Deactivating};
    use ConnectionKind::{Vpn, Wifi, Wired};

    #[test]
    fn notes_for_connections_coming_up() {
        let old = vec![conn(Vpn, "v", Activating)];
        let new = vec![conn(Vpn, "v", Activated), conn(Wired, "w", Activated)];
        let notes = connection_notes(&old, &new, |_| false);
        assert_eq!(
            summaries(&notes),
            [
                fl!("notify-connected", name = "Vpn v"),
                fl!("notify-connected", name = "Wired w")
            ]
        );
        assert_eq!(notes[0].icon, "network-vpn-symbolic");
        assert_eq!(notes[0].tag, "conn:v");
    }

    #[test]
    fn no_note_while_still_connecting_or_already_up() {
        let old = vec![conn(Wifi, "a", Activated)];
        let new = vec![conn(Wifi, "a", Activated), conn(Vpn, "v", Activating)];
        assert!(connection_notes(&old, &new, |_| false).is_empty());
    }

    #[test]
    fn notes_for_connections_going_down_once_gone() {
        let old = vec![conn(Wifi, "a", Activated), conn(Vpn, "v", Activated)];
        // Still deactivating: not yet
        let new = vec![conn(Wifi, "a", Deactivating), conn(Vpn, "v", Deactivated)];
        let notes = connection_notes(&old, &new, |_| false);
        assert_eq!(
            summaries(&notes),
            [fl!("notify-disconnected", name = "Vpn v")]
        );
        assert_eq!(notes[0].icon, "network-vpn-disconnected-symbolic");

        let notes = connection_notes(&old, &[], |_| false);
        assert_eq!(notes.len(), 2);
    }

    #[test]
    fn mobile_connections_get_cellular_notes() {
        let old = vec![conn(ConnectionKind::Mobile, "m", Activating)];
        let new = vec![conn(ConnectionKind::Mobile, "m", Activated)];
        let notes = connection_notes(&old, &new, |_| false);
        assert_eq!(
            summaries(&notes),
            [fl!("notify-connected", name = "Mobile m")]
        );
        assert!(notes[0].icon.contains("cellular"));
    }

    #[test]
    fn failed_connections_get_no_disconnected_note() {
        let old = vec![conn(Vpn, "v", Activated)];
        assert!(connection_notes(&old, &[], |uuid| uuid.as_ref() == "v").is_empty());
    }

    #[test]
    fn quiet_and_disabled_keep_only_password_requests() {
        let chatter = Note {
            summary: "c".into(),
            body: String::new(),
            icon: "x",
            action: None,
            tag: "t".into(),
        };
        let password = Note {
            action: Some((notify::Action::OpenPopup, "Enter".into())),
            tag: "p".into(),
            ..chatter.clone()
        };
        let both = vec![chatter.clone(), password.clone()];
        assert_eq!(notes_to_send(both.clone(), true, false).len(), 2);
        assert_eq!(
            notes_to_send(both.clone(), true, true),
            std::slice::from_ref(&password)
        );
        assert_eq!(
            notes_to_send(both.clone(), false, false),
            std::slice::from_ref(&password)
        );
        assert_eq!(notes_to_send(both, false, true), [password]);
    }

    #[test]
    fn snapshot_transitions_fill_the_outbox() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.apply_snapshot(snapshot(
            vec![conn(Wifi, "a", Activating)],
            ConnectivityState::None,
        ));
        assert!(applet.outbox.is_empty());
        let _ = applet.apply_snapshot(snapshot(
            vec![conn(Wifi, "a", Activated)],
            ConnectivityState::Full,
        ));
        assert_eq!(
            summaries(&applet.outbox),
            [fl!("notify-connected", name = "Wifi a")]
        );
        assert_eq!(
            applet.seen[&Arc::<str>::from("a")],
            ("Wifi a".to_owned(), Wifi)
        );
    }

    #[test]
    fn captive_portal_asks_instead_of_opening_a_browser() {
        let mut applet = CosmicNetworkApplet::default();
        let up = vec![conn(Wifi, "a", Activated)];
        let _ = applet.apply_snapshot(snapshot(up.clone(), ConnectivityState::Full));
        applet.outbox.clear();
        let _ = applet.apply_snapshot(snapshot(up.clone(), ConnectivityState::Portal));
        assert_eq!(applet.outbox.len(), 1);
        assert_eq!(
            applet.outbox[0].action,
            Some((
                notify::Action::SignIn("http://portal.example/login".into()),
                fl!("notify-sign-in")
            ))
        );
        // Not again while it stays captive
        applet.outbox.clear();
        let _ = applet.apply_snapshot(snapshot(up, ConnectivityState::Portal));
        assert!(applet.outbox.is_empty());
    }

    #[test]
    fn portal_url_falls_back_to_check_page() {
        let applet = CosmicNetworkApplet::default();
        assert_eq!(applet.portal_url(), "http://204.pop-os.org/");
    }

    #[test]
    fn limited_connectivity_is_noted_only_if_it_lasts() {
        let mut applet = CosmicNetworkApplet::default();
        let up = vec![conn(Wifi, "a", Activated)];
        let _ = applet.apply_snapshot(snapshot(up.clone(), ConnectivityState::Limited));
        applet.outbox.clear();
        // Recovered before the check
        let _ = applet.apply_snapshot(snapshot(up.clone(), ConnectivityState::Full));
        applet.outbox.clear();
        let _ = applet.handle(Message::CheckLimited);
        assert!(applet.outbox.is_empty());
        // Still limited at the check
        let _ = applet.apply_snapshot(snapshot(up, ConnectivityState::Limited));
        let _ = applet.handle(Message::CheckLimited);
        assert_eq!(summaries(&applet.outbox), [fl!("notify-limited")]);
        assert_eq!(
            applet.outbox[0].body,
            fl!("notify-limited-body", name = "Wifi a")
        );
    }

    #[test]
    fn no_limited_note_without_a_connection() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.apply_snapshot(snapshot(vec![], ConnectivityState::Limited));
        let _ = applet.handle(Message::CheckLimited);
        assert!(applet.outbox.is_empty());
    }

    #[test]
    fn limited_and_portal_icons() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.apply_snapshot(snapshot(
            vec![conn(Wifi, "a", Activated)],
            ConnectivityState::Limited,
        ));
        assert_eq!(applet.icon_name, "network-wireless-no-route-symbolic");
        let _ = applet.apply_snapshot(snapshot(
            vec![conn(Wired, "w", Activated)],
            ConnectivityState::Portal,
        ));
        assert_eq!(applet.icon_name, "network-wired-no-route-symbolic");
        let _ = applet.apply_snapshot(snapshot(
            vec![conn(Wired, "w", Activated)],
            ConnectivityState::Full,
        ));
        assert_eq!(applet.icon_name, "network-wired-symbolic");
    }

    #[test]
    fn vpn_failure_note_offers_retry() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.apply_snapshot(snapshot(
            vec![conn(Vpn, "v", Activating)],
            ConnectivityState::Full,
        ));
        applet.outbox.clear();
        applet.record_watch_event(WatchEvent::Vpn {
            uuid: "v".into(),
            state: VPN_STATE_FAILED,
            reason: 10,
        });
        assert_eq!(applet.outbox.len(), 1);
        let note = &applet.outbox[0];
        assert_eq!(note.summary, fl!("notify-failed", name = "Vpn v"));
        assert_eq!(note.body, fl!("failed-login"));
        assert_eq!(note.icon, "network-vpn-error-symbolic");
        assert_eq!(
            note.action,
            Some((notify::Action::RetryVpn("v".into()), fl!("notify-retry")))
        );
        // The following deactivation does not notify a second time
        applet.record_watch_event(WatchEvent::Active {
            uuid: "v".into(),
            state: AC_STATE_DEACTIVATED,
            reason: 10,
        });
        assert_eq!(applet.outbox.len(), 1);
    }

    #[test]
    fn failure_of_unshown_connection_is_quiet() {
        let mut applet = CosmicNetworkApplet::default();
        applet.record_watch_event(WatchEvent::Active {
            uuid: "bridge".into(),
            state: AC_STATE_ACTIVATING,
            reason: 0,
        });
        applet.record_watch_event(WatchEvent::Active {
            uuid: "bridge".into(),
            state: AC_STATE_DEACTIVATED,
            reason: 3,
        });
        assert!(applet.outbox.is_empty());
    }

    #[test]
    fn known_vpn_failure_named_without_snapshot() {
        let mut applet = CosmicNetworkApplet::default();
        applet.nm_state.known_vpns.insert(
            Arc::from("v"),
            ConnectionSettings::Wireguard { id: "WG".into() },
        );
        applet.record_watch_event(WatchEvent::Active {
            uuid: "v".into(),
            state: AC_STATE_DEACTIVATED,
            reason: 6,
        });
        assert_eq!(applet.outbox[0].summary, fl!("notify-failed", name = "WG"));
    }

    #[test]
    fn resume_makes_it_quiet() {
        let mut applet = CosmicNetworkApplet {
            quiet: notify::Quiet::starting_at(std::time::Instant::now() - Duration::from_secs(60)),
            ..Default::default()
        };
        assert!(!applet.quiet.is_quiet_at(std::time::Instant::now()));
        applet.record_watch_event(WatchEvent::Resumed);
        assert!(applet.quiet.is_quiet_at(std::time::Instant::now()));
    }
    use std::time::Duration;

    fn wifi_request(flags: u32) -> Box<nm_agent::Request> {
        Box::new(nm_agent::Request {
            connection: nm_agent::ConnectionInfo {
                uuid: "w".into(),
                id: "Home".into(),
                ..Default::default()
            },
            path: OwnedObjectPath::try_from("/org/freedesktop/NetworkManager/Settings/3").unwrap(),
            setting: nm_agent::WIFI_SECURITY.into(),
            hints: vec![],
            flags,
            responder: nm_agent::Responder::detached(),
        })
    }

    #[test]
    fn background_password_request_is_offered_in_a_notification() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.handle(Message::Resolved(Resolution::Ask {
            request: wifi_request(nm_agent::flags::ALLOW_INTERACTION),
            keys: vec!["psk".into()],
        }));
        assert!(
            applet.nm_state.secret_prompt.is_some(),
            "waits in the popup"
        );
        assert_eq!(applet.outbox.len(), 1);
        assert_eq!(
            applet.outbox[0].summary,
            fl!("notify-password", name = "Home")
        );
        assert!(matches!(
            applet.outbox[0].action,
            Some((notify::Action::OpenPopup, _))
        ));
        // And it gets through even right after start
        assert_eq!(notes_to_send(applet.outbox.clone(), true, true).len(), 1);
    }

    #[test]
    fn user_requested_password_prompts_directly() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.handle(Message::Resolved(Resolution::Ask {
            request: wifi_request(
                nm_agent::flags::ALLOW_INTERACTION | nm_agent::flags::USER_REQUESTED,
            ),
            keys: vec!["psk".into()],
        }));
        assert!(applet.outbox.is_empty());
    }

    #[test]
    fn notification_buttons_do_their_action() {
        let mut applet = CosmicNetworkApplet::default();
        applet
            .nm_state
            .known_vpns
            .insert(Arc::from("v"), ConnectionSettings::Vpn { id: "V".into() });
        let _ = applet.handle(Message::NotificationSent {
            tag: "conn:v".into(),
            id: 41,
            action: Some(notify::Action::RetryVpn("v".into())),
        });
        let _ = applet.handle(Message::NotificationSignal(notify::Signal::ActionInvoked(
            41,
        )));
        assert!(matches!(
            applet.nm_state.pending_vpn,
            Some(PendingVpn {
                action: PendingVpnAction::Activate,
                ..
            })
        ));
        // Unknown ids do nothing
        let _ = applet.handle(Message::NotificationSignal(notify::Signal::ActionInvoked(
            99,
        )));
    }
}

#[cfg(test)]
mod popup_feature_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn ap(ssid: &str, strength: u8, network_type: NetworkType) -> AccessPoint {
        AccessPoint {
            ssid: Arc::from(ssid),
            network_type,
            hw_address: HwAddress::default(),
            strength,
            state: DeviceState::Disconnected,
            working: false,
            wps_push: false,
            interface: None,
        }
    }

    fn wifi(uuid: &str) -> ActiveConnectionInfo {
        ActiveConnectionInfo::WiFi {
            name: "Home".into(),
            uuid: Arc::from(uuid),
            interface: Some("wlan0".into()),
            ip4_address: None,
            ip6_address: None,
            state: ActiveConnectionState::Activated,
            strength: 70,
            hw_address: String::new(),
        }
    }

    #[test]
    fn scans_are_spaced() {
        let now = Instant::now();
        assert!(should_scan(None, now));
        assert!(!should_scan(Some(now - Duration::from_secs(3)), now));
        assert!(should_scan(Some(now - MIN_SCAN_GAP), now));
    }

    #[test]
    fn configure_opens_editor_or_settings_page() {
        assert_eq!(
            configure_command(
                "u-1",
                ConnectionKind::Wifi,
                Some("cosmic-connection-editor")
            ),
            ("cosmic-connection-editor", vec!["--edit=u-1".to_owned()])
        );
        assert_eq!(
            configure_command("u-1", ConnectionKind::Wifi, None),
            ("cosmic-settings", vec!["wireless".to_owned()])
        );
        assert_eq!(
            configure_command("u", ConnectionKind::Wired, None).1,
            ["wired"]
        );
        assert_eq!(configure_command("u", ConnectionKind::Vpn, None).1, ["vpn"]);
    }

    #[test]
    fn the_cosmic_editor_is_preferred_when_installed() {
        let dir = std::env::temp_dir().join(format!("editors-{}", std::process::id()));
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let path = std::env::join_paths([&a, &b]).unwrap();
        assert_eq!(installed_editor(&path), None);
        std::fs::write(b.join("nm-connection-editor"), "").unwrap();
        assert_eq!(installed_editor(&path), Some("nm-connection-editor"));
        std::fs::write(a.join("cosmic-connection-editor"), "").unwrap();
        assert_eq!(installed_editor(&path), Some("cosmic-connection-editor"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn networks_sort_by_signal_then_security_then_name() {
        let mut aps = vec![
            ap("open", 50, NetworkType::Open),
            ap("Beta", 50, NetworkType::Password),
            ap("alpha", 50, NetworkType::Password),
            ap("strong", 90, NetworkType::Open),
            ap("weak", 10, NetworkType::Eap),
        ];
        sort_access_points(&mut aps);
        let order: Vec<&str> = aps.iter().map(|a| a.ssid.as_ref()).collect();
        assert_eq!(order, ["strong", "alpha", "Beta", "open", "weak"]);
    }

    #[test]
    fn search_matches_case_insensitively() {
        assert!(matches_search("HomeNet", ""));
        assert!(matches_search("HomeNet", "  "));
        assert!(matches_search("HomeNet", "home"));
        assert!(matches_search("HomeNet", "NET "));
        assert!(!matches_search("HomeNet", "cafe"));
    }

    #[test]
    fn details_lines_cover_what_is_known() {
        let details = Details {
            interface: Some("wlan0".into()),
            ip4: vec!["192.168.1.2/24".into()],
            gateway4: Some("192.168.1.1".into()),
            dns4: vec!["1.1.1.1".into(), "9.9.9.9".into()],
            speed_mbps: Some(1200),
            frequency_mhz: Some(5200),
            bssid: Some("AA:BB:CC:DD:EE:FF".into()),
            security: Some("WPA2"),
            mac: Some("11:22:33:44:55:66".into()),
            ..Default::default()
        };
        let lines = detail_lines(&details);
        let get = |label: String| {
            lines
                .iter()
                .find(|(l, _)| *l == label)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get(fl!("ipv4")).as_deref(), Some("192.168.1.2/24"));
        assert_eq!(get(fl!("dns")).as_deref(), Some("1.1.1.1, 9.9.9.9"));
        assert_eq!(
            get(fl!("frequency")),
            Some(format!("5 GHz, {} 40", fl!("channel")))
        );
        assert_eq!(get(fl!("link-speed")), Some(link_speed_text(1200)));
        assert_eq!(get(fl!("ipv6")), None, "absent values are left out");
        assert!(detail_lines(&Details::default()).is_empty());
    }

    #[test]
    fn graph_scales_to_peak() {
        assert_eq!(
            graph_heights(&[0.0, 50.0, 100.0], 100.0, 32.0),
            [0.0, 16.0, 32.0]
        );
        assert_eq!(graph_heights(&[5.0], 0.0, 32.0), [0.0]);
        assert_eq!(graph_heights(&[500.0], 100.0, 32.0), [32.0]);
    }

    #[test]
    fn vpn_traffic_uses_tunnel_but_disconnects_as_connection() {
        let vpn = ActiveConnectionInfo::Vpn {
            name: "V".into(),
            uuid: Arc::from("v"),
            state: ActiveConnectionState::Activated,
            interface: Some("tun0".into()),
            ip4_address: None,
            ip6_address: None,
        };
        assert_eq!(vpn.traffic_interface(), Some("tun0"));
        assert_eq!(vpn.device_interface(), None);
    }

    #[test]
    fn details_expand_and_collapse() {
        let mut applet = CosmicNetworkApplet::default();
        applet.nm_state.nm_state.active_conns = vec![wifi("w")];
        let _ = applet.handle(Message::ToggleDetails(Arc::from("w")));
        assert_eq!(applet.expanded.as_deref(), Some("w"));
        assert_eq!(
            applet.traffic.as_ref().map(|t| t.interface.as_str()),
            Some("wlan0")
        );

        let details = Details {
            ip4: vec!["10.0.0.2/8".into()],
            ..Default::default()
        };
        let _ = applet.handle(Message::Details(Arc::from("w"), Some(details.clone())));
        assert_eq!(applet.details.as_ref().map(|(_, d)| d), Some(&details));
        // Late answers for another connection are dropped
        let _ = applet.handle(Message::Details(
            Arc::from("other"),
            Some(Details::default()),
        ));
        assert_eq!(applet.details.as_ref().map(|(u, _)| u.as_ref()), Some("w"));

        let _ = applet.handle(Message::ToggleDetails(Arc::from("w")));
        assert!(applet.expanded.is_none());
        assert!(applet.details.is_none());
        assert!(applet.traffic.is_none());
    }

    #[test]
    fn forget_asks_first() {
        let mut applet = CosmicNetworkApplet {
            expanded: Some(Arc::from("w")),
            ..Default::default()
        };
        let _ = applet.handle(Message::AskForget(Arc::from("w"), "Home".into()));
        assert_eq!(
            applet.confirm_forget.as_ref().map(|(_, n)| n.as_str()),
            Some("Home")
        );
        let _ = applet.handle(Message::CancelForget);
        assert!(applet.confirm_forget.is_none());
        assert!(applet.expanded.is_some(), "cancelling changes nothing else");

        let _ = applet.handle(Message::AskForget(Arc::from("w"), "Home".into()));
        let _ = applet.handle(Message::ConfirmForget);
        assert!(applet.confirm_forget.is_none());
        assert!(
            applet.expanded.is_none(),
            "the forgotten connection's details close"
        );
    }

    #[test]
    fn qr_shows_or_explains() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.handle(Message::WifiQr(
            Arc::from("w"),
            Some("WIFI:T:WPA;S:Home;P:pw;;".into()),
        ));
        assert!(applet.qr.is_some());
        let _ = applet.handle(Message::CloseQr);
        assert!(applet.qr.is_none());

        let _ = applet.handle(Message::WifiQr(Arc::from("w"), None));
        assert!(applet.qr.is_none());
        assert_eq!(
            applet.outbox.last().map(|n| n.summary.clone()),
            Some(fl!("share-unavailable"))
        );
    }

    #[test]
    fn closing_the_popup_resets_its_state() {
        let mut applet = CosmicNetworkApplet {
            popup: Some(window::Id::unique()),
            expanded: Some(Arc::from("w")),
            confirm_forget: Some((Arc::from("w"), "Home".into())),
            search: "ho".into(),
            ..Default::default()
        };
        let _ = applet.handle(Message::TogglePopup);
        assert!(applet.popup.is_none());
        assert!(applet.expanded.is_none());
        assert!(applet.confirm_forget.is_none());
        assert!(applet.search.is_empty());
    }

    #[test]
    fn scan_only_while_open() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.handle(Message::ScanTick);
        assert!(applet.last_scan.is_none());
        applet.popup = Some(window::Id::unique());
        let _ = applet.handle(Message::ScanTick);
        let first = applet.last_scan.expect("scanned");
        let _ = applet.handle(Message::ScanTick);
        assert_eq!(applet.last_scan, Some(first), "not again so soon");
    }
}

#[cfg(test)]
mod vpn_plugin_tests {
    use super::*;

    #[test]
    fn plugins_are_checked_once_per_set_of_vpns() {
        let mut applet = CosmicNetworkApplet::default();
        applet
            .nm_state
            .known_vpns
            .insert(Arc::from("a"), ConnectionSettings::Vpn { id: "A".into() });
        applet.nm_state.known_vpns.insert(
            Arc::from("wg"),
            ConnectionSettings::Wireguard { id: "WG".into() },
        );
        let _ = applet.check_vpn_plugins();
        // WireGuard needs no plugin
        assert_eq!(applet.plugins_checked_for, [Arc::<str>::from("a")]);
        applet.plugins_checked_for.push(Arc::from("marker"));
        let _ = applet.check_vpn_plugins();
        assert_eq!(
            applet.plugins_checked_for,
            [Arc::<str>::from("a")],
            "a changed set is checked again"
        );
    }

    #[test]
    fn missing_plugin_is_recorded() {
        let mut applet = CosmicNetworkApplet::default();
        let _ = applet.handle(Message::MissingPlugins(HashMap::from([(
            "a".to_owned(),
            "networkmanager-vpnc".to_owned(),
        )])));
        assert_eq!(
            applet
                .missing_plugins
                .get(&Arc::<str>::from("a"))
                .map(String::as_str),
            Some("networkmanager-vpnc")
        );
    }
}

#[cfg(test)]
mod hardware_tests {
    use super::*;

    fn saved<'a>(uuid: &'a str, id: &'a str, kind: &'a str, timestamp: u64) -> SavedProfile<'a> {
        SavedProfile {
            uuid,
            id,
            connection_type: kind,
            timestamp,
        }
    }

    fn wifi(uuid: &str, name: &str) -> ActiveConnectionInfo {
        ActiveConnectionInfo::WiFi {
            name: name.into(),
            uuid: Arc::from(uuid),
            interface: Some("wlan0".into()),
            ip4_address: None,
            ip6_address: None,
            state: ActiveConnectionState::Activated,
            strength: 70,
            hw_address: String::new(),
        }
    }

    fn mobile(uuid: &str) -> ActiveConnectionInfo {
        ActiveConnectionInfo::Mobile {
            name: "Carrier".into(),
            uuid: Arc::from(uuid),
            interface: Some("wwan0".into()),
            state: ActiveConnectionState::Activating,
            ip4_address: None,
            ip6_address: None,
        }
    }

    fn locked_modem(lock: modem::Lock) -> Modem {
        Modem {
            sim: Some("/org/freedesktop/ModemManager1/SIM/0".into()),
            lock: Some(lock),
            retries: Some(3),
            ..Modem::default()
        }
    }

    #[test]
    fn extras_sort_profiles_by_last_use_and_find_the_hotspot() {
        let extras = extras_from(vec![
            saved("w-old", "Office dock", "802-3-ethernet", 100),
            saved("w-new", "Home", "802-3-ethernet", 900),
            saved("w-never", "Static lab", "802-3-ethernet", 0),
            saved("g", "Carrier", "gsm", 50),
            saved("c", "Old carrier", "cdma", 70),
            saved("h", hotspot::CONNECTION_ID, "802-11-wireless", 10),
            saved("x", "Cafe", "802-11-wireless", 999),
            saved("v", "Work", "vpn", 999),
        ]);
        let names = |p: &[Profile]| p.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(&extras.wired_profiles),
            ["Home", "Office dock", "Static lab"]
        );
        assert_eq!(names(&extras.mobile_profiles), ["Old carrier", "Carrier"]);
        assert_eq!(extras.hotspot.as_deref(), Some("h"));
    }

    #[test]
    fn a_wired_profile_named_hotspot_is_not_the_hotspot() {
        let extras = extras_from(vec![saved(
            "e",
            hotspot::CONNECTION_ID,
            "802-3-ethernet",
            1,
        )]);
        assert_eq!(extras.hotspot, None);
        assert_eq!(extras.wired_profiles.len(), 1);
    }

    #[test]
    fn inactive_profiles_leave_out_active_ones_by_uuid() {
        let profiles = vec![
            Profile {
                uuid: Arc::from("a"),
                name: "Same".into(),
            },
            Profile {
                uuid: Arc::from("b"),
                name: "Same".into(),
            },
        ];
        let active = vec![mobile("a")];
        let left = inactive_profiles(&profiles, &active);
        assert_eq!(left.len(), 1);
        assert_eq!(&*left[0].uuid, "b");
    }

    #[test]
    fn mobile_connections_have_their_own_kind() {
        let conn = mobile("m");
        assert_eq!(ConnectionKind::of(&conn), ConnectionKind::Mobile);
        assert_eq!(conn.device_interface(), Some("wwan0"));
        assert_eq!(conn.traffic_interface(), Some("wwan0"));
        assert!(ConnectionKind::Mobile.icon(true).contains("cellular"));
        assert!(ConnectionKind::Mobile.error_icon().contains("cellular"));
        assert_eq!(active_conn_hw_address(&conn), HwAddress::default());
    }

    #[test]
    fn hotspot_is_offered_only_when_it_can_run() {
        assert!(shows_hotspot(Some(true), true, false));
        assert!(!shows_hotspot(None, true, false));
        assert!(!shows_hotspot(Some(false), true, false));
        assert!(!shows_hotspot(Some(true), false, false));
        assert!(!shows_hotspot(Some(true), true, true));
    }

    #[test]
    fn hotspot_asks_before_ending_a_wifi_connection() {
        let mut applet = CosmicNetworkApplet::default();
        applet.extras.hotspot = Some(Arc::from("h"));
        applet.nm_state.nm_state.active_conns = vec![wifi("c", "Cafe")];
        let _ = applet.update(Message::ToggleHotspot(true));
        assert_eq!(applet.confirm_hotspot.as_deref(), Some("Cafe"));
        let _ = applet.update(Message::CancelHotspot);
        assert_eq!(applet.confirm_hotspot, None);
    }

    #[test]
    fn the_running_hotspot_is_not_a_wifi_connection_to_end() {
        let mut applet = CosmicNetworkApplet::default();
        applet.extras.hotspot = Some(Arc::from("h"));
        applet.nm_state.nm_state.active_conns = vec![wifi("h", hotspot::CONNECTION_ID)];
        assert_eq!(applet.active_hotspot().as_deref(), Some("h"));
        assert_eq!(applet.active_wifi_client_name(), None);
    }

    #[test]
    fn turning_the_hotspot_off_disconnects_it() {
        let mut applet = CosmicNetworkApplet::default();
        applet.extras.hotspot = Some(Arc::from("h"));
        applet.nm_state.nm_state.active_conns = vec![wifi("h", hotspot::CONNECTION_ID)];
        let _ = applet.update(Message::ToggleHotspot(false));
        assert_eq!(
            applet.nm_state.nm_state.active_conns[0].state(),
            ActiveConnectionState::Deactivating
        );
    }

    #[test]
    fn sim_codes_are_checked_before_sending() {
        use modem::Lock::{Pin, Puk};
        assert!(sim_input_error(Pin, "1234", "").is_none());
        assert!(sim_input_error(Pin, "12345678", "").is_none());
        assert!(sim_input_error(Pin, "123", "").is_some());
        assert!(sim_input_error(Pin, "12a4", "").is_some());
        assert!(sim_input_error(Pin, "123456789", "").is_some());
        assert!(sim_input_error(Puk, "12345678", "4321").is_none());
        assert!(sim_input_error(Puk, "1234567", "4321").is_some());
        assert!(sim_input_error(Puk, "12345678", "").is_some());
    }

    #[test]
    fn a_bad_pin_is_not_sent_and_says_why() {
        let mut applet = CosmicNetworkApplet {
            modems: vec![locked_modem(modem::Lock::Pin)],
            ..Default::default()
        };
        let _ = applet.update(Message::SimCodeUpdate(SecureString::from("12".to_owned())));
        let _ = applet.update(Message::UnlockSim);
        assert_eq!(applet.sim_error, Some(fl!("sim-pin-format")));
    }

    #[test]
    fn a_failed_unlock_clears_the_code() {
        let mut applet = CosmicNetworkApplet {
            modems: vec![locked_modem(modem::Lock::Puk)],
            ..Default::default()
        };
        let _ = applet.update(Message::SimCodeUpdate(SecureString::from(
            "12345678".to_owned(),
        )));
        let _ = applet.update(Message::SimNewPinUpdate(SecureString::from(
            "1111".to_owned(),
        )));
        let _ = applet.update(Message::SimUnlocked(Err("wrong".into())));
        assert!(applet.sim_code.is_none());
        assert!(applet.sim_new_pin.is_none());
        assert_eq!(applet.sim_error, Some(fl!("sim-wrong")));
    }

    #[test]
    fn unlocked_modems_drop_typed_codes() {
        let mut applet = CosmicNetworkApplet {
            sim_code: Some(SecureString::from("1234".to_owned())),
            ..Default::default()
        };
        let _ = applet.update(Message::Modems(vec![Modem::default()]));
        assert!(applet.sim_code.is_none());
    }

    #[test]
    fn modem_details_list_what_is_known() {
        let modem = Modem {
            operator: Some("Carrier".into()),
            signal: Some(64),
            technology: Some("LTE"),
            ..Modem::default()
        };
        let lines = modem_lines(&modem);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1].1, "64%");
        assert!(modem_lines(&Modem::default()).is_empty());
    }

    #[test]
    fn failures_of_profiles_are_named() {
        let mut applet = CosmicNetworkApplet::default();
        applet.extras.wired_profiles = vec![Profile {
            uuid: Arc::from("w"),
            name: "Dock".into(),
        }];
        applet.extras.mobile_profiles = vec![Profile {
            uuid: Arc::from("m"),
            name: "Carrier".into(),
        }];
        assert_eq!(
            applet.profile_name(&Arc::from("w")),
            Some(("Dock".to_owned(), ConnectionKind::Wired))
        );
        assert_eq!(
            applet.profile_name(&Arc::from("m")),
            Some(("Carrier".to_owned(), ConnectionKind::Mobile))
        );
        assert_eq!(applet.profile_name(&Arc::from("x")), None);
    }
}
