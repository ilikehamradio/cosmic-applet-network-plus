// SPDX-License-Identifier: GPL-3.0-or-later

//! The editable form of a connection.
//!
//! [`Form::from_settings`] reads what the editor shows from NetworkManager's
//! settings, and [`Form::apply`] writes it back. Only the parts that changed
//! are written and checked: whatever the editor does not show, and whatever
//! was not touched, goes back exactly as it came. Unchanged settings saved
//! again are the same settings.

use std::collections::HashMap;

use crate::{
    fl,
    ip::{self, Family},
    value::{self, Dict, Settings, owned},
};

pub const WIRELESS: &str = "802-11-wireless";
pub const SECURITY: &str = "802-11-wireless-security";
pub const ETHERNET: &str = "802-3-ethernet";
pub const IEEE_8021X: &str = "802-1x";
pub const WIREGUARD: &str = "wireguard";
pub const VPN: &str = "vpn";

pub const WIFI_MODES: &[&str] = &["infrastructure", "ap", "adhoc"];
pub const BANDS: &[&str] = &["", "a", "bg"];
pub const IPV4_METHODS: &[&str] = &["auto", "manual", "link-local", "shared", "disabled"];
pub const IPV6_METHODS: &[&str] = &[
    "auto",
    "dhcp",
    "manual",
    "link-local",
    "shared",
    "ignore",
    "disabled",
];
/// `ipv6.ip6-privacy`: default, off, prefer public, prefer temporary
pub const PRIVACY: &[i32] = &[-1, 0, 1, 2];
/// Values `assigned-mac-address` takes besides an address
pub const MAC_POLICIES: &[&str] = &["preserve", "permanent", "random", "stable", "stable-ssid"];

/// What kind of connection is edited, which decides its pages
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Ethernet,
    Wifi,
    WireGuard,
    /// A plugin VPN, by service type
    Vpn(String),
    /// `gsm` or `cdma`
    Mobile(String),
    /// Bridges, bonds and the rest: general and IP settings only
    Other(String),
}

impl Kind {
    pub fn of(connection_type: &str) -> Self {
        match connection_type {
            ETHERNET => Self::Ethernet,
            WIRELESS => Self::Wifi,
            WIREGUARD => Self::WireGuard,
            VPN => Self::Vpn(String::new()),
            "gsm" | "cdma" => Self::Mobile(connection_type.to_owned()),
            other => Self::Other(other.to_owned()),
        }
    }

    /// The setting holding the MTU, for kinds the editor sets it on
    fn mtu_setting(&self) -> Option<&'static str> {
        match self {
            Self::Ethernet => Some(ETHERNET),
            Self::Wifi => Some(WIRELESS),
            Self::WireGuard => Some(WIREGUARD),
            _ => None,
        }
    }

    /// The setting holding the cloned MAC address
    fn mac_setting(&self) -> Option<&'static str> {
        match self {
            Self::Ethernet => Some(ETHERNET),
            Self::Wifi => Some(WIRELESS),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Page {
    General,
    Ethernet,
    Wifi,
    Security,
    WireGuard,
    Vpn,
    Mobile,
    Ipv4,
    Ipv6,
}

impl Page {
    pub fn title(self) -> String {
        match self {
            Self::General => fl!("page-general"),
            Self::Ethernet => fl!("page-ethernet"),
            Self::Wifi => fl!("page-wifi"),
            Self::Security => fl!("page-security"),
            Self::WireGuard => fl!("page-wireguard"),
            Self::Vpn => fl!("page-vpn"),
            Self::Mobile => fl!("page-mobile"),
            Self::Ipv4 => fl!("page-ipv4"),
            Self::Ipv6 => fl!("page-ipv6"),
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::General => "preferences-system-symbolic",
            Self::Ethernet => "network-wired-symbolic",
            Self::Wifi => "network-wireless-symbolic",
            Self::Security => "channel-secure-symbolic",
            Self::WireGuard | Self::Vpn => "network-vpn-symbolic",
            Self::Mobile => "network-cellular-symbolic",
            Self::Ipv4 | Self::Ipv6 => "network-workgroup-symbolic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metered {
    Auto,
    Yes,
    No,
}

impl Metered {
    pub const ALL: [Self; 3] = [Self::Auto, Self::Yes, Self::No];

    fn from_nm(value: i32) -> Self {
        match value {
            1 => Self::Yes,
            2 => Self::No,
            // Unknown, and NetworkManager's own guesses
            _ => Self::Auto,
        }
    }

    fn to_nm(self) -> i32 {
        match self {
            Self::Auto => 0,
            Self::Yes => 1,
            Self::No => 2,
        }
    }
}

/// Where a password is kept, from its `-flags`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretStore {
    /// In NetworkManager's system settings, for all users
    AllUsers,
    /// In this user's keyring, through the secret agent
    ThisUser,
    /// Not saved: asked for each time
    Ask,
}

impl SecretStore {
    pub const ALL: [Self; 3] = [Self::AllUsers, Self::ThisUser, Self::Ask];

    fn from_flags(flags: u32) -> Self {
        if flags & 0x2 != 0 {
            Self::Ask
        } else if flags & 0x1 != 0 {
            Self::ThisUser
        } else {
            Self::AllUsers
        }
    }

    /// The flags, keeping bits the editor does not show
    fn to_flags(self, original: u32) -> u32 {
        let bits = match self {
            Self::AllUsers => 0,
            Self::ThisUser => 0x1,
            Self::Ask => 0x2,
        };
        (original & !0x3) | bits
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Security {
    Open,
    /// WPA and WPA2 Personal
    WpaPsk,
    /// WPA3 Personal
    Sae,
    /// Enhanced Open
    Owe,
    /// WEP, Enterprise and the rest, by `key-mgmt`: kept, edited in Advanced
    Other(String),
}

impl Security {
    pub const CHOICES: [Self; 4] = [Self::Open, Self::WpaPsk, Self::Sae, Self::Owe];

    fn from_key_mgmt(key_mgmt: Option<&str>) -> Self {
        match key_mgmt {
            None => Self::Open,
            Some("wpa-psk") => Self::WpaPsk,
            Some("sae") => Self::Sae,
            Some("owe") => Self::Owe,
            Some(other) => Self::Other(other.to_owned()),
        }
    }

    fn key_mgmt(&self) -> Option<&str> {
        match self {
            Self::Open => None,
            Self::WpaPsk => Some("wpa-psk"),
            Self::Sae => Some("sae"),
            Self::Owe => Some("owe"),
            Self::Other(key_mgmt) => Some(key_mgmt),
        }
    }

    pub fn has_password(&self) -> bool {
        matches!(self, Self::WpaPsk | Self::Sae)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Route {
    /// `address/prefix`
    pub dest: String,
    pub next_hop: String,
    pub metric: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpForm {
    pub family: Family,
    pub method: String,
    /// `address/prefix` each
    pub addresses: Vec<String>,
    pub gateway: String,
    /// Separated by commas
    pub dns: String,
    pub search: String,
    pub ignore_auto_dns: bool,
    /// Use this connection only for resources on its network
    pub never_default: bool,
    pub may_fail: bool,
    pub route_metric: String,
    pub routes: Vec<Route>,
    /// IPv6 only
    pub privacy: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    pub public_key: String,
    pub endpoint: String,
    /// Separated by commas
    pub allowed_ips: String,
    pub keepalive: String,
    pub preshared_key: String,
    /// The key it was saved under, to keep the rest of its settings
    pub saved_key: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireGuard {
    pub private_key: String,
    pub listen_port: String,
    pub fwmark: String,
    pub peers: Vec<Peer>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mobile {
    pub apn: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub kind: Kind,
    pub pages: Vec<Page>,
    // General
    pub name: String,
    pub autoconnect: bool,
    pub priority: String,
    pub metered: Metered,
    pub all_users: bool,
    pub interface: String,
    // Ethernet, Wi-Fi, WireGuard
    pub mtu: String,
    pub cloned_mac: String,
    // Wi-Fi
    pub ssid: String,
    pub wifi_mode: String,
    pub band: String,
    pub hidden: bool,
    pub security: Security,
    pub psk: String,
    pub psk_store: SecretStore,
    psk_flags: u32,
    // The rest
    pub ipv4: IpForm,
    pub ipv6: IpForm,
    pub wireguard: WireGuard,
    /// Plugin settings, sorted by key
    pub vpn_data: Vec<(String, String)>,
    pub mobile: Mobile,
}

/// A problem with what was typed, on the page it is on
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub page: Page,
    pub message: String,
}

impl Problem {
    fn new(page: Page, message: String) -> Self {
        Self { page, message }
    }
}

fn string(settings: &Settings, setting: &str, key: &str) -> String {
    value::get::<String>(settings, setting, key).unwrap_or_default()
}

fn strings(settings: &Settings, setting: &str, key: &str) -> Vec<String> {
    value::get::<Vec<String>>(settings, setting, key).unwrap_or_default()
}

impl IpForm {
    fn from_settings(settings: &Settings, family: Family) -> Self {
        let setting = family.setting();
        let addresses = value::dicts(settings, setting, "address-data")
            .iter()
            .filter_map(|entry| {
                let address: String = value::from_dict(entry, "address")?;
                let prefix: u32 = value::from_dict(entry, "prefix")?;
                Some(format!("{address}/{prefix}"))
            })
            .collect();
        let dns = if let Some(data) = value::get::<Vec<String>>(settings, setting, "dns-data") {
            data
        } else {
            match family {
                Family::V4 => value::get::<Vec<u32>>(settings, setting, "dns")
                    .unwrap_or_default()
                    .into_iter()
                    .map(|v| ip::ip4_from_u32(v).to_string())
                    .collect(),
                Family::V6 => value::get::<Vec<Vec<u8>>>(settings, setting, "dns")
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|b| ip::ip6_from_bytes(b))
                    .map(|a| a.to_string())
                    .collect(),
            }
        };
        let routes = value::dicts(settings, setting, "route-data")
            .iter()
            .filter_map(|entry| {
                let dest: String = value::from_dict(entry, "dest")?;
                let prefix: u32 = value::from_dict(entry, "prefix")?;
                Some(Route {
                    dest: format!("{dest}/{prefix}"),
                    next_hop: value::from_dict::<String>(entry, "next-hop").unwrap_or_default(),
                    metric: value::from_dict::<u32>(entry, "metric")
                        .map(|m| m.to_string())
                        .unwrap_or_default(),
                })
            })
            .collect();
        Self {
            family,
            method: value::get::<String>(settings, setting, "method")
                .unwrap_or_else(|| "auto".to_owned()),
            addresses,
            gateway: string(settings, setting, "gateway"),
            dns: dns.join(", "),
            search: strings(settings, setting, "dns-search").join(", "),
            ignore_auto_dns: value::get(settings, setting, "ignore-auto-dns").unwrap_or(false),
            never_default: value::get(settings, setting, "never-default").unwrap_or(false),
            may_fail: value::get(settings, setting, "may-fail").unwrap_or(true),
            route_metric: value::get::<i64>(settings, setting, "route-metric")
                .filter(|m| *m >= 0)
                .map(|m| m.to_string())
                .unwrap_or_default(),
            routes,
            privacy: value::get(settings, setting, "ip6-privacy").unwrap_or(-1),
        }
    }

    fn page(&self) -> Page {
        match self.family {
            Family::V4 => Page::Ipv4,
            Family::V6 => Page::Ipv6,
        }
    }

    fn check(&self, problems: &mut Vec<Problem>) {
        let page = self.page();
        let mut problem = |message| problems.push(Problem::new(page, message));
        let addresses: Vec<&String> = self
            .addresses
            .iter()
            .filter(|a| !a.trim().is_empty())
            .collect();
        if self.method == "manual" && addresses.is_empty() {
            problem(fl!("problem-manual-needs-address"));
        }
        if matches!(self.method.as_str(), "disabled" | "link-local" | "ignore")
            && (!addresses.is_empty() || !self.gateway.trim().is_empty())
        {
            problem(fl!("problem-method-no-addresses"));
        }
        for address in &addresses {
            if ip::parse_cidr(address, self.family).is_none() {
                problem(fl!("problem-address", value = address.trim()));
            }
        }
        let gateway = self.gateway.trim();
        if !gateway.is_empty() {
            if ip::parse_ip(gateway, self.family).is_none() {
                problem(fl!("problem-gateway", value = gateway));
            } else if addresses.is_empty() {
                problem(fl!("problem-gateway-needs-address"));
            } else if self.never_default {
                // NetworkManager would drop the gateway without a word
                problem(fl!("problem-gateway-never-default"));
            }
        }
        for server in ip::split_list(&self.dns) {
            if ip::dns_server(server, self.family).is_none() {
                problem(fl!("problem-dns", value = server));
            }
        }
        let metric = self.route_metric.trim();
        if !metric.is_empty() && metric.parse::<u32>().is_err() {
            problem(fl!("problem-metric", value = metric));
        }
        for route in &self.routes {
            if route_dest(&route.dest, self.family).is_none() {
                problem(fl!("problem-route", value = route.dest.trim()));
            }
            let hop = route.next_hop.trim();
            if !hop.is_empty() && ip::parse_ip(hop, self.family).is_none() {
                problem(fl!("problem-gateway", value = hop));
            }
            let metric = route.metric.trim();
            if !metric.is_empty() && metric.parse::<u32>().is_err() {
                problem(fl!("problem-metric", value = metric));
            }
        }
    }

    fn write(&self, settings: &mut Settings) {
        let setting = self.family.setting();
        value::set(settings, setting, "method", self.method.as_str());

        let addresses: Vec<Dict> = self
            .addresses
            .iter()
            .filter_map(|a| ip::parse_cidr(a, self.family))
            .map(|(address, prefix)| {
                [
                    ("address".to_owned(), owned(address.to_string())),
                    ("prefix".to_owned(), owned(u32::from(prefix))),
                ]
                .into_iter()
                .collect()
            })
            .collect();
        let section = settings.entry(setting.to_owned()).or_default();
        section.insert("address-data".to_owned(), value::dicts_value(addresses));
        // NetworkManager ignores `address-data` and `gateway` when the old
        // `addresses` comes too
        section.remove("addresses");
        value::set_or_remove(settings, setting, "gateway", self.gateway.trim());

        let servers: Vec<&str> = ip::split_list(&self.dns);
        if servers.is_empty() {
            value::remove(settings, setting, "dns");
            value::remove(settings, setting, "dns-data");
        } else {
            let data: Vec<String> = servers.iter().map(|s| (*s).to_owned()).collect();
            value::set(settings, setting, "dns-data", data);
            // The old form too, for older NetworkManager
            match self.family {
                Family::V4 => {
                    let legacy: Vec<u32> = servers
                        .iter()
                        .filter_map(|s| match ip::dns_server(s, Family::V4)? {
                            std::net::IpAddr::V4(a) => Some(ip::ip4_to_u32(a)),
                            std::net::IpAddr::V6(_) => None,
                        })
                        .collect();
                    value::set(settings, setting, "dns", legacy);
                }
                Family::V6 => {
                    let legacy: Vec<Vec<u8>> = servers
                        .iter()
                        .filter_map(|s| match ip::dns_server(s, Family::V6)? {
                            std::net::IpAddr::V6(a) => Some(a.octets().to_vec()),
                            std::net::IpAddr::V4(_) => None,
                        })
                        .collect();
                    value::set(settings, setting, "dns", legacy);
                }
            }
        }
        let search: Vec<String> = ip::split_list(&self.search)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if search.is_empty() {
            value::remove(settings, setting, "dns-search");
        } else {
            value::set(settings, setting, "dns-search", search);
        }
        value::set(settings, setting, "ignore-auto-dns", self.ignore_auto_dns);
        value::set(settings, setting, "never-default", self.never_default);
        value::set(settings, setting, "may-fail", self.may_fail);
        match self.route_metric.trim().parse::<i64>() {
            Ok(metric) => value::set(settings, setting, "route-metric", metric),
            Err(_) => value::remove(settings, setting, "route-metric"),
        }

        let routes: Vec<Dict> = self
            .routes
            .iter()
            .filter_map(|route| {
                let (dest, prefix) = route_dest(&route.dest, self.family)?;
                let mut entry: Dict = [
                    ("dest".to_owned(), owned(dest.to_string())),
                    ("prefix".to_owned(), owned(u32::from(prefix))),
                ]
                .into_iter()
                .collect();
                let hop = route.next_hop.trim();
                if !hop.is_empty() {
                    entry.insert("next-hop".to_owned(), owned(hop));
                }
                if let Ok(metric) = route.metric.trim().parse::<u32>() {
                    entry.insert("metric".to_owned(), owned(metric));
                }
                Some(entry)
            })
            .collect();
        let section = settings.entry(setting.to_owned()).or_default();
        section.insert("route-data".to_owned(), value::dicts_value(routes));
        section.remove("routes");

        if self.family == Family::V6 {
            value::set(settings, setting, "ip6-privacy", self.privacy);
        }
    }
}

/// A route's destination; without a prefix it is a single host
fn route_dest(text: &str, family: Family) -> Option<(std::net::IpAddr, u8)> {
    if text.contains('/') {
        ip::parse_cidr(text, family)
    } else {
        Some((ip::parse_ip(text, family)?, family.max_prefix()))
    }
}

impl WireGuard {
    fn from_settings(settings: &Settings) -> Self {
        let peers = value::dicts(settings, WIREGUARD, "peers")
            .iter()
            .map(|peer| {
                let public_key: String = value::from_dict(peer, "public-key").unwrap_or_default();
                Peer {
                    saved_key: Some(public_key.clone()),
                    public_key,
                    endpoint: value::from_dict(peer, "endpoint").unwrap_or_default(),
                    allowed_ips: value::from_dict::<Vec<String>>(peer, "allowed-ips")
                        .unwrap_or_default()
                        .join(", "),
                    keepalive: value::from_dict::<u32>(peer, "persistent-keepalive")
                        .filter(|k| *k > 0)
                        .map(|k| k.to_string())
                        .unwrap_or_default(),
                    preshared_key: value::from_dict(peer, "preshared-key").unwrap_or_default(),
                }
            })
            .collect();
        Self {
            private_key: string(settings, WIREGUARD, "private-key"),
            listen_port: value::get::<u32>(settings, WIREGUARD, "listen-port")
                .filter(|p| *p > 0)
                .map(|p| p.to_string())
                .unwrap_or_default(),
            fwmark: value::get::<u32>(settings, WIREGUARD, "fwmark")
                .filter(|m| *m > 0)
                .map(|m| m.to_string())
                .unwrap_or_default(),
            peers,
        }
    }

    fn check(&self, base: &Self, problems: &mut Vec<Problem>) {
        let mut problem = |message| problems.push(Problem::new(Page::WireGuard, message));
        if self.private_key != base.private_key && !ip::is_wireguard_key(self.private_key.trim()) {
            problem(fl!("problem-wg-private-key"));
        }
        let port = self.listen_port.trim();
        if !port.is_empty() && port.parse::<u16>().is_err() {
            problem(fl!("problem-port", value = port));
        }
        let mark = self.fwmark.trim();
        if !mark.is_empty() && parse_mark(mark).is_none() {
            problem(fl!("problem-number", value = mark));
        }
        let mut seen = Vec::new();
        for peer in &self.peers {
            let key = peer.public_key.trim();
            if !ip::is_wireguard_key(key) {
                problem(fl!("problem-wg-public-key"));
            } else if seen.contains(&key) {
                problem(fl!("problem-wg-duplicate-peer"));
            }
            seen.push(key);
            let endpoint = peer.endpoint.trim();
            if !endpoint.is_empty() && !ip::is_endpoint(endpoint) {
                problem(fl!("problem-endpoint", value = endpoint));
            }
            for allowed in ip::split_list(&peer.allowed_ips) {
                if !ip::is_allowed_ip(allowed) {
                    problem(fl!("problem-address", value = allowed));
                }
            }
            let keepalive = peer.keepalive.trim();
            if !keepalive.is_empty() && keepalive.parse::<u16>().is_err() {
                problem(fl!("problem-number", value = keepalive));
            }
            let psk = peer.preshared_key.trim();
            if !psk.is_empty() && !ip::is_wireguard_key(psk) {
                problem(fl!("problem-wg-preshared-key"));
            }
        }
    }

    fn write(&self, base: &Self, settings: &mut Settings) {
        if self.private_key != base.private_key {
            value::set_or_remove(settings, WIREGUARD, "private-key", self.private_key.trim());
        }
        match self.listen_port.trim().parse::<u32>() {
            Ok(port) => value::set(settings, WIREGUARD, "listen-port", port),
            Err(_) => value::remove(settings, WIREGUARD, "listen-port"),
        }
        match parse_mark(self.fwmark.trim()) {
            Some(mark) => value::set(settings, WIREGUARD, "fwmark", mark),
            None => value::remove(settings, WIREGUARD, "fwmark"),
        }
        if self.peers == base.peers {
            return;
        }
        let saved = value::dicts(settings, WIREGUARD, "peers");
        let peers: Vec<Dict> = self
            .peers
            .iter()
            .map(|peer| {
                // Start from the saved peer to keep what is not shown
                let mut entry = peer
                    .saved_key
                    .as_ref()
                    .and_then(|key| {
                        saved.iter().find(|p| {
                            value::from_dict::<String>(p, "public-key").as_ref() == Some(key)
                        })
                    })
                    .map(|p| {
                        p.iter()
                            .filter_map(|(k, v)| Some((k.clone(), v.try_clone().ok()?)))
                            .collect::<Dict>()
                    })
                    .unwrap_or_default();
                let mut put = |key: &str, value: Option<zbus::zvariant::OwnedValue>| match value {
                    Some(value) => {
                        entry.insert(key.to_owned(), value);
                    }
                    None => {
                        entry.remove(key);
                    }
                };
                put("public-key", Some(owned(peer.public_key.trim())));
                let endpoint = peer.endpoint.trim();
                put("endpoint", (!endpoint.is_empty()).then(|| owned(endpoint)));
                let allowed: Vec<String> = ip::split_list(&peer.allowed_ips)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                put("allowed-ips", Some(owned(allowed)));
                put(
                    "persistent-keepalive",
                    peer.keepalive.trim().parse::<u32>().ok().map(owned),
                );
                let psk = peer.preshared_key.trim();
                put("preshared-key", (!psk.is_empty()).then(|| owned(psk)));
                entry
            })
            .collect();
        settings
            .entry(WIREGUARD.to_owned())
            .or_default()
            .insert("peers".to_owned(), value::dicts_value(peers));
    }
}

/// A firewall mark, in decimal or `0x` hex
fn parse_mark(text: &str) -> Option<u32> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn mac_ok(text: &str) -> bool {
    text.is_empty() || MAC_POLICIES.contains(&text) || ip::is_mac(text)
}

fn psk_ok(security: &Security, psk: &str) -> bool {
    match security {
        Security::WpaPsk => {
            (8..=63).contains(&psk.len()) && psk.chars().all(|c| (' '..='~').contains(&c))
                || psk.len() == 64 && psk.chars().all(|c| c.is_ascii_hexdigit())
        }
        Security::Sae => !psk.is_empty(),
        _ => true,
    }
}

/// `connection.permissions` for the user alone
pub fn user_permission(user: &str) -> String {
    format!("user:{user}:")
}

impl Form {
    pub fn from_settings(settings: &Settings) -> Self {
        let connection_type = string(settings, "connection", "type");
        let mut kind = Kind::of(&connection_type);
        if let Kind::Vpn(service) = &mut kind {
            *service = string(settings, VPN, "service-type");
        }
        let mut pages = vec![Page::General];
        pages.extend(match kind {
            Kind::Ethernet => Some(Page::Ethernet),
            Kind::Wifi => Some(Page::Wifi),
            Kind::WireGuard => Some(Page::WireGuard),
            Kind::Vpn(_) => Some(Page::Vpn),
            Kind::Mobile(_) => Some(Page::Mobile),
            Kind::Other(_) => None,
        });
        if kind == Kind::Wifi {
            pages.push(Page::Security);
        }
        // Ports of a bridge or bond have no IP settings of their own
        if settings.contains_key("ipv4") || !matches!(kind, Kind::Other(_)) {
            pages.push(Page::Ipv4);
        }
        if settings.contains_key("ipv6") || !matches!(kind, Kind::Other(_)) {
            pages.push(Page::Ipv6);
        }

        let cloned_mac = kind
            .mac_setting()
            .map(|setting| {
                value::get::<String>(settings, setting, "assigned-mac-address")
                    .or_else(|| {
                        value::get::<Vec<u8>>(settings, setting, "cloned-mac-address")
                            .filter(|b| !b.is_empty())
                            .map(|b| ip::mac_from_bytes(&b))
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        let mtu = kind
            .mtu_setting()
            .and_then(|setting| value::get::<u32>(settings, setting, "mtu"))
            .filter(|m| *m > 0)
            .map(|m| m.to_string())
            .unwrap_or_default();
        let psk_flags: u32 = value::get(settings, SECURITY, "psk-flags").unwrap_or(0);
        let mobile_setting = match &kind {
            Kind::Mobile(setting) => setting.as_str(),
            _ => "gsm",
        };
        let mut vpn_data: Vec<(String, String)> =
            value::get::<HashMap<String, String>>(settings, VPN, "data")
                .unwrap_or_default()
                .into_iter()
                .collect();
        vpn_data.sort();

        Self {
            pages,
            name: string(settings, "connection", "id"),
            autoconnect: value::get(settings, "connection", "autoconnect").unwrap_or(true),
            priority: value::get::<i32>(settings, "connection", "autoconnect-priority")
                .unwrap_or(0)
                .to_string(),
            metered: Metered::from_nm(value::get(settings, "connection", "metered").unwrap_or(0)),
            all_users: strings(settings, "connection", "permissions").is_empty(),
            interface: string(settings, "connection", "interface-name"),
            mtu,
            cloned_mac,
            ssid: value::get::<Vec<u8>>(settings, WIRELESS, "ssid")
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default(),
            wifi_mode: value::get::<String>(settings, WIRELESS, "mode")
                .unwrap_or_else(|| "infrastructure".to_owned()),
            band: string(settings, WIRELESS, "band"),
            hidden: value::get(settings, WIRELESS, "hidden").unwrap_or(false),
            security: Security::from_key_mgmt(
                value::get::<String>(settings, SECURITY, "key-mgmt").as_deref(),
            ),
            psk: string(settings, SECURITY, "psk"),
            psk_store: SecretStore::from_flags(psk_flags),
            psk_flags,
            ipv4: IpForm::from_settings(settings, Family::V4),
            ipv6: IpForm::from_settings(settings, Family::V6),
            wireguard: WireGuard::from_settings(settings),
            vpn_data,
            mobile: Mobile {
                apn: string(settings, mobile_setting, "apn"),
                username: string(settings, mobile_setting, "username"),
                password: string(settings, mobile_setting, "password"),
            },
            kind,
        }
    }

    /// What is wrong with the changed parts, by page
    pub fn check(&self, base: &Self) -> Vec<Problem> {
        let mut problems = Vec::new();
        let mut problem = |page, message| problems.push(Problem::new(page, message));
        if self.name.trim().is_empty() {
            problem(Page::General, fl!("problem-name"));
        }
        if self.priority != base.priority
            && self
                .priority
                .trim()
                .parse::<i32>()
                .map_or(true, |p| !(-999..=999).contains(&p))
        {
            problem(Page::General, fl!("problem-priority"));
        }
        let interface = self.interface.trim();
        if interface != base.interface
            && (interface.len() > 15 || interface.contains(['/', ' ', ':']))
        {
            problem(Page::General, fl!("problem-interface", value = interface));
        }
        let device_page = match self.kind {
            Kind::Wifi => Page::Wifi,
            Kind::WireGuard => Page::WireGuard,
            _ => Page::Ethernet,
        };
        let mtu = self.mtu.trim();
        if mtu != base.mtu && !mtu.is_empty() && mtu.parse::<u16>().is_err() {
            problem(device_page, fl!("problem-mtu", value = mtu));
        }
        if self.cloned_mac != base.cloned_mac && !mac_ok(self.cloned_mac.trim()) {
            problem(
                device_page,
                fl!("problem-mac", value = self.cloned_mac.trim()),
            );
        }
        if self.kind == Kind::Wifi {
            if self.ssid != base.ssid && !(1..=32).contains(&self.ssid.len()) {
                problem(Page::Wifi, fl!("problem-ssid"));
            }
            let touched = self.security != base.security
                || self.psk != base.psk
                || self.psk_store != base.psk_store;
            if touched
                && self.security.has_password()
                && self.psk_store != SecretStore::Ask
                && !psk_ok(&self.security, &self.psk)
            {
                problem(
                    Page::Security,
                    match self.security {
                        Security::WpaPsk => fl!("problem-psk"),
                        _ => fl!("problem-password-empty"),
                    },
                );
            }
        }
        if let Kind::Mobile(setting) = &self.kind
            && setting == "gsm"
            && self.mobile.apn != base.mobile.apn
            && self.mobile.apn.len() > 64
        {
            problem(Page::Mobile, fl!("problem-apn"));
        }
        if self.vpn_data != base.vpn_data {
            let mut keys: Vec<&str> = Vec::new();
            for (key, _) in &self.vpn_data {
                let key = key.trim();
                if key.is_empty() {
                    problem(Page::Vpn, fl!("problem-vpn-key-empty"));
                } else if keys.contains(&key) {
                    problem(Page::Vpn, fl!("problem-vpn-key-twice", value = key));
                }
                keys.push(key);
            }
        }
        if self.ipv4 != base.ipv4 {
            self.ipv4.check(&mut problems);
        }
        if self.ipv6 != base.ipv6 {
            self.ipv6.check(&mut problems);
        }
        if self.kind == Kind::WireGuard && self.wireguard != base.wireguard {
            self.wireguard.check(&base.wireguard, &mut problems);
        }
        problems
    }

    /// The settings to save, or what is wrong. `original` is what was
    /// loaded, secrets included; `user` is who "only me" means.
    pub fn apply(&self, original: &Settings, user: &str) -> Result<Settings, Vec<Problem>> {
        let base = Self::from_settings(original);
        let problems = self.check(&base);
        if !problems.is_empty() {
            return Err(problems);
        }
        let mut settings: Settings = original
            .iter()
            .map(|(setting, dict)| {
                let dict = dict
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.try_clone().ok()?)))
                    .collect();
                (setting.clone(), dict)
            })
            .collect();
        let s = &mut settings;

        if self.name != base.name {
            value::set(s, "connection", "id", self.name.trim());
        }
        if self.autoconnect != base.autoconnect {
            value::set(s, "connection", "autoconnect", self.autoconnect);
        }
        if self.priority != base.priority {
            let priority: i32 = self.priority.trim().parse().unwrap_or(0);
            value::set(s, "connection", "autoconnect-priority", priority);
        }
        if self.metered != base.metered {
            value::set(s, "connection", "metered", self.metered.to_nm());
        }
        if self.all_users != base.all_users {
            let permissions: Vec<String> = if self.all_users {
                Vec::new()
            } else {
                vec![user_permission(user)]
            };
            value::set(s, "connection", "permissions", permissions);
        }
        if self.interface != base.interface {
            value::set_or_remove(s, "connection", "interface-name", self.interface.trim());
        }
        if self.mtu != base.mtu
            && let Some(setting) = self.kind.mtu_setting()
        {
            match self.mtu.trim().parse::<u32>() {
                Ok(mtu) => value::set(s, setting, "mtu", mtu),
                Err(_) => value::remove(s, setting, "mtu"),
            }
        }
        if self.cloned_mac != base.cloned_mac
            && let Some(setting) = self.kind.mac_setting()
        {
            value::set_or_remove(s, setting, "assigned-mac-address", self.cloned_mac.trim());
            value::remove(s, setting, "cloned-mac-address");
        }

        if self.kind == Kind::Wifi {
            self.write_wifi(&base, s);
        }
        if self.ipv4 != base.ipv4 {
            self.ipv4.write(s);
        }
        if self.ipv6 != base.ipv6 {
            self.ipv6.write(s);
        }
        if self.kind == Kind::WireGuard && self.wireguard != base.wireguard {
            self.wireguard.write(&base.wireguard, s);
        }
        if self.vpn_data != base.vpn_data {
            let data: HashMap<String, String> = self
                .vpn_data
                .iter()
                .map(|(k, v)| (k.trim().to_owned(), v.clone()))
                .collect();
            value::set(s, VPN, "data", data);
        }
        if let Kind::Mobile(setting) = &self.kind {
            let pairs = [
                ("apn", &self.mobile.apn, &base.mobile.apn),
                ("username", &self.mobile.username, &base.mobile.username),
                ("password", &self.mobile.password, &base.mobile.password),
            ];
            for (key, new, old) in pairs {
                if new != old {
                    value::set_or_remove(s, setting, key, new.trim());
                }
            }
        }
        Ok(settings)
    }

    fn write_wifi(&self, base: &Self, s: &mut Settings) {
        if self.ssid != base.ssid {
            value::set(s, WIRELESS, "ssid", self.ssid.as_bytes().to_vec());
        }
        if self.wifi_mode != base.wifi_mode {
            value::set(s, WIRELESS, "mode", self.wifi_mode.as_str());
        }
        if self.band != base.band {
            value::set_or_remove(s, WIRELESS, "band", &self.band);
        }
        if self.hidden != base.hidden {
            value::set(s, WIRELESS, "hidden", self.hidden);
        }
        if self.security != base.security {
            match self.security.key_mgmt() {
                None => {
                    s.remove(SECURITY);
                    s.remove(IEEE_8021X);
                    value::remove(s, WIRELESS, "security");
                }
                Some(key_mgmt) => {
                    // A fresh setting: what suited the old security does not
                    // suit the new
                    let mut dict = Dict::new();
                    dict.insert("key-mgmt".to_owned(), owned(key_mgmt));
                    s.insert(SECURITY.to_owned(), dict);
                    s.remove(IEEE_8021X);
                    value::set(s, WIRELESS, "security", SECURITY);
                }
            }
        }
        let touched = self.security != base.security
            || self.psk != base.psk
            || self.psk_store != base.psk_store;
        if touched && self.security.has_password() {
            value::set(
                s,
                SECURITY,
                "psk-flags",
                self.psk_store.to_flags(self.psk_flags),
            );
            if self.psk_store == SecretStore::Ask {
                value::remove(s, SECURITY, "psk");
            } else {
                value::set(s, SECURITY, "psk", self.psk.as_str());
            }
        }
    }

    /// Whether anything differs from what was loaded
    pub fn is_changed(&self, base: &Self) -> bool {
        self != base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict(entries: &[(&str, zbus::zvariant::OwnedValue)]) -> Dict {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.try_clone().unwrap()))
            .collect()
    }

    fn base_settings(connection_type: &str) -> Settings {
        let mut s = Settings::new();
        value::set(&mut s, "connection", "id", "Test");
        value::set(
            &mut s,
            "connection",
            "uuid",
            "00000000-0000-0000-0000-000000000001",
        );
        value::set(&mut s, "connection", "type", connection_type);
        value::set(&mut s, "connection", "permissions", Vec::<String>::new());
        value::set(&mut s, "connection", "timestamp", 1_700_000_000u64);
        value::set(&mut s, "ipv4", "method", "auto");
        value::set(&mut s, "ipv6", "method", "auto");
        value::set(&mut s, "ipv6", "addr-gen-mode", 1i32);
        s
    }

    fn wifi_settings() -> Settings {
        let mut s = base_settings(WIRELESS);
        value::set(&mut s, WIRELESS, "ssid", b"Home".to_vec());
        value::set(&mut s, WIRELESS, "mode", "infrastructure");
        value::set(
            &mut s,
            WIRELESS,
            "seen-bssids",
            vec!["AA:BB:CC:DD:EE:FF".to_owned()],
        );
        value::set(&mut s, SECURITY, "key-mgmt", "wpa-psk");
        value::set(&mut s, SECURITY, "auth-alg", "open");
        value::set(&mut s, SECURITY, "psk", "correct horse");
        // Legacy keys NetworkManager sends alongside the new ones
        let legacy: Vec<Vec<u32>> = vec![vec![ip::ip4_to_u32("10.0.0.2".parse().unwrap()), 24, 0]];
        value::set(&mut s, "ipv4", "addresses", legacy);
        s
    }

    fn same(a: &Settings, b: &Settings) -> bool {
        a.len() == b.len()
            && a.iter().all(|(setting, dict)| {
                b.get(setting).is_some_and(|other| {
                    dict.len() == other.len()
                        && dict
                            .iter()
                            .all(|(k, v)| other.get(k).is_some_and(|o| o == v))
                })
            })
    }

    #[test]
    fn unchanged_forms_save_the_same_settings() {
        for settings in [
            wifi_settings(),
            base_settings(ETHERNET),
            base_settings("bridge"),
        ] {
            let form = Form::from_settings(&settings);
            let saved = form.apply(&settings, "me").unwrap();
            assert!(same(&saved, &settings), "{saved:?}");
        }
    }

    #[test]
    fn pages_follow_the_kind() {
        let pages = |s: &Settings| Form::from_settings(s).pages;
        assert_eq!(
            pages(&wifi_settings()),
            [
                Page::General,
                Page::Wifi,
                Page::Security,
                Page::Ipv4,
                Page::Ipv6
            ]
        );
        assert_eq!(
            pages(&base_settings(ETHERNET)),
            [Page::General, Page::Ethernet, Page::Ipv4, Page::Ipv6]
        );
        let mut port = base_settings("bond");
        port.remove("ipv4");
        port.remove("ipv6");
        assert_eq!(pages(&port), [Page::General]);
        let mut vpn = base_settings(VPN);
        value::set(
            &mut vpn,
            VPN,
            "service-type",
            "org.freedesktop.NetworkManager.openvpn",
        );
        let form = Form::from_settings(&vpn);
        assert_eq!(
            form.kind,
            Kind::Vpn("org.freedesktop.NetworkManager.openvpn".into())
        );
        assert!(form.pages.contains(&Page::Vpn));
    }

    #[test]
    fn general_changes_are_written() {
        let settings = base_settings(ETHERNET);
        let mut form = Form::from_settings(&settings);
        form.name = " Dock ".into();
        form.autoconnect = false;
        form.priority = "10".into();
        form.metered = Metered::Yes;
        form.all_users = false;
        form.interface = "enp5s0".into();
        let s = form.apply(&settings, "allen").unwrap();
        assert_eq!(
            value::get::<String>(&s, "connection", "id").as_deref(),
            Some("Dock")
        );
        assert_eq!(
            value::get::<bool>(&s, "connection", "autoconnect"),
            Some(false)
        );
        assert_eq!(
            value::get::<i32>(&s, "connection", "autoconnect-priority"),
            Some(10)
        );
        assert_eq!(value::get::<i32>(&s, "connection", "metered"), Some(1));
        assert_eq!(
            value::get::<Vec<String>>(&s, "connection", "permissions").unwrap(),
            ["user:allen:"]
        );
        assert_eq!(
            value::get::<String>(&s, "connection", "interface-name").as_deref(),
            Some("enp5s0")
        );
        // Untouched keys stay
        assert_eq!(
            value::get::<u64>(&s, "connection", "timestamp"),
            Some(1_700_000_000)
        );
        assert_eq!(value::get::<i32>(&s, "ipv6", "addr-gen-mode"), Some(1));
    }

    #[test]
    fn guessed_metered_values_survive_unless_changed() {
        let mut settings = base_settings(ETHERNET);
        value::set(&mut settings, "connection", "metered", 3i32);
        let mut form = Form::from_settings(&settings);
        assert_eq!(form.metered, Metered::Auto);
        form.name = "Renamed".into();
        let s = form.apply(&settings, "me").unwrap();
        assert_eq!(value::get::<i32>(&s, "connection", "metered"), Some(3));
    }

    #[test]
    fn general_problems() {
        let settings = base_settings(ETHERNET);
        let mut form = Form::from_settings(&settings);
        form.name = "  ".into();
        form.priority = "5000".into();
        form.interface = "way-too-long-interface".into();
        let problems = form.apply(&settings, "me").unwrap_err();
        assert_eq!(problems.len(), 3);
        assert!(problems.iter().all(|p| p.page == Page::General));
    }

    #[test]
    fn manual_ipv4_replaces_legacy_addresses() {
        let settings = wifi_settings();
        let mut form = Form::from_settings(&settings);
        form.ipv4.method = "manual".into();
        form.ipv4.addresses = vec!["192.168.1.50/24".into(), "10.1.1.1".into()];
        form.ipv4.gateway = "192.168.1.1".into();
        form.ipv4.dns = "1.1.1.1, 9.9.9.9#dns.quad9.net".into();
        form.ipv4.search = "lan home.arpa".into();
        form.ipv4.route_metric = "50".into();
        form.ipv4.routes = vec![Route {
            dest: "10.20.0.0/16".into(),
            next_hop: "192.168.1.254".into(),
            metric: "5".into(),
        }];
        let s = form.apply(&settings, "me").unwrap();
        assert!(!s["ipv4"].contains_key("addresses"));
        let addresses = value::dicts(&s, "ipv4", "address-data");
        assert_eq!(addresses.len(), 2);
        assert_eq!(value::from_dict::<u32>(&addresses[1], "prefix"), Some(24));
        assert_eq!(
            value::get::<Vec<String>>(&s, "ipv4", "dns-data").unwrap(),
            ["1.1.1.1", "9.9.9.9#dns.quad9.net"]
        );
        // The old form holds the addresses, without the TLS name
        assert_eq!(value::get::<Vec<u32>>(&s, "ipv4", "dns").unwrap().len(), 2);
        assert_eq!(
            value::get::<Vec<String>>(&s, "ipv4", "dns-search").unwrap(),
            ["lan", "home.arpa"]
        );
        assert_eq!(value::get::<i64>(&s, "ipv4", "route-metric"), Some(50));
        let routes = value::dicts(&s, "ipv4", "route-data");
        assert_eq!(
            value::from_dict::<String>(&routes[0], "next-hop").as_deref(),
            Some("192.168.1.254")
        );
        assert_eq!(value::from_dict::<u32>(&routes[0], "metric"), Some(5));

        // And it reads back as typed
        let again = Form::from_settings(&s);
        assert_eq!(again.ipv4.addresses, ["192.168.1.50/24", "10.1.1.1/24"]);
        assert_eq!(again.ipv4.dns, "1.1.1.1, 9.9.9.9#dns.quad9.net");
        assert_eq!(again.ipv4.gateway, "192.168.1.1");
    }

    #[test]
    fn ipv6_dns_and_privacy() {
        let settings = base_settings(ETHERNET);
        let mut form = Form::from_settings(&settings);
        form.ipv6.dns = "2606:4700:4700::1111".into();
        form.ipv6.privacy = 2;
        let s = form.apply(&settings, "me").unwrap();
        let legacy = value::get::<Vec<Vec<u8>>>(&s, "ipv6", "dns").unwrap();
        assert_eq!(legacy[0].len(), 16);
        assert_eq!(value::get::<i32>(&s, "ipv6", "ip6-privacy"), Some(2));
        assert_eq!(Form::from_settings(&s).ipv6.dns, "2606:4700:4700::1111");
    }

    #[test]
    fn legacy_dns_is_read_when_there_is_no_dns_data() {
        let mut settings = base_settings(ETHERNET);
        value::set(
            &mut settings,
            "ipv4",
            "dns",
            vec![ip::ip4_to_u32("8.8.8.8".parse().unwrap())],
        );
        assert_eq!(Form::from_settings(&settings).ipv4.dns, "8.8.8.8");
    }

    #[test]
    fn ip_problems() {
        let settings = base_settings(ETHERNET);
        let mut form = Form::from_settings(&settings);
        form.ipv4.method = "manual".into();
        let problems = form.apply(&settings, "me").unwrap_err();
        assert_eq!(
            problems,
            [Problem::new(
                Page::Ipv4,
                fl!("problem-manual-needs-address")
            )]
        );

        form.ipv4.addresses = vec!["10.0.0.300/24".into()];
        form.ipv4.dns = "dns.example".into();
        form.ipv4.route_metric = "-5".into();
        form.ipv4.routes = vec![Route {
            dest: "10.0.0.0/99".into(),
            ..Route::default()
        }];
        form.ipv6.method = "disabled".into();
        form.ipv6.addresses = vec!["fd00::1/64".into()];
        let problems = form.apply(&settings, "me").unwrap_err();
        assert_eq!(problems.iter().filter(|p| p.page == Page::Ipv4).count(), 4);
        assert_eq!(problems.iter().filter(|p| p.page == Page::Ipv6).count(), 1);
    }

    #[test]
    fn a_gateway_needs_an_address() {
        let settings = base_settings(ETHERNET);
        let mut form = Form::from_settings(&settings);
        form.ipv4.gateway = "10.0.0.1".into();
        let problems = form.apply(&settings, "me").unwrap_err();
        assert_eq!(problems[0].message, fl!("problem-gateway-needs-address"));
    }

    #[test]
    fn a_gateway_is_not_kept_on_a_network_only_connection() {
        let settings = base_settings(ETHERNET);
        let mut form = Form::from_settings(&settings);
        form.ipv4.method = "manual".into();
        form.ipv4.addresses = vec!["10.0.0.2/24".into()];
        form.ipv4.gateway = "10.0.0.1".into();
        form.ipv4.never_default = true;
        let problems = form.apply(&settings, "me").unwrap_err();
        assert_eq!(problems[0].message, fl!("problem-gateway-never-default"));
        form.ipv4.gateway.clear();
        assert!(form.apply(&settings, "me").is_ok());
    }

    #[test]
    fn host_routes_need_no_prefix() {
        assert_eq!(route_dest("10.0.0.5", Family::V4).unwrap().1, 32);
        assert_eq!(route_dest("fd00::5", Family::V6).unwrap().1, 128);
        assert!(route_dest("10.0.0.5/40", Family::V4).is_none());
    }

    #[test]
    fn device_settings() {
        let mut settings = base_settings(ETHERNET);
        value::set(
            &mut settings,
            ETHERNET,
            "cloned-mac-address",
            vec![0u8, 1, 2, 3, 4, 5],
        );
        let mut form = Form::from_settings(&settings);
        assert_eq!(form.cloned_mac, "00:01:02:03:04:05");
        form.cloned_mac = "random".into();
        form.mtu = "9000".into();
        let s = form.apply(&settings, "me").unwrap();
        assert!(!s[ETHERNET].contains_key("cloned-mac-address"));
        assert_eq!(
            value::get::<String>(&s, ETHERNET, "assigned-mac-address").as_deref(),
            Some("random")
        );
        assert_eq!(value::get::<u32>(&s, ETHERNET, "mtu"), Some(9000));

        form.cloned_mac = "nonsense".into();
        form.mtu = "70000".into();
        assert_eq!(form.apply(&settings, "me").unwrap_err().len(), 2);
    }

    #[test]
    fn wifi_settings_round_trip() {
        let settings = wifi_settings();
        let mut form = Form::from_settings(&settings);
        assert_eq!(form.ssid, "Home");
        assert_eq!(form.security, Security::WpaPsk);
        assert_eq!(form.psk, "correct horse");
        form.ssid = "Cabin".into();
        form.band = "a".into();
        form.hidden = true;
        let s = form.apply(&settings, "me").unwrap();
        assert_eq!(
            value::get::<Vec<u8>>(&s, WIRELESS, "ssid").unwrap(),
            b"Cabin"
        );
        assert_eq!(
            value::get::<String>(&s, WIRELESS, "band").as_deref(),
            Some("a")
        );
        assert_eq!(value::get::<bool>(&s, WIRELESS, "hidden"), Some(true));
        // The password is untouched, so its setting is too
        assert_eq!(
            value::get::<String>(&s, SECURITY, "auth-alg").as_deref(),
            Some("open")
        );
        assert!(!s[SECURITY].contains_key("psk-flags"));
    }

    #[test]
    fn wifi_password_rules() {
        let settings = wifi_settings();
        let mut form = Form::from_settings(&settings);
        form.psk = "short".into();
        assert_eq!(
            form.apply(&settings, "me").unwrap_err()[0].page,
            Page::Security
        );
        form.psk = "g".repeat(64);
        assert!(
            form.apply(&settings, "me").is_err(),
            "64 characters must be hex"
        );
        form.psk = "ab".repeat(32);
        assert!(form.apply(&settings, "me").is_ok());
        form.security = Security::Sae;
        form.psk = "x".into();
        assert!(form.apply(&settings, "me").is_ok());
        form.psk.clear();
        assert!(form.apply(&settings, "me").is_err());
    }

    #[test]
    fn password_storage() {
        let settings = wifi_settings();
        let mut form = Form::from_settings(&settings);
        form.psk_store = SecretStore::ThisUser;
        let s = form.apply(&settings, "me").unwrap();
        assert_eq!(value::get::<u32>(&s, SECURITY, "psk-flags"), Some(1));
        assert_eq!(
            value::get::<String>(&s, SECURITY, "psk").as_deref(),
            Some("correct horse")
        );

        form.psk_store = SecretStore::Ask;
        form.psk.clear();
        let s = form.apply(&settings, "me").unwrap();
        assert_eq!(value::get::<u32>(&s, SECURITY, "psk-flags"), Some(2));
        assert!(!s[SECURITY].contains_key("psk"));
    }

    #[test]
    fn secret_flags_keep_other_bits() {
        assert_eq!(SecretStore::ThisUser.to_flags(0x4), 0x5);
        assert_eq!(SecretStore::AllUsers.to_flags(0x7), 0x4);
        assert_eq!(SecretStore::from_flags(0x3), SecretStore::Ask);
    }

    #[test]
    fn changing_security_starts_a_fresh_setting() {
        let settings = wifi_settings();
        let mut form = Form::from_settings(&settings);
        form.security = Security::Open;
        let s = form.apply(&settings, "me").unwrap();
        assert!(!s.contains_key(SECURITY));

        form.security = Security::Sae;
        form.psk = "new pass".into();
        let s = form.apply(&settings, "me").unwrap();
        assert_eq!(
            value::get::<String>(&s, SECURITY, "key-mgmt").as_deref(),
            Some("sae")
        );
        assert!(!s[SECURITY].contains_key("auth-alg"));
        assert_eq!(
            value::get::<String>(&s, WIRELESS, "security").as_deref(),
            Some(SECURITY)
        );

        form.security = Security::Owe;
        let s = form.apply(&settings, "me").unwrap();
        assert!(!s[SECURITY].contains_key("psk"));
    }

    #[test]
    fn enterprise_wifi_is_kept_as_is() {
        let mut settings = wifi_settings();
        value::set(&mut settings, SECURITY, "key-mgmt", "wpa-eap");
        value::set(&mut settings, IEEE_8021X, "eap", vec!["peap".to_owned()]);
        let mut form = Form::from_settings(&settings);
        assert_eq!(form.security, Security::Other("wpa-eap".into()));
        assert!(!form.security.has_password());
        form.name = "Work".into();
        let s = form.apply(&settings, "me").unwrap();
        assert!(s.contains_key(IEEE_8021X));
        assert_eq!(
            value::get::<String>(&s, SECURITY, "key-mgmt").as_deref(),
            Some("wpa-eap")
        );
    }

    const KEY_A: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const KEY_B: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn wireguard_settings() -> Settings {
        let mut s = base_settings(WIREGUARD);
        value::set(&mut s, WIREGUARD, "private-key", KEY_A);
        value::set(&mut s, WIREGUARD, "listen-port", 51820u32);
        let peer = dict(&[
            ("public-key", owned(KEY_B)),
            ("endpoint", owned("vpn.example.com:51820")),
            (
                "allowed-ips",
                owned(vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()]),
            ),
            ("persistent-keepalive", owned(25u32)),
            ("preshared-key-flags", owned(0u32)),
        ]);
        s.get_mut(WIREGUARD)
            .unwrap()
            .insert("peers".into(), value::dicts_value(vec![peer]));
        s
    }

    #[test]
    fn wireguard_round_trip() {
        let settings = wireguard_settings();
        let form = Form::from_settings(&settings);
        assert_eq!(form.wireguard.private_key, KEY_A);
        assert_eq!(form.wireguard.listen_port, "51820");
        assert_eq!(form.wireguard.peers[0].allowed_ips, "0.0.0.0/0, ::/0");
        assert_eq!(form.wireguard.peers[0].keepalive, "25");
        assert!(same(&form.apply(&settings, "me").unwrap(), &settings));
    }

    #[test]
    fn wireguard_peers_keep_what_is_not_shown() {
        let settings = wireguard_settings();
        let mut form = Form::from_settings(&settings);
        form.wireguard.peers[0].endpoint = "203.0.113.9:443".into();
        form.wireguard.peers[0].keepalive.clear();
        form.wireguard.peers.push(Peer {
            public_key: KEY_A.into(),
            allowed_ips: "10.8.0.0/24".into(),
            ..Peer::default()
        });
        let s = form.apply(&settings, "me").unwrap();
        let peers = value::dicts(&s, WIREGUARD, "peers");
        assert_eq!(peers.len(), 2);
        assert_eq!(
            value::from_dict::<String>(&peers[0], "endpoint").as_deref(),
            Some("203.0.113.9:443")
        );
        assert!(!peers[0].contains_key("persistent-keepalive"));
        assert_eq!(
            value::from_dict::<u32>(&peers[0], "preshared-key-flags"),
            Some(0)
        );
        assert!(!peers[1].contains_key("endpoint"));
        assert_eq!(
            value::from_dict::<Vec<String>>(&peers[1], "allowed-ips").unwrap(),
            ["10.8.0.0/24"]
        );
    }

    #[test]
    fn wireguard_problems() {
        let settings = wireguard_settings();
        let mut form = Form::from_settings(&settings);
        form.wireguard.private_key = "nope".into();
        form.wireguard.listen_port = "99999".into();
        form.wireguard.fwmark = "0xZZ".into();
        form.wireguard.peers[0].endpoint = "no-port".into();
        form.wireguard.peers[0].allowed_ips = "10.0.0.0/33".into();
        form.wireguard.peers.push(Peer {
            public_key: KEY_B.into(),
            ..Peer::default()
        });
        let problems = form.apply(&settings, "me").unwrap_err();
        assert_eq!(problems.len(), 6, "{problems:?}");
        assert!(problems.iter().all(|p| p.page == Page::WireGuard));
        assert_eq!(parse_mark("0x1F"), Some(31));
    }

    #[test]
    fn vpn_plugin_settings() {
        let mut settings = base_settings(VPN);
        value::set(
            &mut settings,
            VPN,
            "service-type",
            "org.freedesktop.NetworkManager.openvpn",
        );
        let data: HashMap<String, String> = [("remote".to_owned(), "vpn.example.com".to_owned())]
            .into_iter()
            .collect();
        value::set(&mut settings, VPN, "data", data);
        let secrets: HashMap<String, String> = [("password".to_owned(), "hunter2".to_owned())]
            .into_iter()
            .collect();
        value::set(&mut settings, VPN, "secrets", secrets.clone());

        let mut form = Form::from_settings(&settings);
        assert_eq!(
            form.vpn_data,
            [("remote".to_owned(), "vpn.example.com".to_owned())]
        );
        form.vpn_data.push(("port".into(), "1194".into()));
        let s = form.apply(&settings, "me").unwrap();
        let data = value::get::<HashMap<String, String>>(&s, VPN, "data").unwrap();
        assert_eq!(data["port"], "1194");
        // Secrets go back as they came
        assert_eq!(
            value::get::<HashMap<String, String>>(&s, VPN, "secrets").unwrap(),
            secrets
        );

        form.vpn_data.push(("port".into(), "443".into()));
        form.vpn_data.push((" ".into(), "x".into()));
        assert_eq!(form.apply(&settings, "me").unwrap_err().len(), 2);
    }

    #[test]
    fn mobile_settings() {
        let mut settings = base_settings("gsm");
        value::set(&mut settings, "gsm", "apn", "internet");
        let mut form = Form::from_settings(&settings);
        assert_eq!(form.kind, Kind::Mobile("gsm".into()));
        assert_eq!(form.mobile.apn, "internet");
        form.mobile.username = "user".into();
        form.mobile.apn.clear();
        let s = form.apply(&settings, "me").unwrap();
        assert!(!s["gsm"].contains_key("apn"));
        assert_eq!(
            value::get::<String>(&s, "gsm", "username").as_deref(),
            Some("user")
        );
        form.mobile.apn = "x".repeat(65);
        assert!(form.apply(&settings, "me").is_err());
    }

    #[test]
    fn untouched_bad_values_do_not_block_saving() {
        // What NetworkManager already accepted is not second-guessed
        let mut settings = wifi_settings();
        value::set(&mut settings, SECURITY, "psk", "short");
        value::set(&mut settings, "connection", "autoconnect-priority", 5000i32);
        let mut form = Form::from_settings(&settings);
        form.hidden = true;
        assert!(form.apply(&settings, "me").is_ok());
    }
}
