// SPDX-License-Identifier: GPL-3.0-or-later

//! Edits made in the window, applied to the form.

use crate::{
    form::{
        BANDS, Form, IPV4_METHODS, IPV6_METHODS, IpForm, Metered, PRIVACY, Peer, Route,
        SecretStore, Security, WIFI_MODES,
    },
    ip::Family,
};

#[derive(Debug, Clone)]
pub enum IpChange {
    Method(usize),
    Address(usize, String),
    AddAddress,
    RemoveAddress(usize),
    Gateway(String),
    Dns(String),
    Search(String),
    IgnoreAutoDns(bool),
    NeverDefault(bool),
    MayFail(bool),
    RouteMetric(String),
    RouteDest(usize, String),
    RouteHop(usize, String),
    RouteMetricOf(usize, String),
    AddRoute,
    RemoveRoute(usize),
    Privacy(usize),
}

#[derive(Debug, Clone)]
pub enum WgChange {
    PrivateKey(String),
    ListenPort(String),
    Fwmark(String),
    PeerKey(usize, String),
    PeerEndpoint(usize, String),
    PeerAllowed(usize, String),
    PeerKeepalive(usize, String),
    PeerPsk(usize, String),
    AddPeer,
    RemovePeer(usize),
}

#[derive(Debug, Clone)]
pub enum Change {
    Name(String),
    Autoconnect(bool),
    Priority(String),
    Metered(usize),
    AllUsers(bool),
    Interface(String),
    Mtu(String),
    ClonedMac(String),
    Ssid(String),
    WifiMode(usize),
    Band(usize),
    Hidden(bool),
    Security(usize),
    Psk(String),
    PskStore(usize),
    Ip(Family, IpChange),
    Wg(WgChange),
    VpnKey(usize, String),
    VpnValue(usize, String),
    AddVpn,
    RemoveVpn(usize),
    Apn(String),
    Username(String),
    MobilePassword(String),
}

/// The values a choice offers: the known ones, and the saved one if it is
/// something else, so it can be kept
pub fn options(known: &[&str], saved: &str) -> Vec<String> {
    let mut options: Vec<String> = known.iter().map(|s| (*s).to_owned()).collect();
    if !known.contains(&saved) {
        options.push(saved.to_owned());
    }
    options
}

pub fn position(options: &[String], value: &str) -> Option<usize> {
    options.iter().position(|o| o == value)
}

/// The security choices: the four the editor sets, and the saved one if it
/// is another (WEP, Enterprise), kept as it is
pub fn security_options(base: &Form) -> Vec<Security> {
    let mut options = Security::CHOICES.to_vec();
    if let Security::Other(_) = base.security {
        options.push(base.security.clone());
    }
    options
}

fn methods(family: Family) -> &'static [&'static str] {
    match family {
        Family::V4 => IPV4_METHODS,
        Family::V6 => IPV6_METHODS,
    }
}

pub fn method_options(base: &IpForm) -> Vec<String> {
    options(methods(base.family), &base.method)
}

fn at<T>(list: &mut [T], index: usize) -> Option<&mut T> {
    list.get_mut(index)
}

fn ip_change(ip: &mut IpForm, base: &IpForm, change: IpChange) {
    match change {
        IpChange::Method(i) => {
            if let Some(method) = method_options(base).get(i) {
                ip.method = method.clone();
            }
        }
        IpChange::Address(i, text) => {
            if let Some(address) = at(&mut ip.addresses, i) {
                *address = text;
            }
        }
        IpChange::AddAddress => ip.addresses.push(String::new()),
        IpChange::RemoveAddress(i) => {
            if i < ip.addresses.len() {
                ip.addresses.remove(i);
            }
        }
        IpChange::Gateway(text) => ip.gateway = text,
        IpChange::Dns(text) => ip.dns = text,
        IpChange::Search(text) => ip.search = text,
        IpChange::IgnoreAutoDns(on) => ip.ignore_auto_dns = on,
        IpChange::NeverDefault(on) => ip.never_default = on,
        IpChange::MayFail(on) => ip.may_fail = on,
        IpChange::RouteMetric(text) => ip.route_metric = text,
        IpChange::RouteDest(i, text) => {
            if let Some(route) = at(&mut ip.routes, i) {
                route.dest = text;
            }
        }
        IpChange::RouteHop(i, text) => {
            if let Some(route) = at(&mut ip.routes, i) {
                route.next_hop = text;
            }
        }
        IpChange::RouteMetricOf(i, text) => {
            if let Some(route) = at(&mut ip.routes, i) {
                route.metric = text;
            }
        }
        IpChange::AddRoute => ip.routes.push(Route::default()),
        IpChange::RemoveRoute(i) => {
            if i < ip.routes.len() {
                ip.routes.remove(i);
            }
        }
        IpChange::Privacy(i) => {
            if let Some(privacy) = PRIVACY.get(i) {
                ip.privacy = *privacy;
            }
        }
    }
}

fn wg_change(form: &mut Form, change: WgChange) {
    let wg = &mut form.wireguard;
    match change {
        WgChange::PrivateKey(text) => wg.private_key = text,
        WgChange::ListenPort(text) => wg.listen_port = text,
        WgChange::Fwmark(text) => wg.fwmark = text,
        WgChange::PeerKey(i, text) => {
            if let Some(peer) = at(&mut wg.peers, i) {
                peer.public_key = text;
            }
        }
        WgChange::PeerEndpoint(i, text) => {
            if let Some(peer) = at(&mut wg.peers, i) {
                peer.endpoint = text;
            }
        }
        WgChange::PeerAllowed(i, text) => {
            if let Some(peer) = at(&mut wg.peers, i) {
                peer.allowed_ips = text;
            }
        }
        WgChange::PeerKeepalive(i, text) => {
            if let Some(peer) = at(&mut wg.peers, i) {
                peer.keepalive = text;
            }
        }
        WgChange::PeerPsk(i, text) => {
            if let Some(peer) = at(&mut wg.peers, i) {
                peer.preshared_key = text;
            }
        }
        WgChange::AddPeer => wg.peers.push(Peer::default()),
        WgChange::RemovePeer(i) => {
            if i < wg.peers.len() {
                wg.peers.remove(i);
            }
        }
    }
}

/// Applies an edit. `base` is the form as loaded, for choices that offer
/// the saved value.
pub fn apply(form: &mut Form, base: &Form, change: Change) {
    match change {
        Change::Name(text) => form.name = text,
        Change::Autoconnect(on) => form.autoconnect = on,
        Change::Priority(text) => form.priority = text,
        Change::Metered(i) => {
            if let Some(metered) = Metered::ALL.get(i) {
                form.metered = *metered;
            }
        }
        Change::AllUsers(on) => form.all_users = on,
        Change::Interface(text) => form.interface = text,
        Change::Mtu(text) => form.mtu = text,
        Change::ClonedMac(text) => form.cloned_mac = text,
        Change::Ssid(text) => form.ssid = text,
        Change::WifiMode(i) => {
            if let Some(mode) = options(WIFI_MODES, &base.wifi_mode).get(i) {
                form.wifi_mode = mode.clone();
            }
        }
        Change::Band(i) => {
            if let Some(band) = options(BANDS, &base.band).get(i) {
                form.band = band.clone();
            }
        }
        Change::Hidden(on) => form.hidden = on,
        Change::Security(i) => {
            if let Some(security) = security_options(base).get(i) {
                form.security = security.clone();
            }
        }
        Change::Psk(text) => form.psk = text,
        Change::PskStore(i) => {
            if let Some(store) = SecretStore::ALL.get(i) {
                form.psk_store = *store;
            }
        }
        Change::Ip(Family::V4, change) => ip_change(&mut form.ipv4, &base.ipv4, change),
        Change::Ip(Family::V6, change) => ip_change(&mut form.ipv6, &base.ipv6, change),
        Change::Wg(change) => wg_change(form, change),
        Change::VpnKey(i, text) => {
            if let Some(entry) = at(&mut form.vpn_data, i) {
                entry.0 = text;
            }
        }
        Change::VpnValue(i, text) => {
            if let Some(entry) = at(&mut form.vpn_data, i) {
                entry.1 = text;
            }
        }
        Change::AddVpn => form.vpn_data.push((String::new(), String::new())),
        Change::RemoveVpn(i) => {
            if i < form.vpn_data.len() {
                form.vpn_data.remove(i);
            }
        }
        Change::Apn(text) => form.mobile.apn = text,
        Change::Username(text) => form.mobile.username = text,
        Change::MobilePassword(text) => form.mobile.password = text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::{self, Settings};

    fn form(connection_type: &str) -> Form {
        let mut s = Settings::new();
        value::set(&mut s, "connection", "type", connection_type);
        value::set(&mut s, "connection", "id", "T");
        Form::from_settings(&s)
    }

    #[test]
    fn choices_keep_an_unknown_saved_value() {
        assert_eq!(options(&["a", "b"], "b"), ["a", "b"]);
        assert_eq!(options(&["a", "b"], "mesh"), ["a", "b", "mesh"]);
        assert_eq!(position(&options(&["a"], "a"), "a"), Some(0));
    }

    #[test]
    fn edits_apply_to_the_form() {
        let base = form("802-11-wireless");
        let mut f = base.clone();
        apply(&mut f, &base, Change::Name("New".into()));
        apply(&mut f, &base, Change::Metered(1));
        apply(&mut f, &base, Change::WifiMode(1));
        apply(&mut f, &base, Change::Band(2));
        apply(&mut f, &base, Change::Security(2));
        apply(&mut f, &base, Change::PskStore(2));
        assert_eq!(f.name, "New");
        assert_eq!(f.metered, Metered::Yes);
        assert_eq!(f.wifi_mode, "ap");
        assert_eq!(f.band, "bg");
        assert_eq!(f.security, Security::Sae);
        assert_eq!(f.psk_store, SecretStore::Ask);
        assert!(f.is_changed(&base));
    }

    #[test]
    fn out_of_range_edits_do_nothing() {
        let base = form("802-3-ethernet");
        let mut f = base.clone();
        apply(&mut f, &base, Change::Metered(9));
        apply(&mut f, &base, Change::Security(9));
        apply(
            &mut f,
            &base,
            Change::Ip(Family::V4, IpChange::Address(3, "x".into())),
        );
        apply(
            &mut f,
            &base,
            Change::Ip(Family::V4, IpChange::RemoveRoute(0)),
        );
        apply(&mut f, &base, Change::Wg(WgChange::RemovePeer(0)));
        apply(&mut f, &base, Change::RemoveVpn(0));
        assert_eq!(f, base);
    }

    #[test]
    fn list_edits() {
        let base = form("802-3-ethernet");
        let mut f = base.clone();
        apply(&mut f, &base, Change::Ip(Family::V6, IpChange::AddAddress));
        apply(
            &mut f,
            &base,
            Change::Ip(Family::V6, IpChange::Address(0, "fd00::2/64".into())),
        );
        apply(&mut f, &base, Change::Ip(Family::V4, IpChange::AddRoute));
        apply(
            &mut f,
            &base,
            Change::Ip(Family::V4, IpChange::RouteDest(0, "10.0.0.0/8".into())),
        );
        apply(&mut f, &base, Change::Ip(Family::V4, IpChange::Method(1)));
        apply(&mut f, &base, Change::Ip(Family::V6, IpChange::Privacy(3)));
        assert_eq!(f.ipv6.addresses, ["fd00::2/64"]);
        assert_eq!(f.ipv4.routes[0].dest, "10.0.0.0/8");
        assert_eq!(f.ipv4.method, "manual");
        assert_eq!(f.ipv6.privacy, 2);
        apply(
            &mut f,
            &base,
            Change::Ip(Family::V6, IpChange::RemoveAddress(0)),
        );
        assert!(f.ipv6.addresses.is_empty());
    }

    #[test]
    fn peers_and_plugin_settings() {
        let base = form("wireguard");
        let mut f = base.clone();
        apply(&mut f, &base, Change::Wg(WgChange::AddPeer));
        apply(
            &mut f,
            &base,
            Change::Wg(WgChange::PeerEndpoint(0, "h:1".into())),
        );
        assert_eq!(f.wireguard.peers[0].endpoint, "h:1");
        assert_eq!(f.wireguard.peers[0].saved_key, None);
        apply(&mut f, &base, Change::AddVpn);
        apply(&mut f, &base, Change::VpnKey(0, "remote".into()));
        apply(&mut f, &base, Change::VpnValue(0, "x".into()));
        assert_eq!(f.vpn_data, [("remote".to_owned(), "x".to_owned())]);
    }

    #[test]
    fn enterprise_stays_selectable_after_switching_away() {
        let mut s = Settings::new();
        value::set(&mut s, "connection", "type", "802-11-wireless");
        value::set(&mut s, "802-11-wireless-security", "key-mgmt", "wpa-eap");
        let base = Form::from_settings(&s);
        let mut f = base.clone();
        apply(&mut f, &base, Change::Security(0));
        assert_eq!(f.security, Security::Open);
        apply(&mut f, &base, Change::Security(4));
        assert_eq!(f.security, Security::Other("wpa-eap".into()));
    }
}
