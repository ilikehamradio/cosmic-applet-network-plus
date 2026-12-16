// SPDX-License-Identifier: GPL-3.0-or-later

//! Parsing what is typed into address, DNS, MAC and key fields.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn setting(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }

    pub fn max_prefix(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }

    /// The prefix assumed when none is typed
    pub fn default_prefix(self) -> u8 {
        match self {
            Self::V4 => 24,
            Self::V6 => 64,
        }
    }
}

pub fn parse_ip(text: &str, family: Family) -> Option<IpAddr> {
    let ip: IpAddr = text.trim().parse().ok()?;
    match (family, ip) {
        (Family::V4, IpAddr::V4(_)) | (Family::V6, IpAddr::V6(_)) => Some(ip),
        _ => None,
    }
}

/// `address/prefix`; the prefix may be left out
pub fn parse_cidr(text: &str, family: Family) -> Option<(IpAddr, u8)> {
    let text = text.trim();
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, prefix.trim().parse::<u8>().ok()?),
        None => (text, family.default_prefix()),
    };
    if prefix > family.max_prefix() {
        return None;
    }
    Some((parse_ip(address, family)?, prefix))
}

/// Entries separated by commas, semicolons or spaces
pub fn split_list(text: &str) -> Vec<&str> {
    text.split([',', ';', ' ', '\t', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// A DNS server: an address, optionally `#name` for DNS over TLS
pub fn dns_server(text: &str, family: Family) -> Option<IpAddr> {
    let address = text.split_once('#').map_or(text, |(address, _)| address);
    parse_ip(address, family)
}

/// IPv4 addresses in the old `au` form are in network byte order
pub fn ip4_to_u32(ip: Ipv4Addr) -> u32 {
    u32::from(ip).to_be()
}

pub fn ip4_from_u32(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_be(value))
}

pub fn ip6_from_bytes(bytes: &[u8]) -> Option<Ipv6Addr> {
    <[u8; 16]>::try_from(bytes).ok().map(Ipv6Addr::from)
}

/// `aa:bb:cc:dd:ee:ff`
pub fn is_mac(text: &str) -> bool {
    let parts: Vec<&str> = text.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn mac_from_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A WireGuard key: 32 bytes in base64, 44 characters ending in `=`
pub fn is_wireguard_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return false;
    }
    let is_b64 = |c: &u8| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/';
    if !bytes[..43].iter().all(is_b64) {
        return false;
    }
    // 32 bytes leave the last character's two low bits unused
    let last = bytes[42];
    let value = match last {
        b'A'..=b'Z' => last - b'A',
        b'a'..=b'z' => last - b'a' + 26,
        b'0'..=b'9' => last - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    value & 0b11 == 0
}

/// `host:port` or `[v6]:port`
pub fn is_endpoint(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else {
        return false;
    };
    if port.parse::<u16>().map_or(true, |p| p == 0) {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && !host.contains(':')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// An allowed-IPs entry: an address with an optional prefix, either family
pub fn is_allowed_ip(text: &str) -> bool {
    parse_cidr(text, Family::V4).is_some() || parse_cidr(text, Family::V6).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing() {
        assert_eq!(
            parse_cidr("192.168.1.5/16", Family::V4),
            Some(("192.168.1.5".parse().unwrap(), 16))
        );
        assert_eq!(
            parse_cidr(" 10.0.0.2 ", Family::V4),
            Some(("10.0.0.2".parse().unwrap(), 24))
        );
        assert_eq!(parse_cidr("fd00::1", Family::V6).unwrap().1, 64);
        assert_eq!(parse_cidr("10.0.0.2/33", Family::V4), None);
        assert_eq!(parse_cidr("fd00::1/24", Family::V4), None);
        assert_eq!(parse_cidr("10.0.0.2/x", Family::V4), None);
        assert_eq!(parse_cidr("10.0.0", Family::V4), None);
    }

    #[test]
    fn lists_split_on_any_separator() {
        assert_eq!(
            split_list("1.1.1.1, 8.8.8.8;9.9.9.9  "),
            ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        );
        assert!(split_list("  , ").is_empty());
    }

    #[test]
    fn dns_servers_may_name_a_tls_server() {
        assert!(dns_server("1.1.1.1#cloudflare-dns.com", Family::V4).is_some());
        assert!(dns_server("2606:4700::1111", Family::V6).is_some());
        assert!(dns_server("1.1.1.1", Family::V6).is_none());
        assert!(dns_server("dns.example", Family::V4).is_none());
    }

    #[test]
    fn nameservers_in_network_byte_order() {
        let ip: Ipv4Addr = "192.168.1.1".parse().unwrap();
        assert_eq!(ip4_to_u32(ip).to_ne_bytes(), [192, 168, 1, 1]);
        assert_eq!(ip4_from_u32(ip4_to_u32(ip)), ip);
    }

    #[test]
    fn macs() {
        assert!(is_mac("aa:BB:cc:00:11:22"));
        assert!(!is_mac("aa:bb:cc:00:11"));
        assert!(!is_mac("aa:bb:cc:00:11:2g"));
        assert_eq!(
            mac_from_bytes(&[0xaa, 0, 1, 2, 3, 0xff]),
            "AA:00:01:02:03:FF"
        );
    }

    #[test]
    fn wireguard_keys() {
        // `wg genkey` output shape
        assert!(is_wireguard_key(
            "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
        ));
        assert!(is_wireguard_key(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        assert!(!is_wireguard_key(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB="
        ));
        assert!(!is_wireguard_key("short="));
        assert!(!is_wireguard_key(
            "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk"
        ));
        assert!(!is_wireguard_key(
            "yAnz5TF-lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
        ));
    }

    #[test]
    fn endpoints() {
        assert!(is_endpoint("vpn.example.com:51820"));
        assert!(is_endpoint("203.0.113.1:51820"));
        assert!(is_endpoint("[2001:db8::1]:51820"));
        assert!(!is_endpoint("2001:db8::1:51820"));
        assert!(!is_endpoint("vpn.example.com"));
        assert!(!is_endpoint("vpn.example.com:0"));
        assert!(!is_endpoint(":51820"));
    }

    #[test]
    fn allowed_ips_take_either_family() {
        assert!(is_allowed_ip("0.0.0.0/0"));
        assert!(is_allowed_ip("::/0"));
        assert!(is_allowed_ip("10.8.0.1"));
        assert!(!is_allowed_ip("10.8.0.0/40"));
    }
}
