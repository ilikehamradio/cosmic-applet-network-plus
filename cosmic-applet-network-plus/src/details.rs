// SPDX-License-Identifier: GPL-3.0-or-later

//! Details of an active connection for the popup (addresses, gateway, DNS,
//! link speed, Wi-Fi frequency and channel, BSSID, MAC), read from
//! NetworkManager's D-Bus objects, and its live traffic, from the kernel's
//! interface counters.

use std::{
    collections::{HashMap, VecDeque},
    net::{Ipv4Addr, Ipv6Addr},
    time::Instant,
};

use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue},
};

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const AC_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const IP4_IFACE: &str = "org.freedesktop.NetworkManager.IP4Config";
const IP6_IFACE: &str = "org.freedesktop.NetworkManager.IP6Config";
const AP_IFACE: &str = "org.freedesktop.NetworkManager.AccessPoint";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Details {
    pub interface: Option<String>,
    pub ip4: Vec<String>,
    pub gateway4: Option<String>,
    pub dns4: Vec<String>,
    pub ip6: Vec<String>,
    pub gateway6: Option<String>,
    pub dns6: Vec<String>,
    pub mac: Option<String>,
    /// Link speed in Mbit/s
    pub speed_mbps: Option<u32>,
    pub frequency_mhz: Option<u32>,
    pub bssid: Option<String>,
    pub security: Option<&'static str>,
}

/// The band and channel of a Wi-Fi frequency
pub fn channel(frequency_mhz: u32) -> Option<(&'static str, u32)> {
    match frequency_mhz {
        2484 => Some(("2.4 GHz", 14)),
        2412..=2472 => Some(("2.4 GHz", (frequency_mhz - 2407) / 5)),
        5955..=7115 => Some(("6 GHz", (frequency_mhz - 5950) / 5)),
        5000..=5900 => Some(("5 GHz", (frequency_mhz - 5000) / 5)),
        _ => None,
    }
}

// NM80211ApFlags / NM80211ApSecurityFlags
const AP_FLAGS_PRIVACY: u32 = 0x1;
const SEC_KEY_MGMT_PSK: u32 = 0x100;
const SEC_KEY_MGMT_802_1X: u32 = 0x200;
const SEC_KEY_MGMT_SAE: u32 = 0x400;
const SEC_KEY_MGMT_OWE: u32 = 0x800;
const SEC_KEY_MGMT_EAP_SUITE_B_192: u32 = 0x2000;

/// The security an access point offers, in the terms users know
pub fn security(flags: u32, wpa_flags: u32, rsn_flags: u32) -> &'static str {
    if rsn_flags & SEC_KEY_MGMT_SAE != 0 {
        if rsn_flags & SEC_KEY_MGMT_PSK != 0 {
            "WPA2/WPA3"
        } else {
            "WPA3"
        }
    } else if rsn_flags & (SEC_KEY_MGMT_802_1X | SEC_KEY_MGMT_EAP_SUITE_B_192) != 0 {
        "WPA2 Enterprise"
    } else if wpa_flags & SEC_KEY_MGMT_802_1X != 0 {
        "WPA Enterprise"
    } else if rsn_flags & SEC_KEY_MGMT_PSK != 0 {
        "WPA2"
    } else if wpa_flags & SEC_KEY_MGMT_PSK != 0 {
        "WPA"
    } else if rsn_flags & SEC_KEY_MGMT_OWE != 0 {
        "OWE"
    } else if flags & AP_FLAGS_PRIVACY != 0 {
        "WEP"
    } else {
        "None"
    }
}

/// `AddressData` entries as `address/prefix`
pub fn addresses(data: &[HashMap<String, OwnedValue>]) -> Vec<String> {
    data.iter()
        .filter_map(|entry| {
            let address = String::try_from(entry.get("address")?.try_clone().ok()?).ok()?;
            let prefix = entry.get("prefix").and_then(|p| u32::try_from(p).ok());
            Some(match prefix {
                Some(prefix) => format!("{address}/{prefix}"),
                None => address,
            })
        })
        .collect()
}

/// IPv6 nameservers, sent as byte arrays
pub fn ip6_from_bytes(bytes: &[Vec<u8>]) -> Vec<String> {
    bytes
        .iter()
        .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        .map(|b| Ipv6Addr::from(b).to_string())
        .collect()
}

/// IPv4 nameservers in the old `au` form, in network byte order
pub fn ip4_from_u32(values: &[u32]) -> Vec<String> {
    values
        .iter()
        .map(|v| Ipv4Addr::from(u32::from_be(*v)).to_string())
        .collect()
}

struct Bus {
    conn: Connection,
}

impl Bus {
    async fn get<T: TryFrom<OwnedValue>>(
        &self,
        path: &OwnedObjectPath,
        iface: &str,
        name: &str,
    ) -> Option<T> {
        let reply = self
            .conn
            .call_method(
                Some(NM),
                path,
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(iface, name),
            )
            .await
            .ok()?;
        let value: OwnedValue = reply.body().deserialize().ok()?;
        T::try_from(value).ok()
    }

    fn real(path: Option<OwnedObjectPath>) -> Option<OwnedObjectPath> {
        path.filter(|p| p.as_str() != "/")
    }
}

/// Reads the details of the active connection with this UUID.
pub async fn fetch(uuid: &str) -> zbus::Result<Option<Details>> {
    let bus = Bus {
        conn: Connection::system().await?,
    };
    let nm_path = OwnedObjectPath::try_from(NM_PATH)?;
    let active: Vec<OwnedObjectPath> = bus
        .get(&nm_path, NM, "ActiveConnections")
        .await
        .unwrap_or_default();
    let mut found = None;
    for path in active {
        if bus.get::<String>(&path, AC_IFACE, "Uuid").await.as_deref() == Some(uuid) {
            found = Some(path);
            break;
        }
    }
    let Some(ac) = found else {
        return Ok(None);
    };

    let mut details = Details::default();

    if let Some(ip4) = Bus::real(bus.get(&ac, AC_IFACE, "Ip4Config").await) {
        let data: Vec<HashMap<String, OwnedValue>> = bus
            .get(&ip4, IP4_IFACE, "AddressData")
            .await
            .unwrap_or_default();
        details.ip4 = addresses(&data);
        details.gateway4 = bus
            .get::<String>(&ip4, IP4_IFACE, "Gateway")
            .await
            .filter(|g| !g.is_empty());
        let dns: Vec<HashMap<String, OwnedValue>> = bus
            .get(&ip4, IP4_IFACE, "NameserverData")
            .await
            .unwrap_or_default();
        details.dns4 = if dns.is_empty() {
            ip4_from_u32(
                &bus.get::<Vec<u32>>(&ip4, IP4_IFACE, "Nameservers")
                    .await
                    .unwrap_or_default(),
            )
        } else {
            addresses(&dns)
        };
    }
    if let Some(ip6) = Bus::real(bus.get(&ac, AC_IFACE, "Ip6Config").await) {
        let data: Vec<HashMap<String, OwnedValue>> = bus
            .get(&ip6, IP6_IFACE, "AddressData")
            .await
            .unwrap_or_default();
        details.ip6 = addresses(&data);
        details.gateway6 = bus
            .get::<String>(&ip6, IP6_IFACE, "Gateway")
            .await
            .filter(|g| !g.is_empty());
        details.dns6 = ip6_from_bytes(
            &bus.get::<Vec<Vec<u8>>>(&ip6, IP6_IFACE, "Nameservers")
                .await
                .unwrap_or_default(),
        );
    }

    let devices: Vec<OwnedObjectPath> = bus.get(&ac, AC_IFACE, "Devices").await.unwrap_or_default();
    if let Some(device) = devices.first() {
        details.interface = bus
            .get::<String>(device, DEVICE_IFACE, "IpInterface")
            .await
            .filter(|i| !i.is_empty());
        if details.interface.is_none() {
            details.interface = bus.get(device, DEVICE_IFACE, "Interface").await;
        }
        details.mac = bus
            .get::<String>(device, DEVICE_IFACE, "HwAddress")
            .await
            .filter(|m| !m.is_empty());
        details.speed_mbps = match bus
            .get::<u32>(
                device,
                "org.freedesktop.NetworkManager.Device.Wired",
                "Speed",
            )
            .await
        {
            Some(speed) if speed > 0 => Some(speed),
            _ => bus
                .get::<u32>(
                    device,
                    "org.freedesktop.NetworkManager.Device.Wireless",
                    "Bitrate",
                )
                .await
                .filter(|kbps| *kbps > 0)
                .map(|kbps| kbps / 1000),
        };
    }

    if let Some(ap) = Bus::real(bus.get(&ac, AC_IFACE, "SpecificObject").await)
        .filter(|p| p.as_str().contains("/AccessPoint/"))
    {
        details.frequency_mhz = bus.get(&ap, AP_IFACE, "Frequency").await;
        details.bssid = bus.get(&ap, AP_IFACE, "HwAddress").await;
        let flags = bus.get::<u32>(&ap, AP_IFACE, "Flags").await.unwrap_or(0);
        let wpa = bus.get::<u32>(&ap, AP_IFACE, "WpaFlags").await.unwrap_or(0);
        let rsn = bus.get::<u32>(&ap, AP_IFACE, "RsnFlags").await.unwrap_or(0);
        details.security = Some(security(flags, wpa, rsn));
    }

    Ok(Some(details))
}

// --- traffic ---

/// How many samples the graph shows
pub const HISTORY: usize = 30;

/// Byte counters of an interface, from sysfs
pub fn read_counters(interface: &str) -> Option<(u64, u64)> {
    read_counters_in(std::path::Path::new("/sys/class/net"), interface)
}

pub fn read_counters_in(root: &std::path::Path, interface: &str) -> Option<(u64, u64)> {
    // Interface names come from NetworkManager; never let one climb out
    if interface.is_empty() || interface.contains('/') || interface.starts_with('.') {
        return None;
    }
    let read = |name: &str| -> Option<u64> {
        std::fs::read_to_string(root.join(interface).join("statistics").join(name))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((read("rx_bytes")?, read("tx_bytes")?))
}

/// Download and upload rates of one interface over time
#[derive(Debug, Clone, Default)]
pub struct Traffic {
    pub interface: String,
    last: Option<(Instant, u64, u64)>,
    /// Bytes per second, (down, up), oldest first
    pub history: VecDeque<(f64, f64)>,
}

impl Traffic {
    pub fn new(interface: String) -> Self {
        Self {
            interface,
            ..Default::default()
        }
    }

    /// Adds a reading of the counters
    pub fn sample(&mut self, now: Instant, rx: u64, tx: u64) {
        if let Some((then, last_rx, last_tx)) = self.last {
            let seconds = now.duration_since(then).as_secs_f64();
            if seconds > 0.0 {
                // Counters reset when an interface is recreated
                let down = rx.saturating_sub(last_rx) as f64 / seconds;
                let up = tx.saturating_sub(last_tx) as f64 / seconds;
                if self.history.len() == HISTORY {
                    self.history.pop_front();
                }
                self.history.push_back((down, up));
            }
        }
        self.last = Some((now, rx, tx));
    }

    pub fn current(&self) -> Option<(f64, f64)> {
        self.history.back().copied()
    }

    /// The largest rate in the history, to scale the graph
    pub fn peak(&self) -> f64 {
        self.history
            .iter()
            .flat_map(|(d, u)| [*d, *u])
            .fold(0.0, f64::max)
    }
}

/// A rate in bytes per second, for people
pub fn format_rate(bytes_per_second: f64) -> String {
    const UNITS: [&str; 4] = ["B/s", "KB/s", "MB/s", "GB/s"];
    let mut value = bytes_per_second.max(0.0);
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 || value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use zbus::zvariant::Value;

    #[test]
    fn channels() {
        assert_eq!(channel(2412), Some(("2.4 GHz", 1)));
        assert_eq!(channel(2437), Some(("2.4 GHz", 6)));
        assert_eq!(channel(2472), Some(("2.4 GHz", 13)));
        assert_eq!(channel(2484), Some(("2.4 GHz", 14)));
        assert_eq!(channel(5180), Some(("5 GHz", 36)));
        assert_eq!(channel(5745), Some(("5 GHz", 149)));
        assert_eq!(channel(5955), Some(("6 GHz", 1)));
        assert_eq!(channel(6115), Some(("6 GHz", 33)));
        assert_eq!(channel(0), None);
        assert_eq!(channel(60480), None);
    }

    #[test]
    fn securities() {
        assert_eq!(security(0, 0, 0), "None");
        assert_eq!(security(AP_FLAGS_PRIVACY, 0, 0), "WEP");
        assert_eq!(security(1, SEC_KEY_MGMT_PSK, 0), "WPA");
        assert_eq!(security(1, SEC_KEY_MGMT_PSK, SEC_KEY_MGMT_PSK), "WPA2");
        assert_eq!(security(1, 0, SEC_KEY_MGMT_SAE), "WPA3");
        assert_eq!(
            security(1, 0, SEC_KEY_MGMT_SAE | SEC_KEY_MGMT_PSK),
            "WPA2/WPA3"
        );
        assert_eq!(security(1, 0, SEC_KEY_MGMT_802_1X), "WPA2 Enterprise");
        assert_eq!(security(1, SEC_KEY_MGMT_802_1X, 0), "WPA Enterprise");
        assert_eq!(security(0, 0, SEC_KEY_MGMT_OWE), "OWE");
    }

    #[test]
    fn address_data() {
        let entry = |address: &str, prefix: u32| {
            HashMap::from([
                (
                    "address".to_owned(),
                    OwnedValue::try_from(Value::from(address)).unwrap(),
                ),
                ("prefix".to_owned(), OwnedValue::from(prefix)),
            ])
        };
        assert_eq!(
            addresses(&[entry("192.168.1.10", 24), entry("10.0.0.1", 8)]),
            ["192.168.1.10/24", "10.0.0.1/8"]
        );
        let bare = HashMap::from([(
            "address".to_owned(),
            OwnedValue::try_from(Value::from("1.1.1.1")).unwrap(),
        )]);
        assert_eq!(addresses(&[bare]), ["1.1.1.1"]);
        assert!(addresses(&[HashMap::new()]).is_empty());
    }

    #[test]
    fn nameserver_encodings() {
        let mut v6 = vec![0u8; 16];
        v6[0] = 0x26;
        v6[1] = 0x06;
        v6[15] = 1;
        assert_eq!(ip6_from_bytes(&[v6, vec![1, 2, 3]]), ["2606::1"]);
        // 1.1.1.1 and 8.8.4.4 as NetworkManager sends them
        assert_eq!(
            ip4_from_u32(&[
                u32::from_be_bytes([1, 1, 1, 1]).to_be(),
                u32::from_be_bytes([8, 8, 4, 4]).to_be()
            ]),
            ["1.1.1.1", "8.8.4.4"]
        );
    }

    #[test]
    fn traffic_rates_and_history() {
        let start = Instant::now();
        let mut traffic = Traffic::new("eth0".into());
        traffic.sample(start, 1000, 500);
        assert_eq!(traffic.current(), None, "one reading is no rate");
        traffic.sample(start + Duration::from_secs(2), 5000, 1500);
        assert_eq!(traffic.current(), Some((2000.0, 500.0)));
        // Counter reset: no negative rates
        traffic.sample(start + Duration::from_secs(4), 10, 10);
        assert_eq!(traffic.current(), Some((0.0, 0.0)));
        // Same instant: skipped
        traffic.sample(start + Duration::from_secs(4), 20, 20);
        assert_eq!(traffic.history.len(), 2);
        assert_eq!(traffic.peak(), 2000.0);

        for i in 0..100u64 {
            traffic.sample(start + Duration::from_secs(10 + i), i * 100, 0);
        }
        assert_eq!(traffic.history.len(), HISTORY);
    }

    #[test]
    fn rates_for_people() {
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(999.0), "999 B/s");
        assert_eq!(format_rate(1500.0), "1.5 KB/s");
        assert_eq!(format_rate(250_000.0), "250 KB/s");
        assert_eq!(format_rate(12_345_678.0), "12.3 MB/s");
        assert_eq!(format_rate(3e12), "3000 GB/s");
        assert_eq!(format_rate(-5.0), "0 B/s");
    }

    #[test]
    fn counters_from_sysfs_layout() {
        let root = std::env::temp_dir().join(format!("nm-sysfs-test-{}", std::process::id()));
        let stats = root.join("wlan0").join("statistics");
        std::fs::create_dir_all(&stats).unwrap();
        std::fs::write(stats.join("rx_bytes"), "12345\n").unwrap();
        std::fs::write(stats.join("tx_bytes"), "678\n").unwrap();
        assert_eq!(read_counters_in(&root, "wlan0"), Some((12345, 678)));
        assert_eq!(read_counters_in(&root, "missing"), None);
        assert_eq!(read_counters_in(&root, "../wlan0"), None);
        assert_eq!(read_counters_in(&root, ""), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Details of the connections active on this machine read sensibly.
    #[tokio::test]
    #[ignore = "reads the system's NetworkManager"]
    async fn live_details() {
        let conn = Connection::system().await.unwrap();
        let bus = Bus { conn };
        let nm_path = OwnedObjectPath::try_from(NM_PATH).unwrap();
        let active: Vec<OwnedObjectPath> =
            bus.get(&nm_path, NM, "ActiveConnections").await.unwrap();
        let mut seen = 0;
        for path in active {
            let uuid: String = bus.get(&path, AC_IFACE, "Uuid").await.unwrap();
            let details = fetch(&uuid).await.unwrap().expect("found by uuid");
            println!("{uuid}: {details:#?}");
            if let Some(interface) = &details.interface {
                assert!(
                    read_counters(interface).is_some(),
                    "counters for {interface}"
                );
            }
            seen += 1;
        }
        assert!(seen > 0);
        assert_eq!(fetch("no-such-uuid").await.unwrap(), None);
    }
}
