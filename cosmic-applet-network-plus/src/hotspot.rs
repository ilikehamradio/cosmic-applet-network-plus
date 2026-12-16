// SPDX-License-Identifier: GPL-3.0-or-later

//! Sharing the computer's connection as a Wi-Fi hotspot, as GNOME and
//! Plasma do: a saved "Hotspot" connection in access-point mode with shared
//! IPv4, created the first time with a random password and reused after,
//! so phones that joined once can join again.

use std::collections::HashMap;

use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};

/// The name of the hotspot's saved connection
pub const CONNECTION_ID: &str = "Hotspot";

/// `NM_WIFI_DEVICE_CAP_AP`
const CAP_AP: u32 = 0x40;

pub fn supports_ap(wireless_capabilities: u32) -> bool {
    wireless_capabilities & CAP_AP != 0
}

/// A password phones can type: no look-alike characters
pub fn generate_password(random: impl FnMut() -> u32) -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut random = random;
    (0..12)
        .map(|_| ALPHABET[random() as usize % ALPHABET.len()] as char)
        .collect()
}

/// Random numbers from the kernel, for the password
pub fn os_random() -> impl FnMut() -> u32 {
    let mut bytes = [0u8; 48];
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut bytes))
        .is_ok();
    // A clock fallback only if /dev/urandom is missing, which it never is
    if !ok {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (nanos >> (i % 16 * 8)) as u8 ^ i as u8;
        }
    }
    let mut index = 0;
    move || {
        let chunk = &bytes[index % 48..index % 48 + 4];
        index += 4;
        u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
    }
}

/// The hotspot's network name: the computer's name, so people can tell
pub fn default_ssid(hostname: &str) -> String {
    // SSIDs are at most 32 bytes; " Hotspot" takes 8
    let mut name = String::new();
    for c in hostname.trim().chars() {
        if name.len() + c.len_utf8() > 24 {
            break;
        }
        name.push(c);
    }
    if name.is_empty() {
        "COSMIC Hotspot".to_owned()
    } else {
        format!("{name} Hotspot")
    }
}

type Settings = HashMap<String, HashMap<String, OwnedValue>>;

fn value<'a>(v: impl Into<Value<'a>>) -> OwnedValue {
    OwnedValue::try_from(v.into()).expect("plain values convert")
}

/// The settings of the hotspot connection
pub fn settings(interface: &str, ssid: &str, password: &str) -> Settings {
    HashMap::from([
        (
            "connection".to_owned(),
            HashMap::from([
                ("id".to_owned(), value(CONNECTION_ID)),
                ("type".to_owned(), value("802-11-wireless")),
                ("interface-name".to_owned(), value(interface)),
                ("autoconnect".to_owned(), value(false)),
            ]),
        ),
        (
            "802-11-wireless".to_owned(),
            HashMap::from([
                ("ssid".to_owned(), value(ssid.as_bytes().to_vec())),
                ("mode".to_owned(), value("ap")),
                // 2.4 GHz: every phone can see it
                ("band".to_owned(), value("bg")),
            ]),
        ),
        (
            "802-11-wireless-security".to_owned(),
            HashMap::from([
                ("key-mgmt".to_owned(), value("wpa-psk")),
                ("psk".to_owned(), value(password)),
                ("proto".to_owned(), value(vec!["rsn"])),
                ("pairwise".to_owned(), value(vec!["ccmp"])),
                ("group".to_owned(), value(vec!["ccmp"])),
            ]),
        ),
        (
            "ipv4".to_owned(),
            HashMap::from([("method".to_owned(), value("shared"))]),
        ),
        (
            "ipv6".to_owned(),
            HashMap::from([("method".to_owned(), value("ignore"))]),
        ),
    ])
}

/// Whether a Wi-Fi device can be an access point
pub async fn device_supports_ap(interface: &str) -> bool {
    let Ok(conn) = Connection::system().await else {
        return false;
    };
    let Ok(device) = device_path(&conn, interface).await else {
        return false;
    };
    let Ok(reply) = conn
        .call_method(
            Some("org.freedesktop.NetworkManager"),
            &device,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(
                "org.freedesktop.NetworkManager.Device.Wireless",
                "WirelessCapabilities",
            ),
        )
        .await
    else {
        return false;
    };
    reply
        .body()
        .deserialize::<OwnedValue>()
        .ok()
        .and_then(|v| u32::try_from(v).ok())
        .is_some_and(supports_ap)
}

async fn device_path(conn: &Connection, interface: &str) -> zbus::Result<OwnedObjectPath> {
    conn.call_method(
        Some("org.freedesktop.NetworkManager"),
        "/org/freedesktop/NetworkManager",
        Some("org.freedesktop.NetworkManager"),
        "GetDeviceByIpIface",
        &(interface,),
    )
    .await?
    .body()
    .deserialize()
}

/// Starts the hotspot: the saved one when there is one, else a new one.
pub async fn start(interface: &str, saved: Option<&str>) -> zbus::Result<()> {
    let conn = Connection::system().await?;
    let device = device_path(&conn, interface).await?;
    let root = OwnedObjectPath::try_from("/")?;
    if let Some(uuid) = saved {
        let path: OwnedObjectPath = conn
            .call_method(
                Some("org.freedesktop.NetworkManager"),
                "/org/freedesktop/NetworkManager/Settings",
                Some("org.freedesktop.NetworkManager.Settings"),
                "GetConnectionByUuid",
                &(uuid,),
            )
            .await?
            .body()
            .deserialize()?;
        conn.call_method(
            Some("org.freedesktop.NetworkManager"),
            "/org/freedesktop/NetworkManager",
            Some("org.freedesktop.NetworkManager"),
            "ActivateConnection",
            &(path, device, root),
        )
        .await?;
        return Ok(());
    }
    let hostname = std::fs::read_to_string("/etc/hostname").unwrap_or_default();
    let password = generate_password(os_random());
    conn.call_method(
        Some("org.freedesktop.NetworkManager"),
        "/org/freedesktop/NetworkManager",
        Some("org.freedesktop.NetworkManager"),
        "AddAndActivateConnection",
        &(
            settings(interface, &default_ssid(&hostname), &password),
            device,
            root,
        ),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ap_capability() {
        assert!(supports_ap(0x77F));
        assert!(supports_ap(0x40));
        assert!(!supports_ap(0x3F));
    }

    #[test]
    fn passwords_are_typeable_and_long_enough() {
        let mut n = 0u32;
        let password = generate_password(|| {
            n += 7;
            n
        });
        assert_eq!(password.len(), 12);
        assert!(
            password
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
        for confusing in ['0', 'o', '1', 'l', 'i'] {
            assert!(!password.contains(confusing));
        }
    }

    #[test]
    fn os_random_passwords_differ() {
        let a = generate_password(os_random());
        let b = generate_password(os_random());
        assert_ne!(a, b);
    }

    #[test]
    fn ssid_from_hostname() {
        assert_eq!(default_ssid("artix\n"), "artix Hotspot");
        assert_eq!(default_ssid(""), "COSMIC Hotspot");
        assert!(
            default_ssid(&"x".repeat(100)).len() <= 32,
            "SSIDs are at most 32 bytes"
        );
    }

    #[test]
    fn hotspot_settings() {
        let s = settings("wlan0", "Box Hotspot", "secretpw12");
        let get = |setting: &str, key: &str| s[setting][key].try_clone().unwrap();
        assert_eq!(
            String::try_from(get("connection", "id")).unwrap(),
            CONNECTION_ID
        );
        assert_eq!(
            String::try_from(get("connection", "interface-name")).unwrap(),
            "wlan0"
        );
        assert!(!bool::try_from(get("connection", "autoconnect")).unwrap());
        assert_eq!(
            String::try_from(get("802-11-wireless", "mode")).unwrap(),
            "ap"
        );
        assert_eq!(
            Vec::<u8>::try_from(get("802-11-wireless", "ssid")).unwrap(),
            b"Box Hotspot"
        );
        assert_eq!(
            String::try_from(get("802-11-wireless-security", "psk")).unwrap(),
            "secretpw12"
        );
        assert_eq!(String::try_from(get("ipv4", "method")).unwrap(), "shared");
    }

    #[tokio::test]
    #[ignore = "asks the system's NetworkManager about the Wi-Fi device"]
    async fn live_ap_support() {
        println!("wlan0 supports AP: {}", device_supports_ap("wlan0").await);
    }
}
