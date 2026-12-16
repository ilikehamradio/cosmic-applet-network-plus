// SPDX-License-Identifier: GPL-3.0-or-later

//! Sharing a saved Wi-Fi network as a QR code that phones scan to join.
//!
//! The payload is the de facto `WIFI:` format phone cameras understand:
//! `WIFI:T:WPA;S:<ssid>;P:<password>;H:true;;`, with `\ ; , : "` escaped by a
//! backslash. The password is read from NetworkManager only when the user
//! asks to share, shown as the code, and not kept anywhere else.

use std::collections::HashMap;

use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue},
};

type Settings = HashMap<String, HashMap<String, OwnedValue>>;

/// Escapes a field of the `WIFI:` format
pub fn escape(field: &str) -> String {
    let mut escaped = String::with_capacity(field.len());
    for c in field.chars() {
        if matches!(c, '\\' | ';' | ',' | ':' | '"') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// The `T:` value for NetworkManager's `key-mgmt`
pub fn auth_type(key_mgmt: Option<&str>) -> Option<&'static str> {
    match key_mgmt {
        None => Some("nopass"),
        Some("wpa-psk" | "sae") => Some("WPA"),
        Some("none") => Some("WEP"),
        Some("owe") => Some("nopass"),
        // Enterprise networks need more than a password: nothing to share
        Some(_) => None,
    }
}

pub fn payload(ssid: &str, auth: &str, password: Option<&str>, hidden: bool) -> String {
    let mut payload = format!("WIFI:T:{auth};S:{};", escape(ssid));
    if let Some(password) = password.filter(|_| auth != "nopass") {
        payload.push_str(&format!("P:{};", escape(password)));
    }
    if hidden {
        payload.push_str("H:true;");
    }
    payload.push(';');
    payload
}

fn string(settings: &Settings, setting: &str, key: &str) -> Option<String> {
    String::try_from(settings.get(setting)?.get(key)?.try_clone().ok()?).ok()
}

/// Builds the payload from a connection's settings and secrets
pub fn payload_from(settings: &Settings, secrets: &Settings) -> Option<String> {
    let wireless = settings.get("802-11-wireless")?;
    let ssid = wireless
        .get("ssid")
        .and_then(|v| v.try_clone().ok())
        .and_then(|v| Vec::<u8>::try_from(v).ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())?;
    let hidden = wireless
        .get("hidden")
        .and_then(|v| bool::try_from(v).ok())
        .unwrap_or(false);
    let key_mgmt = string(settings, "802-11-wireless-security", "key-mgmt");
    let auth = auth_type(key_mgmt.as_deref())?;
    let password = match auth {
        "WPA" => string(secrets, "802-11-wireless-security", "psk"),
        "WEP" => {
            let index = settings
                .get("802-11-wireless-security")
                .and_then(|s| s.get("wep-tx-keyidx"))
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            string(
                secrets,
                "802-11-wireless-security",
                &format!("wep-key{index}"),
            )
        }
        _ => None,
    };
    if auth != "nopass" && password.is_none() {
        return None;
    }
    Some(payload(&ssid, auth, password.as_deref(), hidden))
}

/// Reads the saved network's settings and password and builds the payload.
/// `None` when it is not a network a password alone can join.
pub async fn wifi_payload(uuid: &str) -> zbus::Result<Option<String>> {
    let conn = Connection::system().await?;
    let reply = conn
        .call_method(
            Some("org.freedesktop.NetworkManager"),
            "/org/freedesktop/NetworkManager/Settings",
            Some("org.freedesktop.NetworkManager.Settings"),
            "GetConnectionByUuid",
            &(uuid,),
        )
        .await?;
    let path: OwnedObjectPath = reply.body().deserialize()?;
    let call = |method: &'static str, args: Option<&'static str>| {
        let conn = conn.clone();
        let path = path.clone();
        async move {
            let iface = Some("org.freedesktop.NetworkManager.Settings.Connection");
            let reply = match args {
                Some(setting) => {
                    conn.call_method(
                        Some("org.freedesktop.NetworkManager"),
                        &path,
                        iface,
                        method,
                        &(setting,),
                    )
                    .await?
                }
                None => {
                    conn.call_method(
                        Some("org.freedesktop.NetworkManager"),
                        &path,
                        iface,
                        method,
                        &(),
                    )
                    .await?
                }
            };
            reply.body().deserialize::<Settings>()
        }
    };
    let settings = call("GetSettings", None).await?;
    let secrets = if settings.contains_key("802-11-wireless-security") {
        call("GetSecrets", Some("802-11-wireless-security"))
            .await
            .unwrap_or_default()
    } else {
        Settings::new()
    };
    Ok(payload_from(&settings, &secrets))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::zvariant::Value;

    fn v<'a>(value: impl Into<Value<'a>>) -> OwnedValue {
        OwnedValue::try_from(value.into()).unwrap()
    }

    fn settings(entries: &[(&str, &[(&str, OwnedValue)])]) -> Settings {
        entries
            .iter()
            .map(|(s, props)| {
                (
                    (*s).to_owned(),
                    props
                        .iter()
                        .map(|(k, val)| ((*k).to_owned(), val.try_clone().unwrap()))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn escapes_special_characters() {
        assert_eq!(escape(r#"a;b,c:d\e"f"#), r#"a\;b\,c\:d\\e\"f"#);
        assert_eq!(escape("plain"), "plain");
        assert_eq!(escape(""), "");
    }

    #[test]
    fn payloads() {
        assert_eq!(
            payload("Home", "WPA", Some("pw"), false),
            "WIFI:T:WPA;S:Home;P:pw;;"
        );
        assert_eq!(
            payload("Cafe", "nopass", Some("ignored"), false),
            "WIFI:T:nopass;S:Cafe;;"
        );
        assert_eq!(
            payload("H;dden", "WPA", Some("p:w"), true),
            r"WIFI:T:WPA;S:H\;dden;P:p\:w;H:true;;"
        );
    }

    #[test]
    fn auth_types() {
        assert_eq!(auth_type(Some("wpa-psk")), Some("WPA"));
        assert_eq!(auth_type(Some("sae")), Some("WPA"));
        assert_eq!(auth_type(Some("none")), Some("WEP"));
        assert_eq!(auth_type(Some("owe")), Some("nopass"));
        assert_eq!(auth_type(None), Some("nopass"));
        assert_eq!(auth_type(Some("wpa-eap")), None);
    }

    #[test]
    fn payload_from_wpa_connection() {
        let s = settings(&[
            (
                "802-11-wireless",
                &[("ssid", v(b"Home".to_vec())), ("hidden", v(true))],
            ),
            ("802-11-wireless-security", &[("key-mgmt", v("wpa-psk"))]),
        ]);
        let secrets = settings(&[("802-11-wireless-security", &[("psk", v("hunter22"))])]);
        assert_eq!(
            payload_from(&s, &secrets).as_deref(),
            Some("WIFI:T:WPA;S:Home;P:hunter22;H:true;;")
        );
        // No password readable: nothing to share
        assert_eq!(payload_from(&s, &Settings::new()), None);
    }

    #[test]
    fn payload_from_open_wep_and_enterprise() {
        let open = settings(&[("802-11-wireless", &[("ssid", v(b"Cafe".to_vec()))])]);
        assert_eq!(
            payload_from(&open, &Settings::new()).as_deref(),
            Some("WIFI:T:nopass;S:Cafe;;")
        );

        let wep = settings(&[
            ("802-11-wireless", &[("ssid", v(b"Old".to_vec()))]),
            (
                "802-11-wireless-security",
                &[("key-mgmt", v("none")), ("wep-tx-keyidx", v(1u32))],
            ),
        ]);
        let secrets = settings(&[("802-11-wireless-security", &[("wep-key1", v("abcde"))])]);
        assert_eq!(
            payload_from(&wep, &secrets).as_deref(),
            Some("WIFI:T:WEP;S:Old;P:abcde;;")
        );

        let eap = settings(&[
            ("802-11-wireless", &[("ssid", v(b"Corp".to_vec()))]),
            ("802-11-wireless-security", &[("key-mgmt", v("wpa-eap"))]),
        ]);
        assert_eq!(payload_from(&eap, &Settings::new()), None);

        let not_wifi = settings(&[("connection", &[])]);
        assert_eq!(payload_from(&not_wifi, &Settings::new()), None);
    }
}

#[cfg(test)]
mod live_tests {
    /// Reads the payload of the Wi-Fi network in use, checking its shape
    /// without printing it (it holds the password).
    #[tokio::test]
    #[ignore = "reads a saved Wi-Fi password from NetworkManager"]
    async fn live_payload_for_active_wifi() {
        let output = std::process::Command::new("nmcli")
            .args(["-t", "-f", "UUID,TYPE", "connection", "show", "--active"])
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&output.stdout);
        let Some(uuid) = listing
            .lines()
            .find(|l| l.ends_with(":802-11-wireless"))
            .and_then(|l| l.split(':').next())
        else {
            eprintln!("no active Wi-Fi; skipped");
            return;
        };
        let payload = super::wifi_payload(uuid).await.unwrap();
        let payload = payload.expect("a password network can be shared");
        assert!(payload.starts_with("WIFI:T:"));
        assert!(payload.ends_with(";;"));
        assert!(cosmic::iced::widget::qr_code::Data::new(payload).is_ok());
        eprintln!("payload ok (not shown)");
    }
}
