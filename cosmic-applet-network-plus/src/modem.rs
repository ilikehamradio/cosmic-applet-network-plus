// SPDX-License-Identifier: GPL-3.0-or-later

//! Mobile broadband modems, from ModemManager (`org.freedesktop.ModemManager1`):
//! operator, signal and access technology for the popup, and unlocking the
//! SIM with its PIN or PUK. The PIN goes straight to ModemManager; the
//! applet does not keep it.

use std::collections::HashMap;

use zbus::{
    Connection,
    zvariant::{OwnedObjectPath, OwnedValue},
};

const MM: &str = "org.freedesktop.ModemManager1";
const MM_PATH: &str = "/org/freedesktop/ModemManager1";
const MODEM_IFACE: &str = "org.freedesktop.ModemManager1.Modem";
const MODEM_3GPP_IFACE: &str = "org.freedesktop.ModemManager1.Modem.Modem3gpp";
const SIM_IFACE: &str = "org.freedesktop.ModemManager1.Sim";

/// What a locked SIM needs (`MMModemLock`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    Pin,
    Puk,
}

pub fn lock_from(code: u32) -> Option<Lock> {
    match code {
        // MM_MODEM_LOCK_SIM_PIN
        2 => Some(Lock::Pin),
        // MM_MODEM_LOCK_SIM_PUK
        4 => Some(Lock::Puk),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Modem {
    pub path: String,
    pub sim: Option<String>,
    pub lock: Option<Lock>,
    /// Tries left for the PIN or PUK needed
    pub retries: Option<u32>,
    pub operator: Option<String>,
    pub signal: Option<u32>,
    pub technology: Option<&'static str>,
}

/// The best of the access technologies a modem reports
/// (`MMModemAccessTechnology` bits)
pub fn technology(bits: u32) -> Option<&'static str> {
    const NAMES: [(u32, &str); 8] = [
        (1 << 15, "5G"),
        (1 << 14, "LTE"),
        (1 << 9 | 1 << 8 | 1 << 7 | 1 << 6, "HSPA"),
        (1 << 5, "UMTS"),
        (1 << 13 | 1 << 12 | 1 << 11 | 1 << 10, "EV-DO"),
        (1 << 4, "EDGE"),
        (1 << 3, "GPRS"),
        (1 << 1 | 1 << 2, "GSM"),
    ];
    NAMES
        .iter()
        .find(|(mask, _)| bits & mask != 0)
        .map(|(_, name)| *name)
}

/// Parses the properties of a modem object from `GetManagedObjects`
pub fn modem_from(
    path: &str,
    interfaces: &HashMap<String, HashMap<String, OwnedValue>>,
) -> Option<Modem> {
    let modem = interfaces.get(MODEM_IFACE)?;
    let get = |name: &str| modem.get(name).and_then(|v| v.try_clone().ok());
    let lock = get("UnlockRequired")
        .and_then(|v| u32::try_from(v).ok())
        .and_then(lock_from);
    let retries = get("UnlockRetries")
        .and_then(|v| HashMap::<u32, u32>::try_from(v).ok())
        .and_then(|retries| {
            let code = match lock? {
                Lock::Pin => 2,
                Lock::Puk => 4,
            };
            retries.get(&code).copied()
        });
    let signal = get("SignalQuality")
        .and_then(|v| <(u32, bool)>::try_from(v).ok())
        .map(|(quality, _recent)| quality);
    let sim = get("Sim")
        .and_then(|v| OwnedObjectPath::try_from(v).ok())
        .map(|p| p.to_string())
        .filter(|p| p != "/");
    let operator = interfaces
        .get(MODEM_3GPP_IFACE)
        .and_then(|m| m.get("OperatorName"))
        .and_then(|v| v.try_clone().ok())
        .and_then(|v| String::try_from(v).ok())
        .filter(|name| !name.is_empty());
    Some(Modem {
        path: path.to_owned(),
        sim,
        lock,
        retries,
        operator,
        signal,
        technology: get("AccessTechnologies")
            .and_then(|v| u32::try_from(v).ok())
            .and_then(technology),
    })
}

type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedValue>>>;

/// The modems ModemManager knows. Empty when it is not running.
pub async fn modems() -> Vec<Modem> {
    let Ok(conn) = Connection::system().await else {
        return Vec::new();
    };
    let Ok(reply) = conn
        .call_method(
            Some(MM),
            MM_PATH,
            Some("org.freedesktop.DBus.ObjectManager"),
            "GetManagedObjects",
            &(),
        )
        .await
    else {
        return Vec::new();
    };
    let Ok(objects) = reply.body().deserialize::<ManagedObjects>() else {
        return Vec::new();
    };
    let mut modems: Vec<Modem> = objects
        .iter()
        .filter_map(|(path, interfaces)| modem_from(path.as_str(), interfaces))
        .collect();
    modems.sort_by(|a, b| a.path.cmp(&b.path));
    modems
}

/// Unlocks a SIM with its PIN, or with its PUK and a new PIN
pub async fn unlock(sim: &str, lock: Lock, code: &str, new_pin: &str) -> zbus::Result<()> {
    let conn = Connection::system().await?;
    let sim = OwnedObjectPath::try_from(sim.to_owned())?;
    match lock {
        Lock::Pin => {
            conn.call_method(Some(MM), &sim, Some(SIM_IFACE), "SendPin", &(code,))
                .await
        }
        Lock::Puk => {
            conn.call_method(Some(MM), &sim, Some(SIM_IFACE), "SendPuk", &(code, new_pin))
                .await
        }
    }
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::zvariant::{ObjectPath, Value};

    fn v<'a>(value: impl Into<Value<'a>>) -> OwnedValue {
        OwnedValue::try_from(value.into()).unwrap()
    }

    #[test]
    fn locks() {
        assert_eq!(lock_from(2), Some(Lock::Pin));
        assert_eq!(lock_from(4), Some(Lock::Puk));
        assert_eq!(lock_from(1), None);
        assert_eq!(lock_from(0), None);
    }

    #[test]
    fn technologies_pick_the_best() {
        assert_eq!(technology(1 << 14), Some("LTE"));
        assert_eq!(technology(1 << 14 | 1 << 5), Some("LTE"));
        assert_eq!(technology(1 << 15 | 1 << 14), Some("5G"));
        assert_eq!(technology(1 << 8), Some("HSPA"));
        assert_eq!(technology(1 << 1), Some("GSM"));
        assert_eq!(technology(0), None);
    }

    #[test]
    fn parses_a_locked_modem() {
        let modem = HashMap::from([
            ("UnlockRequired".to_owned(), v(2u32)),
            (
                "UnlockRetries".to_owned(),
                v(HashMap::from([(2u32, 3u32), (4, 10)])),
            ),
            ("SignalQuality".to_owned(), v((67u32, true))),
            ("AccessTechnologies".to_owned(), v(1u32 << 14)),
            (
                "Sim".to_owned(),
                v(ObjectPath::try_from("/org/freedesktop/ModemManager1/SIM/0").unwrap()),
            ),
        ]);
        let interfaces = HashMap::from([
            (MODEM_IFACE.to_owned(), modem),
            (
                MODEM_3GPP_IFACE.to_owned(),
                HashMap::from([("OperatorName".to_owned(), v("Carrier"))]),
            ),
        ]);
        let modem = modem_from("/org/freedesktop/ModemManager1/Modem/0", &interfaces).unwrap();
        assert_eq!(modem.lock, Some(Lock::Pin));
        assert_eq!(modem.retries, Some(3));
        assert_eq!(modem.signal, Some(67));
        assert_eq!(modem.technology, Some("LTE"));
        assert_eq!(modem.operator.as_deref(), Some("Carrier"));
        assert_eq!(
            modem.sim.as_deref(),
            Some("/org/freedesktop/ModemManager1/SIM/0")
        );
    }

    #[test]
    fn unlocked_modem_without_sim() {
        let interfaces = HashMap::from([(
            MODEM_IFACE.to_owned(),
            HashMap::from([
                ("UnlockRequired".to_owned(), v(1u32)),
                ("Sim".to_owned(), v(ObjectPath::try_from("/").unwrap())),
            ]),
        )]);
        let modem = modem_from("/m", &interfaces).unwrap();
        assert_eq!(modem.lock, None);
        assert_eq!(modem.retries, None);
        assert_eq!(modem.sim, None);
        assert_eq!(modem.operator, None);
    }

    #[test]
    fn objects_without_modem_interface_are_not_modems() {
        assert_eq!(modem_from("/x", &HashMap::new()), None);
    }

    /// Lists the machine's modems (none is fine) without failing.
    #[tokio::test]
    #[ignore = "talks to the system's ModemManager"]
    async fn live_modems() {
        println!("{:?}", modems().await);
    }
}
