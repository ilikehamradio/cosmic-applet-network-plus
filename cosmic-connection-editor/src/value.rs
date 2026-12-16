// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading and writing NetworkManager's settings dictionary, `a{sa{sv}}`.

use std::collections::HashMap;

use zbus::zvariant::{OwnedValue, Value};

/// A connection's settings: setting name to key to value
pub type Settings = HashMap<String, HashMap<String, OwnedValue>>;

/// An `a{sv}` entry of a list such as `address-data`
pub type Dict = HashMap<String, OwnedValue>;

/// Wraps a value for the dictionary
pub fn owned<'a>(value: impl Into<Value<'a>>) -> OwnedValue {
    // Only file descriptors fail, and settings carry none
    OwnedValue::try_from(value.into()).expect("settings values hold no file descriptors")
}

pub fn get<T: TryFrom<OwnedValue>>(settings: &Settings, setting: &str, key: &str) -> Option<T> {
    from_dict(settings.get(setting)?, key)
}

pub fn from_dict<T: TryFrom<OwnedValue>>(dict: &Dict, key: &str) -> Option<T> {
    T::try_from(dict.get(key)?.try_clone().ok()?).ok()
}

pub fn set<'a>(settings: &mut Settings, setting: &str, key: &str, value: impl Into<Value<'a>>) {
    settings
        .entry(setting.to_owned())
        .or_default()
        .insert(key.to_owned(), owned(value));
}

pub fn remove(settings: &mut Settings, setting: &str, key: &str) {
    if let Some(dict) = settings.get_mut(setting) {
        dict.remove(key);
    }
}

/// Sets a string, or removes the key when it is empty
pub fn set_or_remove(settings: &mut Settings, setting: &str, key: &str, value: &str) {
    if value.is_empty() {
        remove(settings, setting, key);
    } else {
        set(settings, setting, key, value);
    }
}

/// A list of dictionaries, such as `address-data` or WireGuard `peers`
pub fn dicts(settings: &Settings, setting: &str, key: &str) -> Vec<Dict> {
    settings
        .get(setting)
        .and_then(|dict| dict.get(key))
        .map(dicts_of)
        .unwrap_or_default()
}

pub fn dicts_of(value: &OwnedValue) -> Vec<Dict> {
    let Value::Array(array) = &**value else {
        return Vec::new();
    };
    array
        .iter()
        .filter_map(|entry| {
            let entry = OwnedValue::try_from(entry.try_clone().ok()?).ok()?;
            Dict::try_from(entry).ok()
        })
        .collect()
}

/// Wraps a list of dictionaries for the dictionary
pub fn dicts_value(entries: Vec<Dict>) -> OwnedValue {
    let entries: Vec<HashMap<String, Value<'static>>> = entries
        .into_iter()
        .map(|dict| dict.into_iter().map(|(k, v)| (k, Value::from(v))).collect())
        .collect();
    owned(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_round_trip() {
        let mut settings = Settings::new();
        set(&mut settings, "connection", "id", "Home");
        set(&mut settings, "connection", "autoconnect", false);
        set(&mut settings, "802-11-wireless", "ssid", b"Home".to_vec());
        assert_eq!(
            get::<String>(&settings, "connection", "id").as_deref(),
            Some("Home")
        );
        assert_eq!(
            get::<bool>(&settings, "connection", "autoconnect"),
            Some(false)
        );
        assert_eq!(
            get::<Vec<u8>>(&settings, "802-11-wireless", "ssid"),
            Some(b"Home".to_vec())
        );
        assert_eq!(get::<u32>(&settings, "connection", "id"), None);
        assert_eq!(get::<String>(&settings, "missing", "id"), None);
    }

    #[test]
    fn empty_strings_remove_the_key() {
        let mut settings = Settings::new();
        set_or_remove(&mut settings, "ipv4", "gateway", "10.0.0.1");
        assert!(settings["ipv4"].contains_key("gateway"));
        set_or_remove(&mut settings, "ipv4", "gateway", "");
        assert!(!settings["ipv4"].contains_key("gateway"));
    }

    #[test]
    fn lists_of_dictionaries_round_trip() {
        let entry: Dict = [
            ("address".to_owned(), owned("10.0.0.2")),
            ("prefix".to_owned(), owned(24u32)),
        ]
        .into_iter()
        .collect();
        let mut settings = Settings::new();
        settings
            .entry("ipv4".into())
            .or_default()
            .insert("address-data".into(), dicts_value(vec![entry]));
        let back = dicts(&settings, "ipv4", "address-data");
        assert_eq!(back.len(), 1);
        assert_eq!(
            from_dict::<String>(&back[0], "address").as_deref(),
            Some("10.0.0.2")
        );
        assert_eq!(from_dict::<u32>(&back[0], "prefix"), Some(24));
    }
}
