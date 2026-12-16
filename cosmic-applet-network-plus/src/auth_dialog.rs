// SPDX-License-Identifier: GPL-3.0-or-later

//! Asks for VPN secrets with the VPN plugin's own `auth-dialog`, as GNOME
//! Shell and nm-applet do. Each NetworkManager VPN plugin ships one; it knows
//! what its VPN needs (passwords, OTP and MFA challenges, certificate
//! passphrases, OpenConnect's web/SAML login) and looks in the keyring for
//! what was saved.
//!
//! Plugins are described by `*.name` keyfiles in `/usr/lib/NetworkManager/VPN`
//! or `/etc/NetworkManager/VPN`:
//!
//! ```ini
//! [VPN Connection]
//! service=org.freedesktop.NetworkManager.openvpn
//! [GNOME]
//! auth-dialog=/usr/lib/nm-openvpn-auth-dialog
//! supports-hints=true
//! ```
//!
//! The dialog is run as
//! `auth-dialog -u UUID -n NAME -s SERVICE [-i] [-r] [-t HINT]...`, is fed the
//! connection's data and existing secrets on stdin, and prints the secrets
//! as `key\nvalue\n` pairs ended by an empty line, after which it is told to
//! `QUIT`.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};

pub const PLUGIN_DIRS: [&str; 2] = ["/usr/lib/NetworkManager/VPN", "/etc/NetworkManager/VPN"];

/// How long a dialog may stay open: NetworkManager gives up on the request
/// after a while anyway.
const DIALOG_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnPlugin {
    pub name: String,
    pub service: String,
    pub auth_dialog: Option<PathBuf>,
    pub supports_hints: bool,
}

/// Parses a plugin's `.name` keyfile.
pub fn parse_plugin(keyfile: &str) -> Option<VpnPlugin> {
    let mut section = "";
    let mut name = None;
    let mut service = None;
    let mut auth_dialog = None;
    let mut supports_hints = false;
    for line in keyfile.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match (section, key) {
            ("VPN Connection", "name") => name = Some(value.to_owned()),
            ("VPN Connection", "service") => service = Some(value.to_owned()),
            ("GNOME", "auth-dialog") if !value.is_empty() => {
                auth_dialog = Some(PathBuf::from(value));
            }
            ("GNOME", "supports-hints") => supports_hints = value == "true",
            _ => {}
        }
    }
    let service = service?;
    Some(VpnPlugin {
        name: name.unwrap_or_else(|| service.rsplit('.').next().unwrap_or(&service).to_owned()),
        service,
        auth_dialog,
        supports_hints,
    })
}

/// Every installed VPN plugin, by service name.
pub fn installed_plugins() -> HashMap<String, VpnPlugin> {
    installed_plugins_in(&PLUGIN_DIRS.map(Path::new))
}

pub fn installed_plugins_in(dirs: &[&Path]) -> HashMap<String, VpnPlugin> {
    let mut plugins = HashMap::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "name") {
                continue;
            }
            if let Some(plugin) = std::fs::read_to_string(&path)
                .ok()
                .as_deref()
                .and_then(parse_plugin)
            {
                plugins.entry(plugin.service.clone()).or_insert(plugin);
            }
        }
    }
    plugins
}

/// Short service names NetworkManager also accepts ("openvpn" for
/// "org.freedesktop.NetworkManager.openvpn").
pub fn find_plugin<'a>(
    plugins: &'a HashMap<String, VpnPlugin>,
    service: &str,
) -> Option<&'a VpnPlugin> {
    plugins.get(service).or_else(|| {
        plugins
            .get(&format!("org.freedesktop.NetworkManager.{service}"))
            .or_else(|| plugins.values().find(|plugin| plugin.name == service))
    })
}

/// A request for the dialog
#[derive(Debug, Clone, Default)]
pub struct DialogRequest {
    pub uuid: String,
    pub name: String,
    /// NetworkManager allows interaction (`-i`)
    pub allow_interaction: bool,
    /// Saved secrets are wrong: ask again (`-r`)
    pub request_new: bool,
    pub hints: Vec<String>,
    /// `vpn.data`
    pub data: HashMap<String, String>,
    /// Secrets NetworkManager already has
    pub secrets: HashMap<String, String>,
}

pub fn dialog_args(request: &DialogRequest, plugin: &VpnPlugin) -> Vec<String> {
    let mut args = vec![
        "-u".to_owned(),
        request.uuid.clone(),
        "-n".to_owned(),
        request.name.clone(),
        "-s".to_owned(),
        plugin.service.clone(),
    ];
    if request.allow_interaction {
        args.push("-i".to_owned());
    }
    if request.request_new {
        args.push("-r".to_owned());
    }
    if plugin.supports_hints {
        for hint in &request.hints {
            args.push("-t".to_owned());
            args.push(hint.clone());
        }
    }
    args
}

/// What is written to the dialog's stdin. Sorted, so it is deterministic.
pub fn dialog_input(data: &HashMap<String, String>, secrets: &HashMap<String, String>) -> String {
    let mut input = String::new();
    let mut data: Vec<_> = data.iter().collect();
    data.sort();
    for (key, value) in data {
        input.push_str(&format!("DATA_KEY={key}\nDATA_VAL={value}\n\n"));
    }
    let mut secrets: Vec<_> = secrets.iter().collect();
    secrets.sort();
    for (key, value) in secrets {
        input.push_str(&format!("SECRET_KEY={key}\nSECRET_VAL={value}\n\n"));
    }
    input.push_str("DONE\n\n");
    input
}

/// Collects `key\nvalue\n` pairs until the empty line that ends them.
/// Returns `None` until that line has been seen.
#[derive(Debug, Default)]
pub struct OutputParser {
    pending_key: Option<String>,
    secrets: HashMap<String, String>,
}

impl OutputParser {
    pub fn line(&mut self, line: &str) -> Option<HashMap<String, String>> {
        match self.pending_key.take() {
            Some(key) => {
                self.secrets.insert(key, line.to_owned());
                None
            }
            None if line.is_empty() => Some(std::mem::take(&mut self.secrets)),
            None => {
                self.pending_key = Some(line.to_owned());
                None
            }
        }
    }
}

#[derive(Debug)]
pub enum DialogOutcome {
    Secrets(HashMap<String, String>),
    Cancelled,
    Failed(String),
}

/// Runs the plugin's dialog. Killed when the returned future is dropped,
/// e.g. when NetworkManager cancels the request.
pub async fn run(plugin: &VpnPlugin, request: &DialogRequest) -> DialogOutcome {
    let Some(program) = plugin.auth_dialog.as_ref() else {
        return DialogOutcome::Failed(format!("{} has no auth dialog", plugin.service));
    };
    let mut child = match Command::new(program)
        .args(dialog_args(request, plugin))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return DialogOutcome::Failed(format!("{}: {e}", program.display())),
    };
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return DialogOutcome::Failed("no pipes to the auth dialog".to_owned());
    };

    if let Err(e) = stdin
        .write_all(dialog_input(&request.data, &request.secrets).as_bytes())
        .await
    {
        return DialogOutcome::Failed(format!("writing to the auth dialog: {e}"));
    }

    let read = async {
        let mut lines = BufReader::new(stdout).lines();
        let mut parser = OutputParser::default();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(secrets) = parser.line(&line) {
                return Some(secrets);
            }
        }
        None
    };
    let secrets = match tokio::time::timeout(DIALOG_TIMEOUT, read).await {
        Ok(secrets) => secrets,
        Err(_) => return DialogOutcome::Failed("the auth dialog timed out".to_owned()),
    };

    // Lets the dialog exit
    let _ = stdin.write_all(b"QUIT\n\n").await;
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;

    match (secrets, status) {
        (Some(secrets), _) => DialogOutcome::Secrets(secrets),
        (None, Ok(Ok(status))) if !status.success() => DialogOutcome::Cancelled,
        // Nothing printed and a clean exit: the secrets are already saved
        (None, _) => DialogOutcome::Secrets(HashMap::new()),
    }
}

/// The short name of a VPN service ("openvpn" for
/// "org.freedesktop.NetworkManager.openvpn")
pub fn short_name(service: &str) -> &str {
    service
        .strip_prefix("org.freedesktop.NetworkManager.")
        .unwrap_or(service)
}

/// The package that installs the plugin for a VPN service, named the way
/// the distribution in `/etc/os-release` names it.
pub fn plugin_package(service: &str, os_release: &str) -> String {
    let field = |key: &str| {
        os_release
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .map(|v| v.trim_matches('"').to_lowercase())
            .unwrap_or_default()
    };
    let ids = format!("{} {}", field("ID"), field("ID_LIKE"));
    let has = |id: &str| ids.split_whitespace().any(|i| i == id);
    let name = short_name(service);
    if has("arch") || has("artix") {
        format!("networkmanager-{name}")
    } else if has("debian") || has("ubuntu") {
        format!("network-manager-{name}")
    } else if has("fedora") || has("rhel") || has("suse") || has("opensuse") {
        format!("NetworkManager-{name}")
    } else {
        format!("NetworkManager {name} plugin")
    }
}

/// The `vpn.service-type` of saved VPN connections, by UUID
pub async fn service_types(uuids: Vec<String>) -> HashMap<String, String> {
    let mut types = HashMap::new();
    let Ok(conn) = zbus::Connection::system().await else {
        return types;
    };
    for uuid in uuids {
        let Ok(reply) = conn
            .call_method(
                Some("org.freedesktop.NetworkManager"),
                "/org/freedesktop/NetworkManager/Settings",
                Some("org.freedesktop.NetworkManager.Settings"),
                "GetConnectionByUuid",
                &(uuid.as_str(),),
            )
            .await
        else {
            continue;
        };
        let Ok(path) = reply
            .body()
            .deserialize::<zbus::zvariant::OwnedObjectPath>()
        else {
            continue;
        };
        let Ok(reply) = conn
            .call_method(
                Some("org.freedesktop.NetworkManager"),
                &path,
                Some("org.freedesktop.NetworkManager.Settings.Connection"),
                "GetSettings",
                &(),
            )
            .await
        else {
            continue;
        };
        let Ok(settings) = reply
            .body()
            .deserialize::<HashMap<String, HashMap<String, zbus::zvariant::OwnedValue>>>()
        else {
            continue;
        };
        if let Some(service) = settings
            .get("vpn")
            .and_then(|vpn| vpn.get("service-type"))
            .and_then(|v| v.try_clone().ok())
            .and_then(|v| String::try_from(v).ok())
        {
            types.insert(uuid, service);
        }
    }
    types
}

/// Of saved VPNs with these service types, the ones whose plugin is not
/// installed, with the package to install
pub fn missing_plugins(
    service_types: &HashMap<String, String>,
    installed: &HashMap<String, VpnPlugin>,
    os_release: &str,
) -> HashMap<String, String> {
    service_types
        .iter()
        .filter(|(_, service)| find_plugin(installed, service).is_none())
        .map(|(uuid, service)| (uuid.clone(), plugin_package(service, os_release)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENVPN: &str = "\
[VPN Connection]
name=openvpn
service=org.freedesktop.NetworkManager.openvpn
program=/usr/lib/nm-openvpn-service
supports-multiple-connections=true

[libnm]
plugin=libnm-vpn-plugin-openvpn.so

[GNOME]
auth-dialog=/usr/lib/nm-openvpn-auth-dialog
properties=libnm-openvpn-properties
supports-external-ui-mode=true
supports-hints=true
";

    fn openvpn() -> VpnPlugin {
        parse_plugin(OPENVPN).unwrap()
    }

    #[test]
    fn parses_plugin_keyfile() {
        assert_eq!(
            openvpn(),
            VpnPlugin {
                name: "openvpn".into(),
                service: "org.freedesktop.NetworkManager.openvpn".into(),
                auth_dialog: Some("/usr/lib/nm-openvpn-auth-dialog".into()),
                supports_hints: true,
            }
        );
    }

    #[test]
    fn plugin_without_dialog_or_hints() {
        let plugin = parse_plugin(
            "[VPN Connection]\nservice=org.freedesktop.NetworkManager.foo\n# comment\n[GNOME]\nauth-dialog=\n",
        )
        .unwrap();
        assert_eq!(plugin.name, "foo");
        assert_eq!(plugin.auth_dialog, None);
        assert!(!plugin.supports_hints);
    }

    #[test]
    fn keyfile_without_service_is_rejected() {
        assert_eq!(parse_plugin("[VPN Connection]\nname=x\n"), None);
        assert_eq!(parse_plugin(""), None);
    }

    #[test]
    fn keys_outside_their_section_are_ignored() {
        let plugin =
            parse_plugin("[Other]\nservice=wrong\n[VPN Connection]\nservice=right\n").unwrap();
        assert_eq!(plugin.service, "right");
    }

    #[test]
    fn finds_plugin_by_full_or_short_service() {
        let plugins = HashMap::from([(openvpn().service.clone(), openvpn())]);
        assert!(find_plugin(&plugins, "org.freedesktop.NetworkManager.openvpn").is_some());
        assert!(find_plugin(&plugins, "openvpn").is_some());
        assert!(find_plugin(&plugins, "org.freedesktop.NetworkManager.vpnc").is_none());
    }

    #[test]
    fn args_carry_flags_and_hints() {
        let request = DialogRequest {
            uuid: "u".into(),
            name: "Work".into(),
            allow_interaction: true,
            request_new: true,
            hints: vec!["x-dynamic-challenge-echo:challenge-response".into()],
            ..Default::default()
        };
        assert_eq!(
            dialog_args(&request, &openvpn()),
            [
                "-u",
                "u",
                "-n",
                "Work",
                "-s",
                "org.freedesktop.NetworkManager.openvpn",
                "-i",
                "-r",
                "-t",
                "x-dynamic-challenge-echo:challenge-response"
            ]
        );
    }

    #[test]
    fn hints_dropped_when_plugin_does_not_support_them() {
        let plugin = VpnPlugin {
            supports_hints: false,
            ..openvpn()
        };
        let request = DialogRequest {
            hints: vec!["password".into()],
            ..Default::default()
        };
        let args = dialog_args(&request, &plugin);
        assert!(!args.contains(&"-t".to_owned()));
        assert!(!args.contains(&"-i".to_owned()));
        assert!(!args.contains(&"-r".to_owned()));
    }

    #[test]
    fn input_lists_data_then_secrets_then_done() {
        let data = HashMap::from([
            ("remote".to_owned(), "vpn.example.com".to_owned()),
            ("connection-type".to_owned(), "password".to_owned()),
        ]);
        let secrets = HashMap::from([("password".to_owned(), "pw".to_owned())]);
        assert_eq!(
            dialog_input(&data, &secrets),
            "DATA_KEY=connection-type\nDATA_VAL=password\n\n\
             DATA_KEY=remote\nDATA_VAL=vpn.example.com\n\n\
             SECRET_KEY=password\nSECRET_VAL=pw\n\n\
             DONE\n\n"
        );
        assert_eq!(dialog_input(&HashMap::new(), &HashMap::new()), "DONE\n\n");
    }

    #[test]
    fn output_parser_collects_pairs_until_blank_line() {
        let mut parser = OutputParser::default();
        assert_eq!(parser.line("password"), None);
        assert_eq!(parser.line("hunter2"), None);
        assert_eq!(parser.line("challenge-response"), None);
        // An empty value is a value, not the end
        assert_eq!(parser.line(""), None);
        let secrets = parser.line("").unwrap();
        assert_eq!(secrets.len(), 2);
        assert_eq!(secrets["password"], "hunter2");
        assert_eq!(secrets["challenge-response"], "");
    }

    #[test]
    fn output_parser_immediate_blank_line_means_nothing_to_add() {
        let mut parser = OutputParser::default();
        assert_eq!(parser.line(""), Some(HashMap::new()));
    }

    /// Talks to a fake dialog script that echoes the protocol, to check the
    /// whole exchange including `QUIT`.
    #[tokio::test]
    async fn run_exchanges_with_a_dialog() {
        let dir = std::env::temp_dir().join(format!("nm-auth-dialog-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("dialog.sh");
        let log = dir.join("stdin.log");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 echo \"$@\" > '{log}.args'\n\
                 while read -r line; do echo \"$line\" >> '{log}'; [ \"$line\" = DONE ] && break; done\n\
                 printf 'password\\nfrom-dialog\\n\\n'\n\
                 while read -r line; do [ \"$line\" = QUIT ] && exit 0; done\n\
                 exit 3\n",
                log = log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();

        let plugin = VpnPlugin {
            auth_dialog: Some(script),
            ..openvpn()
        };
        let request = DialogRequest {
            uuid: "uuid-1".into(),
            name: "Work".into(),
            allow_interaction: true,
            data: HashMap::from([("remote".into(), "host".into())]),
            ..Default::default()
        };
        match run(&plugin, &request).await {
            DialogOutcome::Secrets(secrets) => assert_eq!(secrets["password"], "from-dialog"),
            other => panic!("unexpected {other:?}"),
        }
        let stdin = std::fs::read_to_string(&log).unwrap();
        assert!(stdin.contains("DATA_KEY=remote"));
        assert!(stdin.contains("DONE"));
        let args = std::fs::read_to_string(format!("{}.args", log.display())).unwrap();
        assert!(args.contains("-u uuid-1 -n Work"));
        assert!(args.contains("-i"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn run_reports_cancel_on_failed_exit() {
        let plugin = VpnPlugin {
            auth_dialog: Some("/bin/false".into()),
            ..openvpn()
        };
        assert!(matches!(
            run(&plugin, &DialogRequest::default()).await,
            DialogOutcome::Cancelled | DialogOutcome::Failed(_)
        ));
    }

    #[tokio::test]
    async fn run_reports_missing_program() {
        let plugin = VpnPlugin {
            auth_dialog: Some("/nonexistent/auth-dialog".into()),
            ..openvpn()
        };
        assert!(matches!(
            run(&plugin, &DialogRequest::default()).await,
            DialogOutcome::Failed(_)
        ));
    }

    /// The plugins installed on this machine parse.
    #[test]
    #[ignore = "reads the system's VPN plugins"]
    fn live_installed_plugins() {
        let plugins = installed_plugins();
        println!("{plugins:#?}");
        assert!(!plugins.is_empty());
        for plugin in plugins.values() {
            if let Some(dialog) = &plugin.auth_dialog {
                assert!(dialog.exists(), "{} missing", dialog.display());
            }
        }
    }

    #[test]
    fn package_names_per_distribution() {
        let s = "org.freedesktop.NetworkManager.openconnect";
        assert_eq!(short_name(s), "openconnect");
        assert_eq!(
            plugin_package(s, "ID=artix\n"),
            "networkmanager-openconnect"
        );
        assert_eq!(
            plugin_package(s, "ID=\"endeavouros\"\nID_LIKE=arch\n"),
            "networkmanager-openconnect"
        );
        assert_eq!(
            plugin_package(s, "ID=pop\nID_LIKE=\"ubuntu debian\"\n"),
            "network-manager-openconnect"
        );
        assert_eq!(
            plugin_package(s, "ID=fedora\n"),
            "NetworkManager-openconnect"
        );
        assert_eq!(
            plugin_package(s, "ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n"),
            "NetworkManager-openconnect"
        );
        assert_eq!(plugin_package(s, ""), "NetworkManager openconnect plugin");
        // IDs are matched whole, not as substrings
        assert_eq!(
            plugin_package(s, "ID=archlike\n"),
            "NetworkManager openconnect plugin"
        );
    }

    #[test]
    fn finds_missing_plugins() {
        let installed = HashMap::from([(openvpn().service.clone(), openvpn())]);
        let types = HashMap::from([
            (
                "a".to_owned(),
                "org.freedesktop.NetworkManager.openvpn".to_owned(),
            ),
            (
                "b".to_owned(),
                "org.freedesktop.NetworkManager.vpnc".to_owned(),
            ),
        ]);
        let missing = missing_plugins(&types, &installed, "ID=artix\n");
        assert_eq!(
            missing,
            HashMap::from([("b".to_owned(), "networkmanager-vpnc".to_owned())])
        );
    }

    /// The saved VPNs on this machine have readable service types.
    #[tokio::test]
    #[ignore = "reads the system's saved connections"]
    async fn live_service_types() {
        let output = std::process::Command::new("nmcli")
            .args(["-t", "-f", "UUID,TYPE", "connection", "show"])
            .output()
            .unwrap();
        let uuids: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|l| l.ends_with(":vpn"))
            .filter_map(|l| l.split(':').next().map(str::to_owned))
            .collect();
        let types = service_types(uuids.clone()).await;
        println!("{types:?}");
        assert_eq!(types.len(), uuids.len());
        let missing = missing_plugins(
            &types,
            &installed_plugins(),
            &std::fs::read_to_string("/etc/os-release").unwrap_or_default(),
        );
        println!("missing: {missing:?}");
    }
}
