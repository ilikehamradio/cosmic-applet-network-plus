// SPDX-License-Identifier: GPL-3.0-or-later

//! The editor window: a page per part of the connection, in a nav bar.

use std::path::Path;

use cosmic::{
    Application, ApplicationExt, Element,
    app::{Core, Task},
    iced::{Alignment, Length},
    widget::{
        self, button, column, dropdown, icon, nav_bar, row, settings, text, text_input, toggler,
    },
};

use crate::{
    change::{self, Change, IpChange, WgChange},
    fl,
    form::{
        BANDS, Form, IpForm, Kind, Metered, PRIVACY, Page, Problem, SecretStore, Security,
        WIFI_MODES,
    },
    ip::Family,
    nm::{self, Loaded, Nm, Summary},
};

pub const APP_ID: &str = "io.github.ilikehamradio.CosmicConnectionEditor";
const ADVANCED_EDITOR: &str = "/usr/bin/nm-connection-editor";

#[derive(Debug, Clone, Default)]
pub struct Flags {
    /// The connection to open; the list when none
    pub uuid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
    Idle,
    Saving,
    Saved,
    Failed(String),
}

struct Editor {
    uuid: String,
    loaded: Loaded,
    base: Form,
    form: Form,
    problems: Vec<Problem>,
    status: Status,
    /// Up or coming up: saved changes take effect on reconnecting
    active: bool,
    show_secrets: bool,
}

enum Screen {
    Loading,
    List(Vec<Summary>),
    Edit(Box<Editor>),
    Failed(String),
}

#[derive(Debug, Clone)]
pub enum Message {
    Listed(Result<Vec<Summary>, String>),
    Open(String),
    Loaded(String, Result<Loaded, String>),
    Back,
    Change(Change),
    Save,
    Saved(Result<bool, String>),
    Revert,
    Reconnect,
    Reconnected(Result<(), String>),
    AskDelete,
    CancelDelete,
    Delete,
    Deleted(Result<(), String>),
    Advanced,
    ToggleSecrets,
}

pub struct App {
    core: Core,
    nav: nav_bar::Model,
    screen: Screen,
    /// Opened from the list, so Back returns to it
    from_list: bool,
    confirm_delete: bool,
}

fn user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_default()
}

fn list_task() -> Task<Message> {
    cosmic::task::future(async {
        let result = match Nm::new().await {
            Ok(nm) => nm.list().await,
            Err(e) => Err(e),
        };
        Message::Listed(result)
    })
}

fn load_task(uuid: String) -> Task<Message> {
    cosmic::task::future(async move {
        let result = match Nm::new().await {
            Ok(nm) => nm.load(&uuid).await,
            Err(e) => Err(e),
        };
        Message::Loaded(uuid, result)
    })
}

/// The page that comes first among those with problems
fn first_problem_page(pages: &[Page], problems: &[Problem]) -> Option<Page> {
    pages
        .iter()
        .copied()
        .find(|page| problems.iter().any(|p| p.page == *page))
}

fn type_label(connection_type: &str) -> String {
    match connection_type {
        "802-3-ethernet" => fl!("type-ethernet"),
        "802-11-wireless" => fl!("type-wifi"),
        "wireguard" => fl!("type-wireguard"),
        "vpn" => fl!("type-vpn"),
        "gsm" | "cdma" => fl!("type-mobile"),
        "bridge" => fl!("type-bridge"),
        "bond" => fl!("type-bond"),
        "vlan" => fl!("type-vlan"),
        "loopback" => fl!("type-loopback"),
        other => other.to_owned(),
    }
}

fn type_icon(connection_type: &str) -> &'static str {
    match connection_type {
        "802-11-wireless" => "network-wireless-symbolic",
        "wireguard" | "vpn" => "network-vpn-symbolic",
        "gsm" | "cdma" => "network-cellular-symbolic",
        _ => "network-wired-symbolic",
    }
}

fn method_label(method: &str) -> String {
    match method {
        "auto" => fl!("method-auto"),
        "dhcp" => fl!("method-dhcp"),
        "manual" => fl!("method-manual"),
        "link-local" => fl!("method-link-local"),
        "shared" => fl!("method-shared"),
        "disabled" => fl!("method-disabled"),
        "ignore" => fl!("method-ignore"),
        other => other.to_owned(),
    }
}

fn wifi_mode_label(mode: &str) -> String {
    match mode {
        "infrastructure" => fl!("mode-client"),
        "ap" => fl!("mode-hotspot"),
        "adhoc" => fl!("mode-adhoc"),
        other => other.to_owned(),
    }
}

fn band_label(band: &str) -> String {
    match band {
        "" => fl!("band-auto"),
        "a" => fl!("band-a"),
        "bg" => fl!("band-bg"),
        other => other.to_owned(),
    }
}

fn security_label(security: &Security) -> String {
    match security {
        Security::Open => fl!("security-open"),
        Security::WpaPsk => fl!("security-wpa-psk"),
        Security::Sae => fl!("security-sae"),
        Security::Owe => fl!("security-owe"),
        Security::Other(key_mgmt) => fl!("security-other", value = key_mgmt.as_str()),
    }
}

fn metered_label(metered: Metered) -> String {
    match metered {
        Metered::Auto => fl!("metered-auto"),
        Metered::Yes => fl!("metered-yes"),
        Metered::No => fl!("metered-no"),
    }
}

fn store_label(store: SecretStore) -> String {
    match store {
        SecretStore::AllUsers => fl!("store-all-users"),
        SecretStore::ThisUser => fl!("store-this-user"),
        SecretStore::Ask => fl!("store-ask"),
    }
}

fn privacy_label(privacy: i32) -> String {
    match privacy {
        0 => fl!("privacy-off"),
        1 => fl!("privacy-prefer-public"),
        2 => fl!("privacy-prefer-temporary"),
        _ => fl!("privacy-default"),
    }
}

fn edit(change: Change) -> Message {
    Message::Change(change)
}

/// A text field in a settings row
fn field<'a>(
    placeholder: impl Into<std::borrow::Cow<'a, str>>,
    value: &'a str,
    on_input: impl Fn(String) -> Change + 'a,
) -> Element<'a, Message> {
    text_input(placeholder, value)
        .on_input(move |s| edit(on_input(s)))
        .width(Length::Fixed(280.0))
        .into()
}

fn remove_button<'a>(message: Message) -> Element<'a, Message> {
    button::icon(icon::from_name("edit-delete-symbolic"))
        .tooltip(fl!("remove"))
        .on_press(message)
        .into()
}

fn add_button<'a>(label: String, message: Message) -> Element<'a, Message> {
    button::text(label)
        .leading_icon(icon::from_name("list-add-symbolic"))
        .on_press(message)
        .into()
}

fn choice<'a>(
    labels: Vec<String>,
    selected: Option<usize>,
    on_select: impl Fn(usize) -> Change + Send + Sync + 'static,
) -> Element<'a, Message> {
    dropdown(labels, selected, move |i| edit(on_select(i))).into()
}

impl Editor {
    fn new(uuid: String, loaded: Loaded) -> Self {
        let base = Form::from_settings(&loaded.settings);
        Self {
            uuid,
            form: base.clone(),
            base,
            loaded,
            problems: Vec::new(),
            status: Status::Idle,
            active: false,
            show_secrets: false,
        }
    }

    fn changed(&self) -> bool {
        self.form.is_changed(&self.base)
    }

    fn secret<'a>(
        &'a self,
        placeholder: String,
        value: &'a str,
        on_input: impl Fn(String) -> Change + 'a,
    ) -> Element<'a, Message> {
        widget::secure_input(
            placeholder,
            value,
            Some(Message::ToggleSecrets),
            !self.show_secrets,
        )
        .on_input(move |s| edit(on_input(s)))
        .width(Length::Fixed(280.0))
        .into()
    }

    fn general(&self) -> Element<'_, Message> {
        let f = &self.form;
        let metered: Vec<String> = Metered::ALL.iter().map(|m| metered_label(*m)).collect();
        let metered_at = Metered::ALL.iter().position(|m| *m == f.metered);
        let mut section = settings::section()
            .add(settings::item(
                fl!("name"),
                field("", &f.name, Change::Name),
            ))
            .add(settings::item(
                fl!("autoconnect"),
                toggler(f.autoconnect).on_toggle(|on| edit(Change::Autoconnect(on))),
            ))
            .add(settings::item(
                fl!("priority"),
                field("0", &f.priority, Change::Priority),
            ))
            .add(settings::item(
                fl!("all-users"),
                toggler(f.all_users).on_toggle(|on| edit(Change::AllUsers(on))),
            ))
            .add(settings::item(
                fl!("metered"),
                choice(metered, metered_at, Change::Metered),
            ));
        if !matches!(f.kind, Kind::Vpn(_) | Kind::WireGuard) {
            section = section.add(settings::item(
                fl!("interface"),
                field(fl!("interface-any"), &f.interface, Change::Interface),
            ));
        }
        let mut col = column::with_capacity(2).push(section).spacing(16);
        if let Kind::Other(connection_type) = &f.kind {
            col = col.push(text::caption(fl!(
                "other-kind",
                kind = type_label(connection_type)
            )));
        }
        col.into()
    }

    fn device(&self, title: String) -> settings::Section<'_, Message> {
        let f = &self.form;
        settings::section()
            .title(title)
            .add(settings::item(
                fl!("mtu"),
                field(fl!("automatic"), &f.mtu, Change::Mtu),
            ))
            .add(settings::item(
                fl!("cloned-mac"),
                field(fl!("cloned-mac-hint"), &f.cloned_mac, Change::ClonedMac),
            ))
    }

    fn ethernet(&self) -> Element<'_, Message> {
        self.device(fl!("page-ethernet")).into()
    }

    fn wifi(&self) -> Element<'_, Message> {
        let f = &self.form;
        let base = &self.base;
        let modes = change::options(WIFI_MODES, &base.wifi_mode);
        let mode_at = change::position(&modes, &f.wifi_mode);
        let bands = change::options(BANDS, &base.band);
        let band_at = change::position(&bands, &f.band);
        let network = settings::section()
            .add(settings::item(
                fl!("ssid"),
                field("", &f.ssid, Change::Ssid),
            ))
            .add(settings::item(
                fl!("mode"),
                choice(
                    modes.iter().map(|m| wifi_mode_label(m)).collect(),
                    mode_at,
                    Change::WifiMode,
                ),
            ))
            .add(settings::item(
                fl!("band"),
                choice(
                    bands.iter().map(|b| band_label(b)).collect(),
                    band_at,
                    Change::Band,
                ),
            ))
            .add(settings::item(
                fl!("hidden"),
                toggler(f.hidden).on_toggle(|on| edit(Change::Hidden(on))),
            ));
        column::with_capacity(2)
            .push(network)
            .push(self.device(fl!("device")))
            .spacing(16)
            .into()
    }

    fn security(&self) -> Element<'_, Message> {
        let f = &self.form;
        let options = change::security_options(&self.base);
        let at = options.iter().position(|s| *s == f.security);
        let mut section = settings::section().add(settings::item(
            fl!("page-security"),
            choice(
                options.iter().map(security_label).collect(),
                at,
                Change::Security,
            ),
        ));
        if f.security.has_password() {
            let stores: Vec<String> = SecretStore::ALL.iter().map(|s| store_label(*s)).collect();
            let store_at = SecretStore::ALL.iter().position(|s| *s == f.psk_store);
            section = section.add(settings::item(
                fl!("password-store"),
                choice(stores, store_at, Change::PskStore),
            ));
            if f.psk_store != SecretStore::Ask {
                section = section.add(settings::item(
                    fl!("password"),
                    self.secret(String::new(), &f.psk, Change::Psk),
                ));
            }
        }
        let mut col = column::with_capacity(2).push(section).spacing(16);
        if let Security::Other(_) = f.security {
            col = col.push(text::caption(fl!("security-advanced")));
        }
        col.into()
    }

    fn ip(&self, family: Family) -> Element<'_, Message> {
        let (ip, base): (&IpForm, &IpForm) = match family {
            Family::V4 => (&self.form.ipv4, &self.base.ipv4),
            Family::V6 => (&self.form.ipv6, &self.base.ipv6),
        };
        let ipc = move |change: IpChange| Change::Ip(family, change);
        let methods = change::method_options(base);
        let method_at = change::position(&methods, &ip.method);
        let mut general = settings::section().add(settings::item(
            fl!("method"),
            choice(
                methods.iter().map(|m| method_label(m)).collect(),
                method_at,
                move |i| Change::Ip(family, IpChange::Method(i)),
            ),
        ));
        if family == Family::V6 {
            let labels: Vec<String> = PRIVACY.iter().map(|p| privacy_label(*p)).collect();
            let at = PRIVACY.iter().position(|p| *p == ip.privacy);
            general = general.add(settings::item(
                fl!("privacy"),
                choice(labels, at, |i| Change::Ip(Family::V6, IpChange::Privacy(i))),
            ));
        }
        general = general
            .add(settings::item(
                fl!("never-default"),
                toggler(ip.never_default)
                    .on_toggle(move |on| edit(ipc(IpChange::NeverDefault(on)))),
            ))
            .add(settings::item(
                fl!("may-fail"),
                toggler(ip.may_fail).on_toggle(move |on| edit(ipc(IpChange::MayFail(on)))),
            ));

        let placeholder = match family {
            Family::V4 => "192.168.1.10/24",
            Family::V6 => "fd00::10/64",
        };
        let mut addresses = settings::section().title(fl!("addresses"));
        for (i, address) in ip.addresses.iter().enumerate() {
            addresses = addresses.add(
                row::with_children([
                    text_input(placeholder, address.as_str())
                        .on_input(move |s| edit(ipc(IpChange::Address(i, s))))
                        .width(Length::Fill)
                        .into(),
                    remove_button(edit(ipc(IpChange::RemoveAddress(i)))),
                ])
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        addresses = addresses
            .add(settings::item(
                fl!("gateway"),
                field("", &ip.gateway, move |s| ipc(IpChange::Gateway(s))),
            ))
            .add(add_button(
                fl!("add-address"),
                edit(ipc(IpChange::AddAddress)),
            ));

        let dns = settings::section()
            .title(fl!("dns"))
            .add(settings::item(
                fl!("dns-servers"),
                field(fl!("list-hint"), &ip.dns, move |s| ipc(IpChange::Dns(s))),
            ))
            .add(settings::item(
                fl!("dns-search"),
                field(fl!("list-hint"), &ip.search, move |s| {
                    ipc(IpChange::Search(s))
                }),
            ))
            .add(settings::item(
                fl!("ignore-auto-dns"),
                toggler(ip.ignore_auto_dns)
                    .on_toggle(move |on| edit(ipc(IpChange::IgnoreAutoDns(on)))),
            ));

        let mut routes = settings::section().title(fl!("routes")).add(settings::item(
            fl!("route-metric"),
            field(fl!("automatic"), &ip.route_metric, move |s| {
                ipc(IpChange::RouteMetric(s))
            }),
        ));
        for (i, route) in ip.routes.iter().enumerate() {
            routes = routes.add(
                row::with_children([
                    text_input(fl!("route-dest"), route.dest.as_str())
                        .on_input(move |s| edit(ipc(IpChange::RouteDest(i, s))))
                        .width(Length::FillPortion(3))
                        .into(),
                    text_input(fl!("route-hop"), route.next_hop.as_str())
                        .on_input(move |s| edit(ipc(IpChange::RouteHop(i, s))))
                        .width(Length::FillPortion(3))
                        .into(),
                    text_input(fl!("route-metric-short"), route.metric.as_str())
                        .on_input(move |s| edit(ipc(IpChange::RouteMetricOf(i, s))))
                        .width(Length::FillPortion(1))
                        .into(),
                    remove_button(edit(ipc(IpChange::RemoveRoute(i)))),
                ])
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        routes = routes.add(add_button(fl!("add-route"), edit(ipc(IpChange::AddRoute))));

        column::with_capacity(4)
            .push(general)
            .push(addresses)
            .push(dns)
            .push(routes)
            .spacing(16)
            .into()
    }

    fn wireguard(&self) -> Element<'_, Message> {
        let wg = &self.form.wireguard;
        let interface = settings::section()
            .title(fl!("interface-section"))
            .add(settings::item(
                fl!("private-key"),
                self.secret(String::new(), &wg.private_key, |s| {
                    Change::Wg(WgChange::PrivateKey(s))
                }),
            ))
            .add(settings::item(
                fl!("listen-port"),
                field(fl!("automatic"), &wg.listen_port, |s| {
                    Change::Wg(WgChange::ListenPort(s))
                }),
            ))
            .add(settings::item(
                fl!("fwmark"),
                field(fl!("none"), &wg.fwmark, |s| Change::Wg(WgChange::Fwmark(s))),
            ))
            .add(settings::item(
                fl!("mtu"),
                field(fl!("automatic"), &self.form.mtu, Change::Mtu),
            ));
        let mut col = column::with_capacity(wg.peers.len() + 2)
            .push(interface)
            .spacing(16);
        for (i, peer) in wg.peers.iter().enumerate() {
            let section = settings::section()
                .title(fl!("peer", number = ((i + 1) as u64)))
                .add(settings::item(
                    fl!("public-key"),
                    field("", &peer.public_key, move |s| {
                        Change::Wg(WgChange::PeerKey(i, s))
                    }),
                ))
                .add(settings::item(
                    fl!("endpoint"),
                    field("vpn.example.com:51820", &peer.endpoint, move |s| {
                        Change::Wg(WgChange::PeerEndpoint(i, s))
                    }),
                ))
                .add(settings::item(
                    fl!("allowed-ips"),
                    field("0.0.0.0/0, ::/0", &peer.allowed_ips, move |s| {
                        Change::Wg(WgChange::PeerAllowed(i, s))
                    }),
                ))
                .add(settings::item(
                    fl!("keepalive"),
                    field(fl!("off"), &peer.keepalive, move |s| {
                        Change::Wg(WgChange::PeerKeepalive(i, s))
                    }),
                ))
                .add(settings::item(
                    fl!("preshared-key"),
                    self.secret(fl!("none"), &peer.preshared_key, move |s| {
                        Change::Wg(WgChange::PeerPsk(i, s))
                    }),
                ))
                .add(
                    button::destructive(fl!("remove-peer"))
                        .on_press(edit(Change::Wg(WgChange::RemovePeer(i)))),
                );
            col = col.push(section);
        }
        col.push(add_button(
            fl!("add-peer"),
            edit(Change::Wg(WgChange::AddPeer)),
        ))
        .into()
    }

    fn vpn(&self) -> Element<'_, Message> {
        let f = &self.form;
        let service = match &f.kind {
            Kind::Vpn(service) => service.as_str(),
            _ => "",
        };
        let mut data = settings::section().title(fl!("plugin-settings"));
        for (i, (key, val)) in f.vpn_data.iter().enumerate() {
            data = data.add(
                row::with_children([
                    text_input(fl!("key"), key.as_str())
                        .on_input(move |s| edit(Change::VpnKey(i, s)))
                        .width(Length::FillPortion(2))
                        .into(),
                    text_input(fl!("value"), val.as_str())
                        .on_input(move |s| edit(Change::VpnValue(i, s)))
                        .width(Length::FillPortion(3))
                        .into(),
                    remove_button(edit(Change::RemoveVpn(i))),
                ])
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        data = data.add(add_button(fl!("add-setting"), edit(Change::AddVpn)));
        column::with_capacity(3)
            .push(text::body(fl!("vpn-service", service = service)))
            .push(text::caption(fl!("vpn-plugin-note")))
            .push(data)
            .spacing(16)
            .into()
    }

    fn mobile(&self) -> Element<'_, Message> {
        let f = &self.form;
        let mut section = settings::section();
        if f.kind == Kind::Mobile("gsm".into()) {
            section = section.add(settings::item(
                fl!("apn"),
                field("", &f.mobile.apn, Change::Apn),
            ));
        }
        section
            .add(settings::item(
                fl!("username"),
                field("", &f.mobile.username, Change::Username),
            ))
            .add(settings::item(
                fl!("password"),
                self.secret(String::new(), &f.mobile.password, Change::MobilePassword),
            ))
            .into()
    }

    fn page(&self, page: Page) -> Element<'_, Message> {
        match page {
            Page::General => self.general(),
            Page::Ethernet => self.ethernet(),
            Page::Wifi => self.wifi(),
            Page::Security => self.security(),
            Page::WireGuard => self.wireguard(),
            Page::Vpn => self.vpn(),
            Page::Mobile => self.mobile(),
            Page::Ipv4 => self.ip(Family::V4),
            Page::Ipv6 => self.ip(Family::V6),
        }
    }

    /// Problems, and what saving did, above the page
    fn banner(&self, page: Page) -> Option<Element<'_, Message>> {
        if !self.problems.is_empty() {
            let mut col = column::with_capacity(self.problems.len() + 1).spacing(4);
            for problem in self.problems.iter().filter(|p| p.page == page) {
                col = col.push(text::body(problem.message.as_str()));
            }
            let elsewhere: Vec<String> = self
                .form
                .pages
                .iter()
                .filter(|p| **p != page && self.problems.iter().any(|q| q.page == **p))
                .map(|p| p.title())
                .collect();
            if !elsewhere.is_empty() {
                col = col.push(text::caption(fl!(
                    "problems-elsewhere",
                    pages = elsewhere.join(", ")
                )));
            }
            return Some(
                widget::container(
                    row::with_children([
                        icon::from_name("dialog-warning-symbolic").size(24).into(),
                        col.into(),
                    ])
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .class(cosmic::style::Container::Card)
                .padding(12)
                .width(Length::Fill)
                .into(),
            );
        }
        let message: Element<'_, Message> = match &self.status {
            Status::Saved if self.active => row::with_children([
                text::body(fl!("saved-reconnect"))
                    .width(Length::Fill)
                    .into(),
                button::standard(fl!("reconnect"))
                    .on_press(Message::Reconnect)
                    .into(),
            ])
            .spacing(12)
            .align_y(Alignment::Center)
            .into(),
            Status::Saved => text::body(fl!("saved")).into(),
            Status::Failed(error) => text::body(fl!("save-failed", error = error.as_str())).into(),
            Status::Idle | Status::Saving => return None,
        };
        Some(
            widget::container(message)
                .class(cosmic::style::Container::Card)
                .padding(12)
                .width(Length::Fill)
                .into(),
        )
    }
}

impl App {
    fn editor(&self) -> Option<&Editor> {
        match &self.screen {
            Screen::Edit(editor) => Some(editor),
            _ => None,
        }
    }

    fn editor_mut(&mut self) -> Option<&mut Editor> {
        match &mut self.screen {
            Screen::Edit(editor) => Some(editor),
            _ => None,
        }
    }

    fn current_page(&self) -> Page {
        self.nav
            .active_data::<Page>()
            .copied()
            .unwrap_or(Page::General)
    }

    fn show_page(&mut self, page: Page) {
        let id = self
            .nav
            .iter()
            .find(|id| self.nav.data::<Page>(*id) == Some(&page));
        if let Some(id) = id {
            self.nav.activate(id);
        }
    }

    fn fill_nav(&mut self, pages: &[Page]) {
        let keep = self.current_page();
        self.nav.clear();
        for page in pages {
            self.nav
                .insert()
                .text(page.title())
                .icon(icon::from_name(page.icon()).icon())
                .data(*page);
        }
        if pages.contains(&keep) {
            self.show_page(keep);
        } else {
            self.nav.activate_position(0);
        }
    }

    fn list_view<'a>(&'a self, list: &'a [Summary]) -> Element<'a, Message> {
        let mut section = settings::section().title(fl!("connections"));
        for summary in list {
            section = section.add(
                widget::mouse_area(
                    row::with_children([
                        icon::from_name(type_icon(&summary.connection_type))
                            .size(24)
                            .into(),
                        column::with_children([
                            text::body(summary.name.as_str()).into(),
                            text::caption(type_label(&summary.connection_type)).into(),
                        ])
                        .width(Length::Fill)
                        .into(),
                        icon::from_name("go-next-symbolic").size(16).into(),
                    ])
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .on_press(Message::Open(summary.uuid.clone())),
            );
        }
        widget::scrollable(widget::container(section).padding(24).max_width(800))
            .width(Length::Fill)
            .into()
    }

    fn open(&mut self, uuid: String) -> Task<Message> {
        self.screen = Screen::Loading;
        load_task(uuid)
    }
}

impl Application for App {
    type Executor = cosmic::executor::Default;
    type Flags = Flags;
    type Message = Message;
    const APP_ID: &'static str = APP_ID;

    fn core(&self) -> &Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn init(core: Core, flags: Flags) -> (Self, Task<Message>) {
        let mut app = Self {
            core,
            nav: nav_bar::Model::default(),
            screen: Screen::Loading,
            from_list: flags.uuid.is_none(),
            confirm_delete: false,
        };
        app.set_header_title(fl!("app-title"));
        let task = match flags.uuid {
            Some(uuid) => app.open(uuid),
            None => list_task(),
        };
        (app, task)
    }

    fn nav_model(&self) -> Option<&nav_bar::Model> {
        self.editor().map(|_| &self.nav)
    }

    fn on_nav_select(&mut self, id: nav_bar::Id) -> Task<Message> {
        self.nav.activate(id);
        Task::none()
    }

    fn header_start(&self) -> Vec<Element<'_, Message>> {
        if self.from_list && self.editor().is_some() {
            vec![
                button::icon(icon::from_name("go-previous-symbolic"))
                    .tooltip(fl!("all-connections"))
                    .on_press(Message::Back)
                    .into(),
            ]
        } else {
            Vec::new()
        }
    }

    fn header_end(&self) -> Vec<Element<'_, Message>> {
        let Some(editor) = self.editor() else {
            return Vec::new();
        };
        let changed = editor.changed();
        let saving = editor.status == Status::Saving;
        let mut items: Vec<Element<'_, Message>> = Vec::new();
        if Path::new(ADVANCED_EDITOR).exists() {
            items.push(
                button::text(fl!("advanced"))
                    .on_press_maybe((!changed).then_some(Message::Advanced))
                    .into(),
            );
        }
        items.push(
            button::icon(icon::from_name("edit-delete-symbolic"))
                .tooltip(fl!("delete"))
                .on_press(Message::AskDelete)
                .into(),
        );
        items.push(
            button::standard(fl!("revert"))
                .on_press_maybe((changed && !saving).then_some(Message::Revert))
                .into(),
        );
        items.push(
            button::suggested(fl!("save"))
                .on_press_maybe((changed && !saving).then_some(Message::Save))
                .into(),
        );
        items
    }

    fn dialog(&self) -> Option<Element<'_, Message>> {
        let editor = self.editor().filter(|_| self.confirm_delete)?;
        Some(
            widget::dialog()
                .title(fl!("delete-title", name = editor.base.name.as_str()))
                .body(fl!("delete-body"))
                .icon(icon::from_name("dialog-warning-symbolic").size(64))
                .primary_action(button::destructive(fl!("delete")).on_press(Message::Delete))
                .secondary_action(button::standard(fl!("cancel")).on_press(Message::CancelDelete))
                .into(),
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Listed(Ok(list)) => self.screen = Screen::List(list),
            Message::Listed(Err(e)) | Message::Deleted(Err(e)) => {
                self.screen = Screen::Failed(e);
            }
            Message::Open(uuid) => return self.open(uuid),
            Message::Loaded(uuid, Ok(loaded)) => {
                // A reload after saving keeps what saving said
                let (status, active) = match &self.screen {
                    Screen::Edit(old) if old.uuid == uuid => (old.status.clone(), old.active),
                    _ => (Status::Idle, false),
                };
                let mut editor = Editor::new(uuid, loaded);
                editor.status = status;
                editor.active = active;
                let pages = editor.form.pages.clone();
                let title = editor.base.name.clone();
                self.screen = Screen::Edit(Box::new(editor));
                self.fill_nav(&pages);
                self.set_header_title(title.clone());
                if let Some(id) = self.core.main_window_id() {
                    return self.set_window_title(title, id);
                }
            }
            Message::Loaded(_, Err(e)) => self.screen = Screen::Failed(e),
            Message::Back => {
                self.screen = Screen::Loading;
                self.set_header_title(fl!("app-title"));
                return list_task();
            }
            Message::Change(change) => {
                if let Some(editor) = self.editor_mut() {
                    change::apply(&mut editor.form, &editor.base, change);
                    // Problems are shown until the next save; fixed ones go
                    if !editor.problems.is_empty() {
                        editor.problems = editor.form.check(&editor.base);
                    }
                    if editor.status != Status::Saving {
                        editor.status = Status::Idle;
                    }
                }
            }
            Message::Save => {
                let current = self.current_page();
                let Some(editor) = self.editor_mut() else {
                    return Task::none();
                };
                match editor.form.apply(&editor.loaded.settings, &user()) {
                    Err(problems) => {
                        // Stay on this page if it has problems; else go to one
                        let jump = if problems.iter().any(|p| p.page == current) {
                            None
                        } else {
                            first_problem_page(&editor.form.pages, &problems)
                        };
                        editor.problems = problems;
                        if let Some(page) = jump {
                            self.show_page(page);
                        }
                    }
                    Ok(settings) => {
                        editor.problems.clear();
                        editor.status = Status::Saving;
                        let path = editor.loaded.path.clone();
                        let uuid = editor.uuid.clone();
                        return cosmic::task::future(async move {
                            let result = async {
                                let nm = Nm::new().await?;
                                nm.save(&path, &settings, nm::TO_DISK).await?;
                                nm.is_active(&uuid).await
                            }
                            .await;
                            Message::Saved(result)
                        });
                    }
                }
            }
            Message::Saved(result) => {
                let Some(editor) = self.editor_mut() else {
                    return Task::none();
                };
                match result {
                    Ok(active) => {
                        editor.status = Status::Saved;
                        editor.active = active;
                        let uuid = editor.uuid.clone();
                        // What NetworkManager made of it becomes the new base
                        return load_task(uuid);
                    }
                    Err(e) => editor.status = Status::Failed(e),
                }
            }
            Message::Revert => {
                if let Some(editor) = self.editor_mut() {
                    editor.form = editor.base.clone();
                    editor.problems.clear();
                    editor.status = Status::Idle;
                }
            }
            Message::Reconnect => {
                if let Some(editor) = self.editor_mut() {
                    editor.active = false;
                    let path = editor.loaded.path.clone();
                    return cosmic::task::future(async move {
                        let result = match Nm::new().await {
                            Ok(nm) => nm.reconnect(&path).await,
                            Err(e) => Err(e),
                        };
                        Message::Reconnected(result)
                    });
                }
            }
            Message::Reconnected(result) => {
                if let Some(editor) = self.editor_mut() {
                    editor.status = match result {
                        Ok(()) => Status::Idle,
                        Err(e) => Status::Failed(e),
                    };
                }
            }
            Message::AskDelete => self.confirm_delete = true,
            Message::CancelDelete => self.confirm_delete = false,
            Message::Delete => {
                self.confirm_delete = false;
                if let Some(editor) = self.editor() {
                    let path = editor.loaded.path.clone();
                    return cosmic::task::future(async move {
                        let result = match Nm::new().await {
                            Ok(nm) => nm.delete(&path).await,
                            Err(e) => Err(e),
                        };
                        Message::Deleted(result)
                    });
                }
            }
            Message::Deleted(Ok(())) => {
                if self.from_list {
                    return self.update(Message::Back);
                }
                std::process::exit(0);
            }
            Message::Advanced => {
                if let Some(editor) = self.editor() {
                    let mut command = std::process::Command::new(ADVANCED_EDITOR);
                    command.arg(format!("--edit={}", editor.uuid));
                    match command.spawn() {
                        // Reaped when it closes
                        Ok(mut child) => {
                            std::thread::spawn(move || child.wait());
                        }
                        Err(e) => {
                            if let Some(editor) = self.editor_mut() {
                                editor.status = Status::Failed(e.to_string());
                            }
                        }
                    }
                }
            }
            Message::ToggleSecrets => {
                if let Some(editor) = self.editor_mut() {
                    editor.show_secrets = !editor.show_secrets;
                }
            }
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Message> {
        let content: Element<'_, Message> = match &self.screen {
            Screen::Loading => widget::container(text::body(fl!("loading")))
                .center(Length::Fill)
                .into(),
            Screen::Failed(error) => widget::container(
                column::with_children([
                    icon::from_name("dialog-error-symbolic").size(48).into(),
                    text::body(fl!("load-failed")).into(),
                    text::caption(error.as_str()).into(),
                ])
                .spacing(12)
                .align_x(Alignment::Center),
            )
            .center(Length::Fill)
            .into(),
            Screen::List(list) => self.list_view(list),
            Screen::Edit(editor) => {
                let page = self.current_page();
                let mut col = column::with_capacity(2).spacing(16);
                if let Some(banner) = editor.banner(page) {
                    col = col.push(banner);
                }
                col = col.push(editor.page(page));
                widget::scrollable(widget::container(col).padding(24).max_width(800))
                    .width(Length::Fill)
                    .into()
            }
        };
        content
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_page_with_problems_is_shown() {
        let pages = [Page::General, Page::Wifi, Page::Security, Page::Ipv4];
        let problems = [
            Problem {
                page: Page::Ipv4,
                message: String::new(),
            },
            Problem {
                page: Page::Security,
                message: String::new(),
            },
        ];
        assert_eq!(first_problem_page(&pages, &problems), Some(Page::Security));
        assert_eq!(first_problem_page(&pages, &[]), None);
    }

    #[test]
    fn every_choice_has_a_label() {
        for method in crate::form::IPV4_METHODS
            .iter()
            .chain(crate::form::IPV6_METHODS)
        {
            assert_ne!(method_label(method), *method);
        }
        for mode in WIFI_MODES {
            assert_ne!(wifi_mode_label(mode), *mode);
        }
        for band in BANDS {
            assert!(!band_label(band).is_empty());
        }
        assert_eq!(method_label("mesh-thing"), "mesh-thing");
        for privacy in PRIVACY {
            assert!(!privacy_label(*privacy).is_empty());
        }
    }
}
