# Network+ for COSMIC

A network applet for the [COSMIC](https://system76.com/cosmic) panel, and
**cosmic-connection-editor**, a window for a connection's settings in detail.
It installs next to COSMIC's own applets and replaces nothing: add it to the
panel in place of the stock Network applet.

> [!NOTE]
> Unofficial: not made or supported by System76. It began as COSMIC's network
> applet ([pop-os/cosmic-applets](https://github.com/pop-os/cosmic-applets))
> and is reworked from there.

## The applet

- **Disconnect on every connection**: wired, Wi-Fi, VPN, WireGuard and
  mobile. It changes to Cancel while a connection is still coming up.
- **No "Connected" before it is.** Each connection shows its real stage
  (connecting, waiting for a password, getting an address, …) until
  NetworkManager reports it connected, and why it failed if it does. VPNs get
  five minutes for an MFA step.
- **VPN logins that work.** The applet is NetworkManager's secret agent: VPNs
  use their plugin's own login dialog (one-time codes and push challenges
  work), passwords are kept in your keyring the way GNOME keeps them, and a
  missing VPN plugin is named with the package to install.
- **Notifications** for connecting, disconnecting and failures, with a switch
  in the popup; a captive-portal banner with a Sign In button; a warning when
  a connection has no internet.
- **Details** for each connection: addresses, gateway, DNS, link speed,
  frequency and channel, security, BSSID, and a live traffic graph. Buttons to
  configure it, share a Wi-Fi network as a QR code, or forget it.
- **Hotspot, wired profiles and mobile broadband**: a hotspot switch when the
  Wi-Fi card can host one; a choice of saved wired connections; a mobile
  broadband switch, saved carrier connections, and SIM PIN/PUK unlocking.
- Wi-Fi networks sorted by signal, a search box for long lists, and
  rescanning while the popup is open.

## cosmic-connection-editor

Edits one connection the way nm-connection-editor does, in a COSMIC window:
general settings (connect automatically, priority, metered, all users or just
you, device), Ethernet and Wi-Fi (network name, mode, band, hidden, MTU,
cloned MAC), Wi-Fi security and where its password is kept, IPv4 and IPv6
(method, addresses, gateway, DNS including DNS over TLS, search domains,
routes, "use only for resources on its network", IPv6 privacy), WireGuard
and its peers, VPN plugin settings, and mobile broadband. Only what you change
is written back; everything else, and every saved password and key, stays as
it was.

Run it with no arguments for a list of connections, or with `--edit=<UUID>`
for one; the applet's Configure button opens it. For what it does not edit
(802.1X/Enterprise, bonds and bridges, each VPN plugin's own page), its
**Advanced…** button opens nm-connection-editor at the same connection.

### Using it from COSMIC Settings

COSMIC Settings runs `nm-connection-editor` to edit a connection. To have it
open cosmic-connection-editor instead, put the shim that comes with the
package ahead of the real one on your PATH:

```sh
sudo install -m755 /usr/share/cosmic-connection-editor/nm-connection-editor /usr/local/bin/nm-connection-editor
```

It sends `--edit=<UUID>` to cosmic-connection-editor and everything else
(such as creating a connection) to the real `/usr/bin/nm-connection-editor`;
without cosmic-connection-editor installed it always runs the real one. Undo
with `sudo rm /usr/local/bin/nm-connection-editor`.

## Install

Download the package for your distro from the
[latest release](../../releases/latest) and install it:

| Distro | File | Install |
| --- | --- | --- |
| Arch, Artix, CachyOS | `cosmic-applet-network-plus-*-x86_64.pkg.tar.zst` | `sudo pacman -U cosmic-applet-network-plus-*.pkg.tar.zst` |
| Pop!_OS, Ubuntu 24.04+ | `cosmic-applet-network-plus_*_amd64.deb` | `sudo apt install ./cosmic-applet-network-plus_*_amd64.deb` |
| Fedora | `cosmic-applet-network-plus-*.x86_64.rpm` | `sudo dnf install ./cosmic-applet-network-plus-*.x86_64.rpm` |

Then add it to the panel: **Settings → Desktop → Panel → Applets**, remove
**Network**, and add **Network+**. Install `zenity` too if you want VPN
password and MFA prompts in a dialog of their own.

Removing the package and adding Network back undoes it all.

## How releases are built, and how to check them

Packages are built from this repository's source by the
[Packages](.github/workflows/packages.yml) workflow on GitHub's runners;
nothing is built or uploaded from a personal machine. It builds once on
Ubuntu 24.04, packages that build for each distro, and installs every package
on Arch, Artix, CachyOS, Ubuntu 24.04 and Fedora before publishing. Pushing a
tag `v<version>` publishes a release; every push to `master` runs the same
builds and checks.

Every release has a `SHA256SUMS` file and GitHub build provenance
attestations:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify cosmic-applet-network-plus-*.pkg.tar.zst --repo ilikehamradio/cosmic-applet-network-plus
```

## Building

```sh
just build
sudo just install
```

Needs Rust (through rustup; `rust-toolchain.toml` names the version), `just`,
and the development files for libxkbcommon and Wayland. `cargo test
--workspace` runs the tests; `-- --include-ignored` adds those that use the
running NetworkManager, keyring and notification service.

## Why this isn't a pull request upstream

It was written with AI assistance, and COSMIC's contribution rules don't
accept AI-generated code.

## License

GPL-3.0-only, as the COSMIC applets it began from. See [LICENSE](LICENSE).
