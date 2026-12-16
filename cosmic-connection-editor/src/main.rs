// SPDX-License-Identifier: GPL-3.0-or-later

//! `cosmic-connection-editor [--edit=UUID | --edit UUID | UUID]`
//!
//! Opens the connection given, or the list of connections. `--edit=` is
//! what nm-connection-editor takes, so either can be launched the same way.

use cosmic_connection_editor::{
    app::{App, Flags},
    localize,
};

fn usage() -> ! {
    println!("Usage: cosmic-connection-editor [--edit=UUID]");
    println!("Edits a NetworkManager connection; with no UUID, lists them.");
    std::process::exit(0);
}

fn parse(args: &[String]) -> Result<Flags, String> {
    let mut flags = Flags::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let uuid = match arg.as_str() {
            "-h" | "--help" => usage(),
            "-e" | "--edit" => args.next().cloned().ok_or("--edit needs a UUID")?,
            other => match other.strip_prefix("--edit=") {
                Some(uuid) => uuid.to_owned(),
                None if !other.starts_with('-') => other.to_owned(),
                None => return Err(format!("unknown option {other}")),
            },
        };
        flags.uuid = Some(uuid);
    }
    Ok(flags)
}

fn main() -> cosmic::iced::Result {
    tracing_subscriber::fmt::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flags = match parse(&args) {
        Ok(flags) => flags,
        Err(e) => {
            eprintln!("cosmic-connection-editor: {e}");
            std::process::exit(2);
        }
    };
    localize::localize();
    let settings = cosmic::app::Settings::default()
        .size(cosmic::iced::Size::new(820.0, 680.0))
        .size_limits(
            cosmic::iced::Limits::NONE
                .min_width(480.0)
                .min_height(360.0),
        );
    cosmic::app::run::<App>(settings, flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(args: &[&str]) -> Result<Option<String>, String> {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        parse(&args).map(|f| f.uuid)
    }

    #[test]
    fn arguments() {
        assert_eq!(uuid(&[]), Ok(None));
        assert_eq!(uuid(&["--edit=abc"]), Ok(Some("abc".into())));
        assert_eq!(uuid(&["--edit", "abc"]), Ok(Some("abc".into())));
        assert_eq!(uuid(&["-e", "abc"]), Ok(Some("abc".into())));
        assert_eq!(uuid(&["abc"]), Ok(Some("abc".into())));
        assert!(uuid(&["--edit"]).is_err());
        assert!(uuid(&["--frobnicate"]).is_err());
    }
}
