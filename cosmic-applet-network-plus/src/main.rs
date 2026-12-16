const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> cosmic::iced::Result {
    tracing_subscriber::fmt().with_env_filter("warn").init();
    let _ = tracing_log::LogTracer::init();

    tracing::info!("Starting network applet with version {VERSION}");

    cosmic_applet_network_plus::run()
}
