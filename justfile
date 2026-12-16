rootdir := ''
prefix := '/usr'

# Release build of the applet and the editor
build:
    cargo build --release --locked

# Installs into rootdir (default: the system); the same files as the packages
install:
    install -Dm0755 target/release/cosmic-applet-network-plus {{ rootdir }}{{ prefix }}/bin/cosmic-applet-network-plus
    install -Dm0755 target/release/cosmic-connection-editor {{ rootdir }}{{ prefix }}/bin/cosmic-connection-editor
    install -Dm0644 data/io.github.ilikehamradio.CosmicAppletNetworkPlus.desktop {{ rootdir }}{{ prefix }}/share/applications/io.github.ilikehamradio.CosmicAppletNetworkPlus.desktop
    install -Dm0644 cosmic-applet-network-plus/data/icons/scalable/apps/io.github.ilikehamradio.CosmicAppletNetworkPlus-symbolic.svg {{ rootdir }}{{ prefix }}/share/icons/hicolor/scalable/apps/io.github.ilikehamradio.CosmicAppletNetworkPlus-symbolic.svg
    install -Dm0644 cosmic-connection-editor/data/io.github.ilikehamradio.CosmicConnectionEditor.desktop {{ rootdir }}{{ prefix }}/share/applications/io.github.ilikehamradio.CosmicConnectionEditor.desktop
    install -Dm0755 cosmic-connection-editor/data/nm-connection-editor-shim {{ rootdir }}{{ prefix }}/share/cosmic-connection-editor/nm-connection-editor
