# Hack the Planet OS COSMIC Applets (`v0.0.1-alpha`)

This Cargo workspace provides two zero-external-crate, pure-Rust standard library telemetry engines and CLI backends for the Pop!_OS 24.04 COSMIC panel:

| Crate | Purpose | Telemetry Sources |
| :--- | :--- | :--- |
| [`cosmic-applet-htp-net`](cosmic-applet-htp-net/src/main.rs) | OpSec network status badge & `htp-anon.sh` toggle command builder | `/sys/class/net` (`wg*`/`tun*`, locally-administered MAC bit), `/proc/net/tcp` (Tor SOCKS `127.0.0.1:9050`) |
| [`cosmic-applet-htp-status`](cosmic-applet-htp-status/src/main.rs) | Active engagement scope, AI Air-Gap state, RAM & GPU VRAM telemetry | `$HTP_ENGAGEMENTS_DIR/.active`, `scope.yaml`, `/proc/meminfo`, optional `nvidia-smi` CSV |

---

## 1. Offline Stdlib Telemetry Builds & Tests

Both crates compile and pass unit tests **100% offline** using only `std` (zero external `crates.io` dependencies in `Cargo.toml` / `Cargo.lock`):

```bash
# Run all 16 Rust unit tests offline
cargo test --manifest-path cosmic/applets/Cargo.toml

# Build optimized release binaries offline
cargo build --release --offline --manifest-path cosmic/applets/Cargo.toml
```

### Runtime CLI Flags

```bash
# OpSec Network Telemetry
./cosmic/applets/target/release/cosmic-applet-htp-net --panel
./cosmic/applets/target/release/cosmic-applet-htp-net --json
./cosmic/applets/target/release/cosmic-applet-htp-net --sysfs /sys/class/net --cmd killswitch-on

# Engagement & GPU VRAM Telemetry
./cosmic/applets/target/release/cosmic-applet-htp-status --panel
./cosmic/applets/target/release/cosmic-applet-htp-status --json
./cosmic/applets/target/release/cosmic-applet-htp-status --engagements-dir ~/.local/share/htp-os/engagements --no-gpu
```

---

## 2. Offline `.deb` Packaging (`build-debs.sh`)

[`cosmic/packaging/build-debs.sh`](../packaging/build-debs.sh) packages the compiled release binaries, XDG `.desktop` entries (`desktop/*.desktop`), `cosmic/opsec/htp-anon.sh`, COSMIC cyber-dark theme (`cosmic/theme/htp-dark.ron`), COSMIC Greeter config (`cosmic/greeter/htp-greeter.ron`), and Plymouth boot splash (`cosmic/plymouth/htp-os/`) into `htp-cosmic-applets_<version>_<arch>.deb` (default version `0.0.1-alpha`). Pass `--version` or set `HTP_VERSION` to stamp another version; the release workflow sets this from the git tag:

```bash
# Preview staged Debian payload (safe --dry-run default)
./cosmic/packaging/build-debs.sh --dry-run

# Build the .deb artifact without installing anything onto the host
./cosmic/packaging/build-debs.sh --out-dir build/out --execute
```

Staged package payload paths inside the `.deb`:
- `/usr/bin/cosmic-applet-htp-net`
- `/usr/bin/cosmic-applet-htp-status`
- `/usr/libexec/htp-os/htp-anon.sh`
- `/usr/share/applications/com.htpos.CosmicAppletNet.desktop`
- `/usr/share/applications/com.htpos.CosmicAppletStatus.desktop`
- `/usr/share/htp-os/theme/htp-dark.ron`
- `/usr/share/htp-os/greeter/htp-greeter.ron`
- `/usr/share/plymouth/themes/htp-os/{htp-os.plymouth,htp-os.script}`

---

## 3. Native `libcosmic` Wayland GUI Applets & Interactive Popover IPC

Two layers provide full COSMIC panel UI integration:

1. **Offline-safe `--features cosmic-gui` (`cosmic_gui.rs`)**: Compiles and passes tests **100% offline** (`cargo test --manifest-path cosmic/applets/Cargo.toml --features cosmic-gui --offline`), adding Wayland panel IPC frames, `NetPopoverModel` / `StatusPopoverModel` JSON builders, and allowlisted `handle_panel_action_request` validation (never accepting arbitrary shell commands).
2. **Online native `libcosmic` workspace ([`libcosmic-native/`](libcosmic-native/Cargo.toml))**: Standalone `cosmic::Application` Wayland binaries (`cosmic-applet-htp-net-gui` and `cosmic-applet-htp-status-gui`) rendering interactive COSMIC panel pills, `autosize` Wayland popovers, and togglers backed by `/usr/bin/cosmic-applet-htp-{net,status} --json` and `/usr/libexec/htp-os/htp-anon.sh`. Build & bundle them into the `.deb` in an online Pop!_OS 24.04 environment via:

```bash
./cosmic/packaging/build-debs.sh --with-libcosmic --out-dir build/out --execute
```
