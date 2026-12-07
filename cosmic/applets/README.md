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

## 3. Optional Online Pop!_OS `libcosmic` Panel Widget Integration

To compile full graphical COSMIC panel applets in an **online Pop!_OS 24.04** build environment (with `libcosmic`, `cosmic-panel`, and Wayland development headers available):

1. Vendor or add `libcosmic` (`cosmic::app`, `cosmic::applet`, `cosmic::iced`) under `[dependencies]` in each crate's `Cargo.toml` (gated behind an optional Cargo feature such as `libcosmic-gui` so offline `cargo test` continues to pass without network access).
2. Keep all telemetry parsing (`collect_net_state`, `collect_status`, `format_panel_badge`, `format_status_pill`, `build_htp_anon_command`) in the existing pure-Rust stdlib library functions.
3. Wrap the telemetry state structs inside a `cosmic::Application` (`cosmic::applet::core::Window`) subscription that polls on a 2–5 second ticker and invokes `htp-anon.sh` via user confirmation for OpSec killswitch / Tor / MAC toggles.
4. Install the resulting `.desktop` files (`com.htpos.CosmicAppletNet.desktop`, `com.htpos.CosmicAppletStatus.desktop`) into `/usr/share/applications/` and register their App IDs in COSMIC Panel settings.
