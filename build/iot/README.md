# Hack the Planet OS — Headless `iot-nano` Sub-1 GB Builder (`v0.0.1-alpha`)

Builds ultra-lean, zero-desktop headless IoT drop-box, hardware security, firmware triage, and Blue Team edge sensor images from `manifests/iot-nano.yaml` and `manifests/flavors.yaml`.

## Super-Small Flavors

| Flavor ID | Arch | Format | Bootloader | Size Budget | Toolbox & AI Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `iot-arm64` | `arm64` | `.img.xz` | `rpi-uboot` | **0.85 GB** (~850 MB) | `htp-box-iot`, `edge-nano` |
| `iot-amd64` | `amd64` | `.iso` | `systemd-boot` | **0.90 GB** (~900 MB) | `htp-box-iot`, `edge-nano` |

## Package Groups (`manifests/iot-nano.yaml`)

- **`hardware_bus`**: `minicom`, `picocom`, `openocd`, `flashrom`, `i2c-tools`, `spi-tools`, `sigrok-cli`, `esptool`
- **`iot_protocols`**: `mosquitto-clients`, `bluez`, `nmap`, `tcpdump`, `socat`, `tshark`, `can-utils`
- **`firmware_triage`**: `binwalk`, `squashfs-tools`, `mtd-utils`, `u-boot-tools`
- **`iot_blue_sensor`**: `nftables`, `wireguard-tools`, `yara`, `auditd`

## Usage

```bash
# Validate and preview the arm64 sub-900 MB build plan (safe default: --dry-run)
./build/iot/build-iot.sh --arch arm64 --dry-run

# Stage a non-root offline-safe iot-arm64 workspace tree
./build/iot/build-iot.sh --arch arm64 --prepare-tree build/out/iot-arm64

# Stage a non-root offline-safe iot-amd64 workspace tree
./build/iot/build-iot.sh --arch amd64 --prepare-tree build/out/iot-amd64
```

### Staged Output Layout (`--prepare-tree DIR`)

- `htp-flavor.env` & `rootfs/etc/htp-os/htp-flavor.env`
- `manifests/iot-nano.yaml` & `rootfs/usr/share/htp-os/manifests/iot-nano.yaml`
- `boot/cmdline-headless.txt` (serial console + `multi-user.target`)
- `etc/systemd/system/htp-iot-sensor.service` (hardened systemd unit)
- `etc/nftables.d/htp-iot-drop.nft` (fail-closed drop-box/sensor firewall policy)
- `toolboxes/htp-box-iot.yaml` & `etc/htp-os/toolboxes/htp-box-iot.yaml`
