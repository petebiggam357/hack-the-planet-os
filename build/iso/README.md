# Hack the Planet OS — Live & Installable ISO Pipeline (`v0.0.1-alpha`)

Builds bootable UEFI (`systemd-boot` + `kernelstub`) Pop!_OS 24.04 LTS (`noble`) ISOs powered by the declarative manifests in `manifests/`.

## Flavors & Architectures

| Command | Output Artifact | Target |
| :--- | :--- | :--- |
| `./build-iso.sh --flavor core --arch amd64 --dry-run` | `htp-os-0.0.1-alpha-core-amd64.iso` | Lean ~4.5 GB amd64 ISO |
| `./build-iso.sh --flavor core --arch amd64-nvidia --dry-run` | `htp-os-0.0.1-alpha-core-amd64-nvidia.iso` | Lean ~5.0 GB NVIDIA CUDA ISO |
| `./build-iso.sh --flavor full --arch amd64 --dry-run` | `htp-os-0.0.1-alpha-full-amd64.iso` | Air-gap ~11.0 GB ISO (5 toolboxes + local GGUF) |
| `./build-iso.sh --flavor full --arch amd64-nvidia --dry-run` | `htp-os-0.0.1-alpha-full-amd64-nvidia.iso` | Air-gap ~11.5 GB NVIDIA workstation ISO |
| `./build-iso.sh --flavor core --arch arm64 --dry-run` | `htp-os-0.0.1-alpha-core-arm64.iso` | Lean ~4.2 GB UEFI ARM64 ISO |
| `./build-iso.sh --flavor full --arch arm64 --dry-run` | `htp-os-0.0.1-alpha-full-arm64.iso` | Air-gap ~10.5 GB UEFI ARM64 ISO |

## Bootloader Policy
- Uses **UEFI `systemd-boot` + `kernelstub`** matching Pop!_OS 24.04 standards.
- Packages are installed via **APT + Flatpak** only (`snapd` is omitted).
