# Hack the Planet OS — Multi-Arch ARM64 Targets (`v0.0.1-alpha`)

`htp-os` supports three first-class ARM64 deployment paths from the same manifest tree (`manifests/flavors.yaml`):

1. **Standard UEFI ARM64 ISO (`core-arm64`, `full-arm64`)**: Built via `build/iso/build-iso.sh --arch arm64` using UEFI `systemd-boot` for Apple Silicon VMs (UTM, Parallels, VMware Fusion) and ARM64 workstations.
2. **Raspberry Pi 5 Drop-Box (`rpi5-arm64`)**: Built via `build/arm64/build-rpi5.sh` outputting a compressed `.img.xz` SD-card image with `rpi-uboot`, `htp-box-net`, `htp-box-web`, and `cpu-lite` AI tier.
3. **NVIDIA Jetson Edge AI (`jetson-arm64`)**: Provisioned via `build/arm64/setup-jetson.sh` on JetPack CUDA systems with `htp-box-ai` and `jetson-cuda` 7B–8B quantized models.
