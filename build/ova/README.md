# Hack the Planet OS — VirtualBox `.ova` & QEMU `.qcow2` Builds (`v0.0.1-alpha`)

Packer template (`htp-vbox.pkr.hcl`) for generating ready-to-import VM appliances from the `full-amd64` ISO:
- **VirtualBox (`vbox-ova-amd64`)**: EFI firmware, VMSVGA graphics, `virtualbox-guest-utils`, exported as `.ova`.
- **QEMU/KVM (`qemu-qcow2-amd64`)**: EFI firmware, KVM acceleration, `qemu-guest-agent` + `spice-vdagent`, exported as `.qcow2`.

## Usage
```bash
packer init build/ova/htp-vbox.pkr.hcl
packer validate build/ova/htp-vbox.pkr.hcl
```
