# Hack the Planet OS (htp-os) v0.0.1-alpha
# Packer HCL2 skeleton for VirtualBox (.ova) and QEMU/KVM (.qcow2) appliance builds.

packer {
  required_version = ">= 1.9.0"
  required_plugins {
    virtualbox = {
      source  = "github.com/hashicorp/virtualbox"
      version = ">= 1.0.5"
    }
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.0.10"
    }
  }
}

variable "htp_version" {
  type    = string
  default = "0.0.1-alpha"
}

variable "iso_url" {
  type    = string
  default = "../out/htp-os-0.0.1-alpha-full-amd64.iso"
}

variable "iso_checksum" {
  type    = string
  default = "none"
}

source "virtualbox-iso" "htp_vbox" {
  vm_name              = "htp-os-${var.htp_version}-amd64"
  guest_os_type        = "Ubuntu_64"
  firmware             = "efi"
  cpus                 = 4
  memory               = 8192
  disk_size            = 49152
  iso_url              = var.iso_url
  iso_checksum         = var.iso_checksum
  ssh_username         = "htp"
  ssh_password         = "htp-change-me"
  ssh_timeout          = "25m"
  shutdown_command     = "echo 'htp-change-me' | sudo -S shutdown -P now"
  format               = "ova"
  output_directory     = "../out/vbox"
  vboxmanage = [
    ["modifyvm", "{{.Name}}", "--graphicscontroller", "vmsvga"],
    ["modifyvm", "{{.Name}}", "--vram", "128"]
  ]
}

source "qemu" "htp_qemu" {
  vm_name          = "htp-os-${var.htp_version}-amd64.qcow2"
  efi_boot         = true
  cpus             = 4
  memory           = 8192
  disk_size        = "48G"
  format           = "qcow2"
  accelerator      = "kvm"
  iso_url          = var.iso_url
  iso_checksum     = var.iso_checksum
  ssh_username     = "htp"
  ssh_password     = "htp-change-me"
  ssh_timeout      = "25m"
  shutdown_command = "echo 'htp-change-me' | sudo -S shutdown -P now"
  output_directory = "../out/qemu"
}

build {
  name    = "htp-appliances"
  sources = [
    "source.virtualbox-iso.htp_vbox",
    "source.qemu.htp_qemu",
  ]

  provisioner "shell" {
    inline = [
      "echo 'Provisioning Hack the Planet OS v${var.htp_version} VM appliance...'",
      "sudo apt-get update && sudo apt-get install -y --no-install-recommends virtualbox-guest-utils spice-vdagent qemu-guest-agent || true"
    ]
  }
}
