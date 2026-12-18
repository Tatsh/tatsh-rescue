<!-- markdownlint-configure-file {"MD024": { "siblings_only": true } } -->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.1/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [unreleased]

## [0.0.1] - 2026-12-18

### Added

- `build` creates a verified Gentoo stage3 chroot, packages, a dm-verity root image, a unified
  kernel image, systemd-boot, and memtest86+. The recovery key signs the unified kernel image,
  systemd-boot, and memtest86+. Every file in the image is generated from settings, and this program
  is installed into the image. The image supports systemd only.
- `write` writes the rescue layout to a USB drive or the test image, with in-place updates that do
  not change the vault. The drive is found by its partition names, and copies made with `dd` work
  the same.
- `sync-vault` saves the recovery material of the current machine into the vault, with Wi-Fi
  passwords from KWallet and this program as a single file.
- `bundle` builds this program into one static file with PyInstaller (on the system Python) and
  staticx, removing run paths from libraries with patchelf first. It runs on x86-64 Linux systems
  without Python, and `sync-vault` copies it into the vault.
- `update` builds, then writes (and optionally syncs) the rescue drive.
- `write`, `sync-vault`, and `update` take `--image` to use the test image in place of a USB drive.
- `build`, `write`, `sync-vault`, and `update` rehearse (run the checks and list the steps) unless
  `--apply` is given.
- `vault mount`, `vault unmount`, and `vault store-passphrase` manage the vault, with optional
  keyring passphrases.
- `secureboot keys`, `secureboot reset`, and `secureboot find-keys` manage shared Secure Boot keys.
- `secureboot append-kek` appends a pinned certificate (the Microsoft KEK 2K CA 2023 by default) to
  the KEK of a machine with a machine-specific PK.
- `ssh-key` creates the passphrase-protected SSH key of the rescue drive and exports its public
  key.
- `rescue load`, `rescue login`, `rescue vault open`, `rescue vault close`, `rescue dig`, and
  `rescue selftest` work in the running rescue system.
- `vm test` runs a Secure Boot boot test and the self-test in QEMU (OVMF, the default) or
  VirtualBox (`vm.backend`, `--backend`). `--no-hidden` (implied by `--debug`) shows the machine in
  a window, and the vault prompt of the login hook is declined.
- `-d` and `--debug` work after any command or group.
- `known-hosts`, `drives`, `config`, and `manifest` commands.
- Bash script files from `image.bash.files` appended to the bash settings of the rescue system.
- Step checklist with a spinner on a terminal, and time limits for commands that can stop
  responding.
- Settings from defaults, `config.toml`, and command-line options.
- Python 3.11 to 3.14.

[unreleased]: https://github.com/Tatsh/tatsh-rescue/compare/v0.0.1...HEAD
[0.0.1]: https://github.com/Tatsh/tatsh-rescue/releases/tag/v0.0.1
