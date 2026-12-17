# tatsh-rescue

<!-- WISWA-GENERATED-README:START -->

[![Python versions](https://img.shields.io/pypi/pyversions/tatsh-rescue.svg?color=blue&logo=python&logoColor=white)](https://www.python.org/)
[![PyPI - Version](https://img.shields.io/pypi/v/tatsh-rescue)](https://pypi.org/project/tatsh-rescue/)
[![GitHub tag (with filter)](https://img.shields.io/github/v/tag/Tatsh/tatsh-rescue)](https://github.com/Tatsh/tatsh-rescue/tags)
[![License](https://img.shields.io/github/license/Tatsh/tatsh-rescue)](https://github.com/Tatsh/tatsh-rescue/blob/master/LICENSE.txt)
[![GitHub commits since latest release (by SemVer including pre-releases)](https://img.shields.io/github/commits-since/Tatsh/tatsh-rescue/v0.0.0/master)](https://github.com/Tatsh/tatsh-rescue/compare/v0.0.0...master)
[![CodeQL](https://github.com/Tatsh/tatsh-rescue/actions/workflows/codeql.yml/badge.svg)](https://github.com/Tatsh/tatsh-rescue/actions/workflows/codeql.yml)
[![QA](https://github.com/Tatsh/tatsh-rescue/actions/workflows/qa.yml/badge.svg)](https://github.com/Tatsh/tatsh-rescue/actions/workflows/qa.yml)
[![Tests](https://github.com/Tatsh/tatsh-rescue/actions/workflows/tests.yml/badge.svg)](https://github.com/Tatsh/tatsh-rescue/actions/workflows/tests.yml)
[![Coverage Status](https://coveralls.io/repos/github/Tatsh/tatsh-rescue/badge.svg?branch=master)](https://coveralls.io/github/Tatsh/tatsh-rescue?branch=master)
[![Dependabot](https://img.shields.io/badge/Dependabot-enabled-blue?logo=dependabot)](https://github.com/dependabot)
[![Documentation Status](https://readthedocs.org/projects/tatsh-rescue/badge/?version=latest)](https://tatsh-rescue.readthedocs.org/?badge=latest)
[![mypy](https://www.mypy-lang.org/static/mypy_badge.svg)](https://mypy-lang.org/)
[![uv](https://img.shields.io/badge/uv-261230?logo=astral)](https://docs.astral.sh/uv/)
[![Pydantic](https://img.shields.io/badge/Pydantic-black?logo=pydantic)](https://pypi.org/project/pydantic/)
[![pytest](https://img.shields.io/badge/pytest-zz?logo=Pytest&labelColor=black&color=black)](https://docs.pytest.org/en/stable/)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Downloads](https://static.pepy.tech/badge/tatsh-rescue/month)](https://pepy.tech/project/tatsh-rescue)
[![Stargazers](https://img.shields.io/github/stars/Tatsh/tatsh-rescue?logo=github&style=flat)](https://github.com/Tatsh/tatsh-rescue/stargazers)
[![pre-commit.ci status](https://results.pre-commit.ci/badge/github/Tatsh/tatsh-rescue/master.svg)](https://results.pre-commit.ci/latest/github/Tatsh/tatsh-rescue/master)
[![Prettier](https://img.shields.io/badge/Prettier-black?logo=prettier)](https://prettier.io/)

[![@Tatsh](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fpublic.api.bsky.app%2Fxrpc%2Fapp.bsky.actor.getProfile%2F%3Factor=did%3Aplc%3Auq42idtvuccnmtl57nsucz72&query=%24.followersCount&label=Follow+%40Tatsh&logo=bluesky&style=social)](https://bsky.app/profile/Tatsh.bsky.social)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Tatsh-black?logo=buymeacoffee)](https://buymeacoffee.com/Tatsh)
[![Libera.Chat](https://img.shields.io/badge/Libera.Chat-Tatsh-black?logo=liberadotchat)](irc://irc.libera.chat/Tatsh)
[![Mastodon Follow](https://img.shields.io/mastodon/follow/109370961877277568?domain=hostux.social&style=social)](https://hostux.social/@Tatsh)
[![Patreon](https://img.shields.io/badge/Patreon-Tatsh2-F96854?logo=patreon)](https://www.patreon.com/Tatsh2)

<!-- WISWA-GENERATED-README:STOP -->

Build, write, maintain, and test a signed Gentoo and systemd rescue drive with an encrypted key
vault.

`tatsh-rescue` builds a small Gentoo rescue system, protects its root file system with dm-verity,
and signs the boot chain for Secure Boot with a dedicated recovery key. It writes the system to a
USB drive that also has a LUKS-encrypted vault, and fills the vault with the recovery material of
each machine: LUKS headers, partition tables, Secure Boot keys, SSH host keys, the etckeeper
history, and Wi-Fi profiles with passwords from KWallet. It creates shared Secure Boot keys and
moves each machine to them. A QEMU (or VirtualBox) test boots the drive with the Secure Boot keys
of the current machine and runs a self-test inside the rescue system.

The generated rescue system supports systemd only. Packages, Portage and dracut options, bash
settings, SSH hosts, key names, and paths all come from the configuration file. Copy the drive
with `dd` to make a spare.

## Installation

From a checkout of the repository:

```shell
uv tool install .
```

## Examples

List the USB drives that are plugged in. Drives with the rescue layout are marked:

```shell
tatsh-rescue drives
```

Create the shared Secure Boot keys once, on the seeding machine:

```shell
tatsh-rescue secureboot keys --apply
```

Build the rescue system, then write the drive and save this machine into its vault. Without
`--apply`, each step only runs its checks and lists what it would do:

```shell
tatsh-rescue update --sync-vault --apply
```

Boot the drive in QEMU with Secure Boot and run the self-test:

```shell
tatsh-rescue vm test /dev/sdb
```

Mount the vault on a running machine, read-only, with the passphrase from the keyring:

```shell
tatsh-rescue vault mount --read-only --keyring
```

Commands that need root run themselves through `sudo`. On a terminal, long commands display a
checklist of steps. Add `-d` to any command for debug logs.

## Documentation

The guide covers installation, configuration, maintenance, Secure Boot keys, the rescue system,
and testing, and includes a reference for every command and setting. Build it with
`yarn gen-docs` and open `docs/_build/html/index.html`.
