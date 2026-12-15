"""Files generated from settings for the build chroot and the rescue system."""

from __future__ import annotations

from typing import TYPE_CHECKING
import shlex

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from .config import (
        BashSettings,
        DracutSettings,
        ImageSettings,
        PortageSettings,
        Repository,
        SSHHost,
    )

__all__ = (
    'LOGIN_HOOK',
    'SSH_KEYGEN_UNIT',
    'autologin_dropin',
    'bashrc',
    'dig_wrapper',
    'dracut_conf',
    'esp_read_only_dropin',
    'loader_conf',
    'make_conf',
    'memtest_entry',
    'package_file',
    'repos_conf',
    'ssh_config',
    'sysctl_conf',
)

SSH_KEYGEN_UNIT = """[Unit]
Description=Generate SSH host keys (sshd is not started)
Before=getty.target sshd.service

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A

[Install]
WantedBy=multi-user.target
"""
"""systemd unit that creates SSH host keys at boot.

:meta hide-value:
"""
LOGIN_HOOK = """# Offer to load the vault on the first interactive root login of each boot.
case $- in
*i*) eval "$(tatsh-rescue rescue login)" ;;
*) ;;
esac
"""
"""``/etc/profile.d`` script of the rescue system.

:meta hide-value:
"""
_FUNCTIONS = r"""
lll() {
    local f
    for f in "${1:-.}"/* "${1:-.}"/.*; do
        [[ -L ${f} ]] && printf '%s\n' "${f#./}"
    done
    return 0
}
man() {
    env \
        LESS_TERMCAP_mb=$'\e[1;31m' \
        LESS_TERMCAP_md=$'\e[1;31m' \
        LESS_TERMCAP_me=$'\e[0m' \
        LESS_TERMCAP_se=$'\e[0m' \
        LESS_TERMCAP_so=$'\e[1;44;33m' \
        LESS_TERMCAP_ue=$'\e[0m' \
        LESS_TERMCAP_us=$'\e[1;32m' \
        man "$@"
}
alias drop-privs='systemd-run --quiet --pty --wait --collect -p DynamicUser=yes \
-p PrivateTmp=yes --setenv=HOME=/tmp --working-directory=/tmp bash'
"""


def _words(values: Iterable[str]) -> str:
    return ' '.join(values)


def _indented(body: str) -> str:
    return '\n'.join(
        f'    {line}' if line.strip() else '' for line in body.strip('\n').splitlines()
    )


def make_conf(portage: PortageSettings, jobs: int) -> str:
    """
    Write ``make.conf``.

    Parameters
    ----------
    portage : PortageSettings
        Portage settings.
    jobs : int
        Parallel jobs for ``MAKEOPTS``.

    Returns
    -------
    str
        File contents.
    """
    values = {
        'COMMON_FLAGS': portage.common_flags,
        'CFLAGS': '${COMMON_FLAGS}',
        'CXXFLAGS': '${COMMON_FLAGS}',
        'FCFLAGS': '${COMMON_FLAGS}',
        'FFLAGS': '${COMMON_FLAGS}',
        'FEATURES': portage.features,
        'USE': portage.use,
        'INSTALL_MASK': _words(portage.install_mask),
        'EMERGE_DEFAULT_OPTS': portage.emerge_default_opts,
        'MAKEOPTS': f'-j{jobs} -l{jobs}',
        **portage.make_conf,
    }
    return ''.join(f'{key}="{value}"\n' for key, value in values.items())


def package_file(entries: Mapping[str, str]) -> str:
    """
    Write a ``package.*`` file (one atom and its values per line).

    Parameters
    ----------
    entries : Mapping[str, str]
        Atom to values.

    Returns
    -------
    str
        File contents.
    """
    return ''.join(f'{atom} {value}\n' for atom, value in sorted(entries.items()))


def repos_conf(repositories: Iterable[Repository]) -> str:
    """
    Write ``repos.conf`` sections for added repositories.

    Parameters
    ----------
    repositories : Iterable[Repository]
        Repositories.

    Returns
    -------
    str
        File contents.
    """
    return '\n'.join(
        f'[{r.name}]\nlocation = /var/db/repos/{r.name}\nsync-type = {r.sync_type}\n'
        f'sync-uri = {r.sync_uri}\nauto-sync = yes\n'
        for r in repositories
    )


def dracut_conf(dracut: DracutSettings) -> str:
    """
    Write ``dracut.conf``.

    Parameters
    ----------
    dracut : DracutSettings
        dracut settings.

    Returns
    -------
    str
        File contents.
    """
    lines = [f'hostonly="{"yes" if dracut.hostonly else "no"}"', f'compress="{dracut.compress}"']
    for key, values in (
        ('add_dracutmodules', dracut.add_modules),
        ('omit_dracutmodules', dracut.omit_modules),
        ('add_drivers', dracut.add_drivers),
        ('omit_drivers', dracut.omit_drivers),
    ):
        if values:
            lines.append(f'{key}+=" {_words(values)} "')
    lines.extend(f'{key}="{value}"' for key, value in sorted(dracut.extra.items()))
    return ''.join(f'{line}\n' for line in lines)


def sysctl_conf(image: ImageSettings) -> str | None:
    """
    Write the console log level setting.

    Parameters
    ----------
    image : ImageSettings
        Image settings.

    Returns
    -------
    str | None
        File contents, or :py:data:`None` to retain the kernel default.
    """
    if image.console_loglevel is None:
        return None
    return f'kernel.printk = {image.console_loglevel} 4 1 3\n'


def autologin_dropin(image: ImageSettings) -> str | None:
    """
    Write the ``getty@`` drop-in for automatic login.

    Parameters
    ----------
    image : ImageSettings
        Image settings.

    Returns
    -------
    str | None
        File contents, or :py:data:`None` when automatic login is off.
    """
    if not image.autologin:
        return None
    return (
        '[Service]\nExecStart=\n'
        f'ExecStart=-/sbin/agetty --autologin {image.autologin_user} --noclear %I $TERM\n'
    )


def esp_read_only_dropin(image: ImageSettings) -> str | None:
    """
    Write the ``boot.mount`` drop-in that mounts the drive's ESP read-only.

    Parameters
    ----------
    image : ImageSettings
        Image settings.

    Returns
    -------
    str | None
        File contents, or :py:data:`None` when the ESP stays writable.
    """
    if not image.esp_read_only:
        return None
    return '[Mount]\nOptions=ro,nosuid,nodev,noexec,nosymfollow,fmask=0177,dmask=0077\n'


def ssh_config(hosts: Iterable[SSHHost]) -> str | None:
    """
    Write SSH client ``Host`` blocks.

    Parameters
    ----------
    hosts : Iterable[SSHHost]
        Host blocks.

    Returns
    -------
    str | None
        File contents, or :py:data:`None` when there are no blocks.
    """
    blocks = [
        f'Host {" ".join(h.patterns)}\n'
        + ''.join(f'    {key} {value}\n' for key, value in h.options.items())
        for h in hosts
    ]
    return '\n'.join(blocks) or None


def bashrc(bash: BashSettings) -> str:
    """
    Write the interactive bash settings (``/etc/bash/bashrc.d``).

    ``drop-privs`` (an unprivileged shell as a throwaway user), ``lll`` (list symbolic links), and
    ``man`` with colours are always defined. Functions from the settings follow the aliases.

    Parameters
    ----------
    bash : BashSettings
        Bash settings.

    Returns
    -------
    str
        File contents.
    """
    lines = [f'alias {name}={shlex.quote(value)}' for name, value in sorted(bash.aliases.items())]
    lines.extend(
        f'{name}() {{\n{_indented(body)}\n}}' for name, body in sorted(bash.functions.items())
    )
    lines.extend(f'set -o {option}' for option in bash.set_options)
    lines.extend(
        f'export {name}={shlex.quote(value)}' for name, value in sorted(bash.environment.items())
    )
    if bash.shopt:
        lines.append(f'shopt -s {_words(bash.shopt)}')
    lines.extend(
        f'bind {shlex.quote(f"set {name} {value}")}'
        for name, value in sorted(bash.readline.items())
    )
    lines.extend(f'bind {binding}' for binding in bash.bindings)
    return '# shellcheck shell=bash\n' + _FUNCTIONS.lstrip() + ''.join(f'{x}\n' for x in lines)


def dig_wrapper() -> str:
    """
    Write the ``dig`` stand-in that calls ``tatsh-rescue rescue dig``.

    Returns
    -------
    str
        File contents.
    """
    return '#!/bin/sh\nexec tatsh-rescue rescue dig "$@"\n'


def loader_conf(image: ImageSettings) -> str:
    """
    Write systemd-boot's ``loader.conf``.

    Parameters
    ----------
    image : ImageSettings
        Image settings.

    Returns
    -------
    str
        File contents.
    """
    return f'timeout {image.boot_menu_timeout}\neditor no\nconsole-mode keep\n'


def memtest_entry() -> str:
    """
    Write the systemd-boot entry for memtest86+.

    Returns
    -------
    str
        File contents.
    """
    return 'title Memtest86+\nefi /EFI/memtest86+/memtest.efi\n'
