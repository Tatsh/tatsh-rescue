"""Commands for the rescue system itself: loading the vault, the login offer, and the self-test."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple
import logging
import shlex

import anyio

from .devices import block_devices
from .errors import CommandFailed, RescueError
from .kwallet import parse_profile
from .render import ROOT_ADDITIONS_DIR, ROOT_HOME
from .system import output, run, succeeds, time_limit

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Iterable

    from .config import Settings
    from .typing import LsblkDevice

__all__ = ('BOOT_PARTITION_VARIABLE', 'LOGIN_MARKER', 'NM_RUNTIME_DIR', 'ROOT_SSH_DIR', 'SSH_DIR',
           'CheckResult', 'LoadResult', 'boot_vault_partition', 'close_vault',
           'host_key_fingerprints', 'load_vault', 'offer_login', 'open_vault', 'selftest',
           'sshd_running', 'start_login')

log = logging.getLogger(__name__)

BOOT_PARTITION_VARIABLE = 'LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'
"""
systemd-boot variable with the partition UUID of the ESP it started from.

:meta hide-value:
"""
LOGIN_MARKER = Path('/run/tatsh-rescue-login.offered')
"""
Exists after the vault was offered once in this boot.

:meta hide-value:
"""
NM_RUNTIME_DIR = Path('/run/NetworkManager/system-connections')
"""
NetworkManager profiles in memory.

:meta hide-value:
"""
ROOT_SSH_DIR = Path('/root/.ssh')
"""
SSH directory of root.

:meta hide-value:
"""
SSH_DIR = Path('/etc/ssh')
"""
Directory with the SSH host keys.

:meta hide-value:
"""
_LOAD_MAP = 'rescue-load-vault'
_OPEN_MAP = 'rescue-vault'
_NMCLI_SECONDS = 30


class LoadResult(NamedTuple):
    """What ``rescue load`` put into memory."""

    known_hosts: tuple[str, ...]
    """Host key aliases written to ``known_hosts``."""
    skipped_profiles: tuple[str, ...]
    """Wi-Fi profiles without a stored password (not loaded)."""
    ssh_keys: tuple[str, ...]
    """SSH keys copied to ``/root/.ssh``."""
    wifi_profiles: int
    """Wi-Fi profiles loaded."""


class CheckResult(NamedTuple):
    """One self-test check."""

    name: str
    """Check name."""
    passed: bool
    """Whether it passed."""


def _children(devices: Iterable[LsblkDevice]) -> list[tuple[LsblkDevice, LsblkDevice]]:
    return [(disk, part) for disk in devices for part in disk.get('children', [])]


async def boot_vault_partition(settings: Settings) -> Path:
    """
    Find the vault partition of the drive this system booted from.

    The ESP is the partition systemd-boot started from (``LoaderDevicePartUUID``). Another rescue
    drive that is plugged in is never used.

    Parameters
    ----------
    settings : Settings
        Settings with the EFI variables directory and the vault label.

    Returns
    -------
    Path
        The vault partition.

    Raises
    ------
    RescueError
        If the system did not boot through systemd-boot or the drive does not have a vault.
    """
    variable = anyio.Path(settings.secure_boot.efivars_dir / BOOT_PARTITION_VARIABLE)
    if not await variable.is_file():
        msg = 'This system did not boot through systemd-boot (no LoaderDevicePartUUID).'
        raise RescueError(msg)
    esp_uuid = (await variable.read_bytes())[4:].decode('utf-16-le').strip('\0').lower()
    pairs = _children(await block_devices())
    disk = next((d for d, p in pairs if (p.get('partuuid') or '').lower() == esp_uuid), None)
    if disk is None:
        msg = f'No partition has the UUID {esp_uuid}.'
        raise RescueError(msg)
    for parent, part in pairs:
        if parent is disk and part['partlabel'] == settings.drives.vault_label:
            return Path(part['name'])
    msg = f'{disk["name"]} does not have a `{settings.drives.vault_label}` partition.'
    raise RescueError(msg)


@asynccontextmanager
async def _mounted_read_only(settings: Settings) -> AsyncGenerator[Path]:
    if await anyio.Path(f'/dev/mapper/{_OPEN_MAP}').exists():
        msg = 'The vault is open read-write. Run `tatsh-rescue rescue vault close` first.'
        raise RescueError(msg)
    part = await boot_vault_partition(settings)
    log.info('Opening the vault on `%s` read-only.', part)
    await run('cryptsetup', 'open', '--readonly', str(part), _LOAD_MAP, interactive=True)
    try:
        async with anyio.TemporaryDirectory() as mount_dir:
            await run('mount', '-o', 'ro', f'/dev/mapper/{_LOAD_MAP}', mount_dir)
            try:
                yield Path(mount_dir)
            finally:
                await run('umount', mount_dir)
    finally:
        await run('cryptsetup', 'close', _LOAD_MAP)


async def _load_wifi(vault: Path) -> tuple[int, list[str]]:
    target = anyio.Path(NM_RUNTIME_DIR)
    await target.mkdir(mode=0o700, parents=True, exist_ok=True)
    loaded = 0
    skipped: list[str] = []
    async for path in anyio.Path(vault / 'wifi').glob('*.nmconnection'):
        lines = (await path.read_text(encoding='utf-8')).splitlines(keepends=True)
        profile = parse_profile(lines, path.name)
        if profile.key_management == 'wpa-psk' and profile.psk is None:
            skipped.append(profile.name)
            continue
        dest = target / path.name
        await dest.write_text(''.join(
            line for line in lines if not line.startswith('permissions=')),
                              encoding='utf-8')
        await dest.chmod(0o600)
        loaded += 1
    if loaded:
        with time_limit(_NMCLI_SECONDS, 'nmcli connection reload'):
            await run('nmcli', 'connection', 'reload')
    return loaded, sorted(skipped)


async def _load_ssh(settings: Settings, vault: Path) -> tuple[list[str], list[str]]:
    ssh = anyio.Path(ROOT_SSH_DIR)
    await ssh.mkdir(mode=0o700, parents=True, exist_ok=True)
    keys: list[str] = []
    for name in settings.image.ssh_keys:
        key = anyio.Path(vault / settings.image.vault_ssh_dir / name)
        if not await key.is_file():
            log.warning('The vault does not have the SSH key `%s`.', name)
            continue
        await (ssh / name).write_bytes(await key.read_bytes())
        await (ssh / name).chmod(0o600)
        if await (public := anyio.Path(f'{key}.pub')).is_file():
            await (ssh / f'{name}.pub').write_bytes(await public.read_bytes())
        keys.append(name)
    lines: list[str] = []
    async for pub in anyio.Path(vault).glob('*/ssh/ssh_host_*_key.pub'):
        kind, data, *_ = (await pub.read_text(encoding='utf-8')).split()
        lines.append(f'{pub.parent.parent.name} {kind} {data}\n')
    if lines:
        await (ssh / 'known_hosts').write_text(''.join(sorted(lines)), encoding='utf-8')
    return keys, sorted({line.split()[0] for line in lines})


async def load_vault(settings: Settings) -> LoadResult:
    """
    Load Wi-Fi profiles, the SSH keys, and known hosts from the vault of the boot drive.

    Everything goes into memory. Profiles lose ``permissions=`` (the desktop user they list does
    not exist here). The vault is opened read-only and closed again.

    Parameters
    ----------
    settings : Settings
        Settings.

    Returns
    -------
    LoadResult
        What was loaded.

    Raises
    ------
    RescueError
        If the vault partition of the boot drive is not found or a command fails.
    """  # ruff: ignore[extraneous-docstring-exception]
    async with _mounted_read_only(settings) as vault:
        loaded, skipped = await _load_wifi(vault)
        keys, hosts = await _load_ssh(settings, vault)
    return LoadResult(known_hosts=tuple(hosts),
                      skipped_profiles=tuple(skipped),
                      ssh_keys=tuple(keys),
                      wifi_profiles=loaded)


async def open_vault(settings: Settings) -> Path:
    """
    Open the vault of the boot drive read-write and mount it.

    Parameters
    ----------
    settings : Settings
        Settings with the mount point
        (:py:attr:`~tatsh_rescue.config.ImageSettings.vault_mount`).

    Returns
    -------
    Path
        The mount point.

    Raises
    ------
    RescueError
        If ``tatsh-rescue rescue load`` is using the vault, the vault partition of the boot drive
        is not found, or a command fails.
    """
    target = settings.image.vault_mount
    if await succeeds('findmnt', '--mountpoint', str(target)):
        return target
    if await anyio.Path(f'/dev/mapper/{_LOAD_MAP}').exists():
        msg = '`tatsh-rescue rescue load` is using the vault. Try again when it finishes.'
        raise RescueError(msg)
    part = await boot_vault_partition(settings)
    if not await anyio.Path(f'/dev/mapper/{_OPEN_MAP}').exists():
        await run('cryptsetup', 'open', str(part), _OPEN_MAP, interactive=True)
    await anyio.Path(target).mkdir(mode=0o700, parents=True, exist_ok=True)
    await run('mount', f'/dev/mapper/{_OPEN_MAP}', str(target))
    await anyio.Path(target / 'logs').mkdir(mode=0o700, exist_ok=True)
    return target


async def close_vault(settings: Settings) -> None:
    """
    Unmount and close the vault opened by :py:func:`open_vault`.

    Parameters
    ----------
    settings : Settings
        Settings with the mount point.
    """
    target = settings.image.vault_mount
    if await succeeds('findmnt', '--mountpoint', str(target)):
        await run('sync')
        await run('umount', str(target))
    if await anyio.Path(f'/dev/mapper/{_OPEN_MAP}').exists():
        await run('cryptsetup', 'close', _OPEN_MAP)


async def host_key_fingerprints(ssh_dir: Path = SSH_DIR) -> list[str]:
    """
    List this system's SSH host key fingerprints.

    Parameters
    ----------
    ssh_dir : Path
        Directory with the host keys.

    Returns
    -------
    list[str]
        One ``ssh-keygen -l`` line per key.
    """
    return [
        (await output('ssh-keygen', '-l', '-f', str(pub))).strip()
        for pub in sorted([Path(p) async for p in anyio.Path(ssh_dir).glob('ssh_host_*_key.pub')])
    ]


async def start_login() -> bool:
    """
    Mark the vault as offered in this boot.

    The mark is made before the prompt. An interrupted prompt is not repeated.

    Returns
    -------
    bool
        Whether this is the first offer of this boot.
    """
    if await (marker := anyio.Path(LOGIN_MARKER)).exists():
        return False
    await marker.touch()
    return True


async def sshd_running() -> bool:
    """
    Check whether the SSH server runs.

    Returns
    -------
    bool
        Whether ``sshd.service`` is active.
    """
    return await succeeds('systemctl', 'is-active', '--quiet', 'sshd.service')


async def offer_login(settings: Settings, *, accept: bool) -> str:
    """
    Load the vault when accepted and return shell code for the login shell to evaluate.

    Parameters
    ----------
    settings : Settings
        Settings.
    accept : bool
        Whether the user accepted loading the vault.

    Returns
    -------
    str
        Shell code that starts ``ssh-agent`` and adds the loaded keys, or an empty string.
    """
    if not accept:
        return ''
    result = await load_vault(settings)
    if not result.ssh_keys:
        return ''
    keys = ' '.join(shlex.quote(str(ROOT_SSH_DIR / name)) for name in result.ssh_keys)
    return f'eval "$(ssh-agent -s)" >/dev/null; ssh-add {keys}\n'


async def selftest(settings: Settings) -> list[CheckResult]:
    """
    Check the running rescue system.

    Parameters
    ----------
    settings : Settings
        Settings of the image (the build installs them into the image).

    Returns
    -------
    list[CheckResult]
        Every check in order.
    """
    image = settings.image
    results: list[CheckResult] = []

    async def check(name: str, *command: str) -> None:
        results.append(CheckResult(name=name, passed=await succeeds(*command)))

    secure_boot = anyio.Path(
        settings.secure_boot.efivars_dir / 'SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c')
    results.append(
        CheckResult(name='secure-boot',
                    passed=await secure_boot.is_file()
                    and (await secure_boot.read_bytes())[4:5] == b'\1'))
    await check('verity', 'sh', '-c', 'veritysetup status root | grep -q "status:  *verified"')
    await check('root-overlay', 'sh', '-c', '[ "$(findmnt -no FSTYPE /)" = overlay ]')
    if image.esp_read_only:
        await check('esp-read-only', 'sh', '-c',
                    'ls /boot >/dev/null; findmnt -no OPTIONS /boot | grep -q "^ro,"')
    await check('no-failed-units', 'sh', '-c', '[ -z "$(systemctl --failed --no-legend)" ]')
    try:
        hostname = (await output('hostname')).strip()
    except CommandFailed:
        hostname = ''
    results.append(CheckResult(name='hostname', passed=hostname == image.hostname))
    for service in image.enable_services:
        await check(f'service-{service}', 'systemctl', 'is-active', '--quiet', service)
    for service in image.disable_services:
        await check(f'not-running-{service}', 'sh', '-c',
                    f'! systemctl is-active --quiet {shlex.quote(service)}')
    if image.generate_ssh_host_keys:
        results.append(
            CheckResult(name='ssh-host-keys',
                        passed=any([
                            p async for p in anyio.Path(SSH_DIR).glob('ssh_host_*_key.pub')
                            if (await p.stat()).st_size
                        ])))
    for command in image.selftest_commands:
        await check(f'command-{command}', 'sh', '-c', f'command -v {shlex.quote(command)}')
    if await (staged := anyio.Path(ROOT_ADDITIONS_DIR)).is_dir():
        results.extend([
            CheckResult(name=f'added-{name}', passed=await anyio.Path(ROOT_HOME / name).exists())
            for name in sorted([p.name async for p in staged.iterdir()])
        ])
    return results
