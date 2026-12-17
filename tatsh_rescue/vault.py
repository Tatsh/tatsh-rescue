"""Opening and mounting the rescue drive's vault on the host."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import logging
import re

from keyring.errors import KeyringError
import anyio
import anyio.to_thread
import keyring

from .errors import RescueError
from .system import as_root, completed, run, succeeds

if TYPE_CHECKING:
    from .config import DriveSettings, Settings
    from .devices import Drive

__all__ = ('MAPPER_DIR', 'is_mounted', 'keyring_passphrase', 'mount_source', 'mount_vault',
           'store_passphrase', 'unmount_vault', 'vault_mapping')

log = logging.getLogger(__name__)

MAPPER_DIR = Path('/dev/mapper')
"""
Directory of device-mapper devices.

:meta hide-value:
"""
_UNSAFE_NAME = re.compile(r'[^A-Za-z0-9_.-]')


def vault_mapping(drives: DriveSettings, drive: Drive) -> str:
    """
    Name the device-mapper device of a drive's vault after its serial number.

    Parameters
    ----------
    drives : DriveSettings
        Settings with the prefix of the name.
    drive : Drive
        The drive.

    Returns
    -------
    str
        The name, such as ``rescue-vault-4C530001``.
    """
    return f'{drives.vault_map_name}-{_UNSAFE_NAME.sub("_", drive.serial)}'


async def mount_source(path: Path) -> Path | None:
    """
    Find the device mounted at a directory.

    Parameters
    ----------
    path : Path
        The directory.

    Returns
    -------
    Path | None
        The device, or :py:data:`None` when nothing is mounted there.
    """
    result = await completed('findmnt', '--noheadings', '--output', 'SOURCE', '--mountpoint',
                             str(path))
    return Path(result.stdout.strip()) if result.returncode == 0 and result.stdout.strip() else None


async def is_mounted(path: Path) -> bool:
    """
    Report whether a directory is a mount point.

    Parameters
    ----------
    path : Path
        The directory.

    Returns
    -------
    bool
        Whether a file system is mounted there.
    """
    return await succeeds('findmnt', '--mountpoint', str(path))


async def keyring_passphrase(settings: Settings) -> str | None:
    """
    Look up the vault passphrase in the keyring.

    Parameters
    ----------
    settings : Settings
        Settings with the keyring service and username.

    Returns
    -------
    str | None
        The passphrase, or :py:data:`None` when none is stored or no keyring is available.
    """
    drives = settings.drives
    with anyio.move_on_after(drives.keyring_timeout):
        try:
            return await anyio.to_thread.run_sync(keyring.get_password,
                                                  drives.keyring_service,
                                                  drives.keyring_username,
                                                  abandon_on_cancel=True)
        except KeyringError as e:
            log.warning('The keyring is not available (%s). Prompting for the passphrase.', e)
            return None
    log.warning('The keyring did not respond within %g seconds. Prompting for the passphrase.',
                drives.keyring_timeout)
    return None


async def store_passphrase(settings: Settings, passphrase: str) -> None:
    """
    Store the vault passphrase in the keyring.

    Parameters
    ----------
    settings : Settings
        Settings with the keyring service and username.
    passphrase : str
        The passphrase.

    Raises
    ------
    RescueError
        If the keyring is not available.
    """
    drives = settings.drives
    try:
        await anyio.to_thread.run_sync(keyring.set_password, drives.keyring_service,
                                       drives.keyring_username, passphrase)
    except KeyringError as e:
        msg = f'The keyring is not available: {e}'
        raise RescueError(msg) from e


async def mount_vault(settings: Settings, drive: Drive, *, read_only: bool = False) -> Path:
    """
    Open the vault of a drive and mount it.

    The passphrase comes from the keyring when
    :py:attr:`~tatsh_rescue.config.DriveSettings.passphrase_from_keyring` is set and an entry
    exists. Otherwise ``cryptsetup`` prompts for it. An open mapping or an existing mount of this
    drive's vault is reused. A mapping opened here is closed again if mounting fails.

    Parameters
    ----------
    settings : Settings
        Settings.
    drive : Drive
        The drive.
    read_only : bool
        Open and mount read-only.

    Returns
    -------
    Path
        The mount point.

    Raises
    ------
    RescueError
        If the mount point has another device mounted, or a command fails.
    """
    drives = settings.drives
    part = drive.partition(drives.vault_label)
    name = vault_mapping(drives, drive)
    mapped = MAPPER_DIR / name
    target = drives.vault_mount
    if (source := await mount_source(target)) is not None:
        if source != mapped:
            msg = f'`{target}` has `{source}` mounted, not the vault of {drive.serial}.'
            raise RescueError(msg)
        log.info('The vault is mounted at `%s`.', target)
        return target
    opened = False
    if not await anyio.Path(mapped).exists():
        log.info('Opening the vault on `%s`.', part)
        readonly = ('--readonly',) if read_only else ()
        passphrase = await keyring_passphrase(settings) if drives.passphrase_from_keyring else None
        if passphrase is None:
            await run(*as_root(settings, 'cryptsetup', 'open', *readonly, str(part), name),
                      interactive=True)
        else:
            await run(*as_root(settings, 'cryptsetup', 'open', '--key-file=-', *readonly, str(part),
                               name),
                      interactive=True,
                      stdin_data=passphrase.encode())
        opened = True
    try:
        await run(*as_root(settings, 'install', '-d', '-m', '0700', str(target)), interactive=True)
        await run(*as_root(settings, 'mount', *(('-o', 'ro') if read_only else ()), str(mapped),
                           str(target)),
                  interactive=True)
    except BaseException:
        if opened:
            await run(*as_root(settings, 'cryptsetup', 'close', name), interactive=True)
        raise
    log.info('The vault is mounted at `%s`.', target)
    return target


async def unmount_vault(settings: Settings, drive: Drive | None = None) -> None:
    """
    Unmount and close the vault. Steps already undone are skipped.

    The mapping to close is the one mounted at the mount point, or else the mapping of the drive.

    Parameters
    ----------
    settings : Settings
        Settings.
    drive : Drive | None
        The drive, to close its mapping when the vault is not mounted.
    """
    drives = settings.drives
    mapped = await mount_source(drives.vault_mount)
    if mapped is not None:
        await run(*as_root(settings, 'umount', str(drives.vault_mount)), interactive=True)
    elif drive is not None:
        mapped = MAPPER_DIR / vault_mapping(drives, drive)
    if mapped is not None and mapped.parent == MAPPER_DIR and await anyio.Path(mapped).exists():
        await run(*as_root(settings, 'cryptsetup', 'close', mapped.name), interactive=True)
    log.info('The vault is closed.')
