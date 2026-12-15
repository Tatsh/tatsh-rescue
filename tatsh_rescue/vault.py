"""Opening and mounting the rescue drive's vault on the host."""

from __future__ import annotations

from typing import TYPE_CHECKING
import logging

from keyring.errors import KeyringError
import anyio
import anyio.to_thread
import keyring

from .errors import RescueError
from .system import as_root, run, succeeds

if TYPE_CHECKING:
    from pathlib import Path

    from .config import Settings
    from .devices import Drive

__all__ = ('is_mounted', 'keyring_passphrase', 'mount_vault', 'store_passphrase', 'unmount_vault')

log = logging.getLogger(__name__)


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
            return await anyio.to_thread.run_sync(
                keyring.get_password,
                drives.keyring_service,
                drives.keyring_username,
                abandon_on_cancel=True,
            )
        except KeyringError as e:
            log.warning('The keyring is not available (%s). Prompting for the passphrase.', e)
            return None
    log.warning(
        'The keyring did not respond within %g seconds. Prompting for the passphrase.',
        drives.keyring_timeout,
    )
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
        await anyio.to_thread.run_sync(
            keyring.set_password, drives.keyring_service, drives.keyring_username, passphrase
        )
    except KeyringError as e:
        msg = f'The keyring is not available: {e}'
        raise RescueError(msg) from e


async def mount_vault(settings: Settings, drive: Drive, *, read_only: bool = False) -> Path:
    """
    Open the vault of a drive and mount it.

    The passphrase comes from the keyring when
    :py:attr:`~tatsh_rescue.config.DriveSettings.passphrase_from_keyring` is set and an entry
    exists. Otherwise ``cryptsetup`` prompts for it. An open mapping or an existing mount is
    reused.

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
    """
    drives = settings.drives
    part = drive.partition(drives.vault_label)
    name = drives.vault_map_name
    mapped = anyio.Path('/dev/mapper') / name
    if not await mapped.exists():
        log.info('Opening the vault on `%s`.', part)
        readonly = ('--readonly',) if read_only else ()
        passphrase = await keyring_passphrase(settings) if drives.passphrase_from_keyring else None
        if passphrase is None:
            await run(
                *as_root(settings, 'cryptsetup', 'open', *readonly, str(part), name),
                interactive=True,
            )
        else:
            await run(
                *as_root(
                    settings, 'cryptsetup', 'open', '--key-file=-', *readonly, str(part), name
                ),
                interactive=True,
                stdin_data=passphrase.encode(),
            )
    target = drives.vault_mount
    if not await is_mounted(target):
        await run(*as_root(settings, 'install', '-d', '-m', '0700', str(target)), interactive=True)
        await run(
            *as_root(
                settings, 'mount', *(('-o', 'ro') if read_only else ()), str(mapped), str(target)
            ),
            interactive=True,
        )
    log.info('The vault is mounted at `%s`.', target)
    return target


async def unmount_vault(settings: Settings) -> None:
    """
    Unmount and close the vault. Steps already undone are skipped.

    Parameters
    ----------
    settings : Settings
        Settings.
    """
    drives = settings.drives
    if await is_mounted(drives.vault_mount):
        await run(*as_root(settings, 'umount', str(drives.vault_mount)), interactive=True)
    if await (anyio.Path('/dev/mapper') / drives.vault_map_name).exists():
        await run(
            *as_root(settings, 'cryptsetup', 'close', drives.vault_map_name), interactive=True
        )
    log.info('The vault is closed.')
