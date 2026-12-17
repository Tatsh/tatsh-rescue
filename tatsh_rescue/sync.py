"""Saving this machine's recovery material into a rescue drive's vault."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path
from typing import TYPE_CHECKING
import logging
import os
import shutil

import anyio
import anyio.to_thread

from .bundle import PROGRAM_NAME, BundleError, vault_program
from .data import read_data
from .errors import CommandFailed
from .kwallet import fill_profile
from .progress import step
from .system import output, private_umask, run
from .vault import is_mounted, mount_vault, unmount_vault

if TYPE_CHECKING:
    from .config import Settings
    from .devices import Drive

__all__ = ('matching_profile', 'stage', 'sync_vault')

log = logging.getLogger(__name__)

_RSYNC_MODES = '--chmod=Du=rwx,Dgo=,Fu=rw,Fgo='


def matching_profile(name: str, patterns: tuple[str, ...]) -> str | None:
    """
    Find the first pattern a Wi-Fi profile name matches (case-insensitively).

    Parameters
    ----------
    name : str
        Profile name.
    patterns : tuple[str, ...]
        Shell patterns.

    Returns
    -------
    str | None
        The matching pattern, or :py:data:`None`.
    """
    return next((p for p in patterns if fnmatch(name.lower(), p.lower())), None)


async def _copy(source: Path, dest: Path) -> None:
    await anyio.Path(dest.parent).mkdir(mode=0o700, parents=True, exist_ok=True)
    await anyio.to_thread.run_sync(shutil.copy2, source, dest)


async def _luks(settings: Settings, drive: Drive, host: Path) -> None:
    vault = drive.partition(settings.drives.vault_label)
    try:
        devices = (await output('blkid', '--match-token', 'TYPE=crypto_LUKS', '--output',
                                'device')).split()
    except CommandFailed:
        devices = []
    for device in devices:
        if Path(device) == vault:
            continue
        uuid = (await output('cryptsetup', 'luksUUID', device)).strip()
        await anyio.Path(host / 'luks').mkdir(mode=0o700, parents=True, exist_ok=True)
        await run('cryptsetup', 'luksHeaderBackup', device, '--header-backup-file',
                  str(host / 'luks' / f'{uuid}.header'))
        await anyio.Path(host / 'luks' / f'{uuid}.dump').write_text(await output(
            'cryptsetup', 'luksDump', device),
                                                                    encoding='utf-8')
        await anyio.Path(host / 'luks' / f'{uuid}.device').write_text(f'{device}\n',
                                                                      encoding='utf-8')


async def _disks(drive: Drive, host: Path) -> None:
    disks = anyio.Path(host / 'disks')
    await disks.mkdir(mode=0o700, parents=True, exist_ok=True)
    listing = await output('lsblk', '--nodeps', '--noheadings', '--paths', '--output', 'NAME,TYPE')
    for line in listing.splitlines():
        name, kind = line.split()
        if kind != 'disk' or Path(name) == drive.device:
            continue
        try:
            table = await output('sfdisk', '--dump', name)
        except CommandFailed:
            log.debug('`%s` does not have a partition table.', name)
            continue
        await (disks / f'{Path(name).name}.sfdisk').write_text(table, encoding='utf-8')
    await (disks / 'lsblk.txt').write_text(await output('lsblk', '--fs', '--output',
                                                        '+PARTLABEL,PARTUUID,SERIAL,MODEL'),
                                           encoding='utf-8')


async def _efivars(settings: Settings, host: Path) -> None:
    out = anyio.Path(host / 'efivars')
    await out.mkdir(mode=0o700, parents=True, exist_ok=True)
    secure_boot = settings.secure_boot
    for name, file_name in sorted(secure_boot.efi_variables.items()):
        if await (var := anyio.Path(secure_boot.efivars_dir / file_name)).is_file():
            await (out / f'{name}.esl').write_bytes((await var.read_bytes())[4:])


async def _etc(settings: Settings, host: Path) -> None:
    sync = settings.sync_vault
    etc = sync.etc_dir
    if await anyio.Path(etc / '.git').is_dir():
        await run('git', '-C', str(etc), 'bundle', 'create', str(host / 'etc.bundle'), '--all')
    async for key in anyio.Path(sync.ssh_dir).glob('ssh_host_*'):
        if await key.is_file():
            await _copy(Path(key), host / 'ssh' / key.name)
    for relative, saved in sorted(sync.etc_files.items()):
        if await anyio.Path(etc / relative).is_file():
            await _copy(etc / relative, host / 'etc' / saved)
    for relative in sync.etc_dirs:
        if await anyio.Path(etc / relative).is_dir():
            await anyio.Path(host / 'etc' / relative).mkdir(mode=0o700, parents=True, exist_ok=True)
            await run('cp', '--archive', f'{etc / relative}/.', str(host / 'etc' / relative))


async def _wifi(settings: Settings, stage_dir: Path) -> None:
    wifi = anyio.Path(stage_dir / 'wifi')
    await wifi.mkdir(mode=0o700, parents=True, exist_ok=True)
    sync = settings.sync_vault
    async for profile in anyio.Path(sync.networkmanager_dir).glob('*.nmconnection'):
        lines = (await profile.read_text(encoding='utf-8')).splitlines()
        name = next((line.split('=', 1)[1] for line in lines if line.startswith('id=')), '')
        if (pattern := matching_profile(name, sync.wifi_patterns)) is not None:
            log.info('Wi-Fi profile `%s` (matches `%s`).', name, pattern)
            await _copy(Path(profile), Path(wifi / profile.name))
    user = sync.wallet_user or os.environ.get('SUDO_USER')
    if not user or user == 'root' or shutil.which('kwallet-query') is None:
        log.warning('Wi-Fi passwords stored in KWallet are not copied without a desktop user.')
        return
    async for staged in wifi.glob('*.nmconnection'):
        if (status := await fill_profile(user, Path(staged))) is not None:
            log.info('%s', status)


async def _tool(settings: Settings, stage_dir: Path, *, apply: bool) -> None:
    tool = stage_dir / 'tatsh-rescue'
    await anyio.Path(tool).mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        program = await vault_program(settings)
    except BundleError:
        if apply:
            raise
        log.warning('The single-file program is missing or out of date. Applying needs '
                    '`tatsh-rescue bundle` first.')
    else:
        await anyio.to_thread.run_sync(shutil.copyfile, program, tool / PROGRAM_NAME)
        await anyio.Path(tool / PROGRAM_NAME).chmod(0o700)
    await anyio.Path(tool / 'settings.json').write_text(settings.model_dump_json(indent=2) + '\n',
                                                        encoding='utf-8')
    await anyio.Path(stage_dir / 'README.md').write_bytes(await read_data(
        settings, 'vault-README.md'))


async def stage(settings: Settings, drive: Drive, stage_dir: Path, *, apply: bool = True) -> None:
    """
    Collect this machine's recovery material into a directory with the vault layout.

    The single-file program from :py:func:`~tatsh_rescue.bundle.vault_program` is included.

    Parameters
    ----------
    settings : Settings
        Settings.
    drive : Drive
        The rescue drive (excluded from the collected headers and partition tables).
    stage_dir : Path
        Empty directory.
    apply : bool
        Refuse when the single-file program is missing or out of date. Otherwise only warn.

    Raises
    ------
    BundleError
        If ``apply`` is set and the single-file program is missing or out of date.
    """  # ruff: ignore[docstring-extraneous-exception]
    host = stage_dir / os.uname().nodename
    log.info('Collecting the LUKS headers of %s.', host.name)
    await _luks(settings, drive, host)
    log.info('Collecting the partition tables of %s.', host.name)
    await _disks(drive, host)
    log.info('Collecting the Secure Boot variables of %s.', host.name)
    await _efivars(settings, host)
    log.info('Collecting /etc of %s.', host.name)
    await _etc(settings, host)
    await _wifi(settings, stage_dir)
    await _tool(settings, stage_dir, apply=apply)


async def _rsync(source: str, dest: str, *extra: str, dry_run: bool) -> None:
    await run('rsync',
              '--archive',
              '--checksum',
              '--itemize-changes',
              *(('--dry-run',) if dry_run else ()),
              *extra,
              source,
              dest,
              interactive=True)


async def sync_vault(settings: Settings, drive: Drive, *, apply: bool = False) -> None:
    """
    Copy the recovery material of this machine into the vault. Files in the vault are never deleted.

    :py:attr:`~tatsh_rescue.config.SyncSettings.shared_dir` is merged into the vault root and
    :py:attr:`~tatsh_rescue.config.SyncSettings.host_files_dir` into the directory
    :py:attr:`~tatsh_rescue.config.SyncSettings.host_files_vault_dir` under ``<host>``, with its
    file modes. Files are created with umask 077, and the changes are listed on the terminal. Must
    run as root.

    Parameters
    ----------
    settings : Settings
        Settings.
    drive : Drive
        The rescue drive.
    apply : bool
        Copy into the vault. Otherwise the vault is opened read-only and the changes are only
        listed.
    """
    target = settings.drives.vault_mount
    was_mounted = await is_mounted(target)
    with private_umask():
        await _sync(settings, drive, target, dry_run=not apply, was_mounted=was_mounted)
    if not apply:
        log.info('Lines starting with `>` or `c` would be copied (dry run).')


async def _sync(settings: Settings, drive: Drive, target: Path, *, dry_run: bool,
                was_mounted: bool) -> None:
    async with anyio.TemporaryDirectory() as tmp:
        stage_dir = Path(tmp) / 'stage'
        await anyio.Path(stage_dir).mkdir(mode=0o700)
        with step('Collect the recovery material of this machine'):
            await stage(settings, drive, stage_dir, apply=not dry_run)
        await mount_vault(settings, drive, read_only=dry_run)
        try:
            with step('List the changes to the vault' if dry_run else 'Copy into the vault'):
                await _copy_into_vault(settings, stage_dir, target, dry_run=dry_run)
        finally:
            if not was_mounted:
                await unmount_vault(settings, drive)


async def _copy_into_vault(settings: Settings, stage_dir: Path, target: Path, *,
                           dry_run: bool) -> None:
    await _rsync(f'{stage_dir}/', f'{target}/', _RSYNC_MODES, dry_run=dry_run)
    sync = settings.sync_vault
    if await anyio.Path(sync.shared_dir).is_dir():
        await _rsync(f'{sync.shared_dir}/', f'{target}/', _RSYNC_MODES, dry_run=dry_run)
    if sync.host_files_dir is not None and await anyio.Path(sync.host_files_dir).is_dir():
        host_files = anyio.Path(target) / os.uname().nodename / sync.host_files_vault_dir
        if not dry_run:
            await host_files.mkdir(mode=0o700, parents=True, exist_ok=True)
        excluded = ((f'--exclude=/{sync.shared_dir.relative_to(sync.host_files_dir)}',)
                    if sync.shared_dir.is_relative_to(sync.host_files_dir) else ())
        await _rsync(f'{sync.host_files_dir}/', f'{host_files}/', *excluded, dry_run=dry_run)
    if not dry_run:
        await run('btrfs', 'filesystem', 'sync', str(target))
