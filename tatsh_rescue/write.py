"""Writing a build to a rescue drive or to the test image."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING
import logging
import os

import anyio

from .build import read_manifest
from .devices import Drive, describe, has_rescue_layout
from .errors import CommandFailed, RescueError
from .progress import paused, step
from .system import output, run, succeeds
from .vault import vault_mapping

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable

    from .build import Manifest
    from .config import Settings

__all__ = (
    'ESP_TYPE',
    'LINUX_TYPE',
    'ROOT_TYPE',
    'TEST_IMAGE_SERIAL',
    'VERITY_TYPE',
    'WriteError',
    'attach_test_image',
    'partition_script',
    'rehearse_write',
    'sync_esp',
    'write_drive',
)

log = logging.getLogger(__name__)

ESP_TYPE = 'C12A7328-F81F-11D2-BA4B-00A0C93EC93B'
"""
GPT type of an EFI system partition.

:meta hide-value:
"""
ROOT_TYPE = '4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709'
"""
GPT type of an x86-64 root partition.

:meta hide-value:
"""
VERITY_TYPE = '2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5'
"""
GPT type of an x86-64 root verity partition.

:meta hide-value:
"""
LINUX_TYPE = '0FC63DAF-8483-4772-8E79-3D69D8477DE4'
"""
GPT type of a generic Linux partition.

:meta hide-value:
"""
TEST_IMAGE_SERIAL = 'test-image'
"""
Serial number recorded for the test image.

:meta hide-value:
"""
_SETTLE_SECONDS = 60


class WriteError(RescueError):
    """Raised when a drive cannot be written."""


def partition_script(settings: Settings, manifest: Manifest) -> str:
    """
    Build the ``sfdisk`` script for a new rescue drive.

    Parameters
    ----------
    settings : Settings
        Settings with partition sizes and the vault label.
    manifest : Manifest
        Build manifest with the partition UUIDs.

    Returns
    -------
    str
        The script.
    """
    drives = settings.drives
    return (
        'label: gpt\n'
        f'size={drives.esp_size_mib}MiB, type={ESP_TYPE}, name="{drives.esp_label}"\n'
        f'size={drives.root_size_mib}MiB, type={ROOT_TYPE}, name="{drives.root_label}", '
        f'uuid={manifest.root_uuid}, attrs="GUID:60"\n'
        f'size={drives.verity_size_mib}MiB, type={VERITY_TYPE}, name="{drives.verity_label}", '
        f'uuid={manifest.verity_uuid}, attrs="GUID:60"\n'
        f'type={LINUX_TYPE}, name="{drives.vault_label}"\n'
    )


def _check(settings: Settings, drive: Drive, *, image: bool) -> None:
    drives = settings.drives
    if not image and not drives.min_size <= drive.size <= drives.max_size:
        msg = (
            f'{drive.device} is {drive.size} bytes, outside {drives.min_size} to '
            f'{drives.max_size}. Refusing to write it.'
        )
        raise WriteError(msg)
    if drive.mounted:
        msg = f'Unmount {", ".join(map(str, drive.mounted))} first.'
        raise WriteError(msg)
    if drive.busy:
        msg = f'Close what is open on {", ".join(map(str, drive.busy))} first.'
        raise WriteError(msg)


async def _partition(settings: Settings, drive: Drive, manifest: Manifest) -> Drive:
    for part in sorted(drive.partitions.values(), reverse=True):
        await run('wipefs', '--quiet', '--all', str(part))
    await run(
        'sfdisk',
        '--quiet',
        '--wipe',
        'always',
        str(drive.device),
        stdin_data=partition_script(settings, manifest).encode(),
    )
    await run('udevadm', 'settle', f'--timeout={_SETTLE_SECONDS}')
    drive = await describe(drive.device, drive.serial)
    drives = settings.drives
    await run('mkfs.vfat', '-F', '32', '-n', 'RESCUE', str(drive.partition(drives.esp_label)))
    vault = drive.partition(drives.vault_label)
    log.info('Choose the vault passphrase (it is prompted for twice).')
    await run(
        'cryptsetup',
        'luksFormat',
        '--batch-mode',
        '--verify-passphrase',
        '--type',
        'luks2',
        '--pbkdf',
        'argon2id',
        '--label',
        drives.vault_label,
        str(vault),
        interactive=True,
    )
    name = vault_mapping(drives, drive)
    await run('cryptsetup', 'open', str(vault), name, interactive=True)
    try:
        await run('mkfs.btrfs', '--quiet', '--label', 'vault', f'/dev/mapper/{name}')
        async with anyio.TemporaryDirectory() as mount_dir:
            await run('mount', f'/dev/mapper/{name}', mount_dir)
            try:
                await anyio.Path(mount_dir).chmod(0o700)
            finally:
                await run('umount', mount_dir)
    finally:
        await run('cryptsetup', 'close', name)
    return drive


def _root_and_verity(settings: Settings, drive: Drive) -> tuple[Path, Path]:
    return (
        drive.partition(settings.drives.root_label),
        drive.partition(settings.drives.verity_label),
    )


async def _root_is_current(settings: Settings, drive: Drive, manifest: Manifest) -> bool:
    root, verity = _root_and_verity(settings, drive)
    uuids = await output('lsblk', '--noheadings', '--output', 'PARTUUID', str(root), str(verity))
    if uuids.split() != [manifest.root_uuid, manifest.verity_uuid]:
        return False
    return await succeeds('veritysetup', 'verify', str(root), str(verity), manifest.root_hash)


async def _write_root(settings: Settings, drive: Drive, manifest: Manifest) -> None:
    root, verity = _root_and_verity(settings, drive)
    out = settings.build.out_dir
    if await _root_is_current(settings, drive, manifest):
        log.info('Root and verity on %s already match this build.', drive.serial)
        return
    for source, target in (('root.squashfs', root), ('verity.img', verity)):
        size = (await anyio.Path(out / source).stat()).st_size
        if size > (capacity := int(await output('blockdev', '--getsize64', str(target)))):
            msg = f'{source} ({size} bytes) does not fit {target} ({capacity} bytes).'
            raise WriteError(msg)
    log.info('Writing %s (root and verity).', drive.serial)
    await run(
        'dd', f'if={out / "root.squashfs"}', f'of={root}', 'bs=4M', 'conv=fsync', 'status=progress'
    )
    await run('dd', f'if={out / "verity.img"}', f'of={verity}', 'bs=4M', 'conv=fsync')
    for part, uuid in ((root, manifest.root_uuid), (verity, manifest.verity_uuid)):
        number = part.name.removeprefix(drive.device.name).lstrip('p')
        await run('sfdisk', '--quiet', '--part-uuid', str(drive.device), number, uuid)
    await run('udevadm', 'settle', f'--timeout={_SETTLE_SECONDS}')
    try:
        await run('veritysetup', 'verify', str(root), str(verity), manifest.root_hash)
    except CommandFailed as e:
        msg = f'The root on {drive.serial} does not verify against the root hash.'
        raise WriteError(msg) from e


async def sync_esp(source: Path, target: Path) -> tuple[list[str], list[str]]:
    """
    Make the files of a mounted ESP equal to the build's ``esp`` directory.

    Parameters
    ----------
    source : Path
        Build ESP directory.
    target : Path
        Mounted ESP.

    Returns
    -------
    tuple[list[str], list[str]]
        Relative paths copied and relative paths removed.

    Raises
    ------
    WriteError
        If a file differs after copying.
    """
    wanted = {
        str(p.relative_to(source)): p
        async for p in anyio.Path(source).rglob('*')
        if await p.is_file()
    }
    copied: list[str] = []
    for relative, path in sorted(wanted.items()):
        dest = anyio.Path(target) / relative
        content = await path.read_bytes()
        if not await dest.is_file() or await dest.read_bytes() != content:
            await dest.parent.mkdir(parents=True, exist_ok=True)
            await dest.write_bytes(content)
            copied.append(relative)
    removed = [
        str(p.relative_to(target))
        async for p in anyio.Path(target).rglob('*')
        if await p.is_file() and str(p.relative_to(target)) not in wanted
    ]
    for relative in removed:
        await (anyio.Path(target) / relative).unlink()
    await run('sync')
    for relative, path in wanted.items():
        if await (anyio.Path(target) / relative).read_bytes() != await path.read_bytes():
            msg = f'ESP file `{relative}` differs after copying.'
            raise WriteError(msg)
    return copied, removed


async def rehearse_write(
    settings: Settings, drive: Drive | None, *, image: bool = False
) -> list[str]:
    """
    Run the checks of :py:func:`write_drive` and describe its steps without writing.

    Must run as root.

    Parameters
    ----------
    settings : Settings
        Settings.
    drive : Drive | None
        The drive, or :py:data:`None` for a test image that does not exist yet.
    image : bool
        The drive is the test image (no size limits).

    Returns
    -------
    list[str]
        The steps writing would run.

    Raises
    ------
    BuildError
        If there is no build to write.
    WriteError
        If the drive is unsuitable.
    """  # ruff: ignore[docstring-extraneous-exception]
    manifest = await read_manifest(settings)
    drives = settings.drives
    out = settings.build.out_dir
    if drive is not None:
        _check(settings, drive, image=image)
    steps: list[str] = []
    if drive is None:
        device, serial = str(settings.vm.test_image), TEST_IMAGE_SERIAL
        steps.append(
            f'Create {settings.vm.test_image} ({settings.vm.test_image_size} bytes, sparse, mode '
            '0600) and attach it as a loop device.'
        )
    else:
        device, serial = str(drive.device), drive.serial
    if drive is None or not has_rescue_layout(drive, drives):
        steps += [
            f'Erase {device} after its serial number {serial} is typed.',
            (
                f'Partition {device} with GPT: {drives.esp_label} {drives.esp_size_mib} MiB, '
                f'{drives.root_label} {drives.root_size_mib} MiB (PARTUUID {manifest.root_uuid}), '
                f'{drives.verity_label} {drives.verity_size_mib} MiB (PARTUUID '
                f'{manifest.verity_uuid}), and {drives.vault_label} with the rest.'
            ),
            (
                'Create the FAT32 ESP, and the vault with LUKS2 (argon2id, the passphrase is '
                'prompted for twice) and btrfs.'
            ),
            f'Write root.squashfs and verity.img from {out}.',
            f'Copy {out / "esp"} to the ESP.',
        ]
    else:
        root, verity = _root_and_verity(settings, drive)
        steps += [
            f'Root {root} and verity {verity} already match root hash {manifest.root_hash}.'
            if await _root_is_current(settings, drive, manifest)
            else (
                f'Write root.squashfs and verity.img from {out} to {root} and {verity}, and set '
                f'their PARTUUIDs to {manifest.root_uuid} and {manifest.verity_uuid}.'
            ),
            f'Synchronise {drive.partition(drives.esp_label)} with {out / "esp"} file by file.',
            f'The vault {drive.partition(drives.vault_label)} is not changed.',
        ]
    return [
        *steps,
        'Then check the root against the root hash and the ESP files against the build.',
    ]


async def write_drive(
    settings: Settings, drive: Drive, confirm_erase: Callable[[Drive], bool], *, image: bool = False
) -> Manifest:
    """
    Write the last build to a drive.

    A drive with the rescue layout is updated in place (root and verity only when they do not
    verify against the build; the ESP file by file). Any other drive is erased after
    ``confirm_erase`` accepts, partitioned, and given a new vault (``cryptsetup`` prompts for its
    passphrase). The vault of an existing rescue drive is never changed. Must run as root.

    Parameters
    ----------
    settings : Settings
        Settings.
    drive : Drive
        The drive.
    confirm_erase : Callable[[Drive], bool]
        Called before erasing a drive without the rescue layout; erasing proceeds only when it
        returns :py:data:`True`.
    image : bool
        The drive is the test image (no size limits).

    Returns
    -------
    Manifest
        The manifest of the build that was written.

    Raises
    ------
    BuildError
        If there is no build to write.
    DriveNotFound
        If a partition of the drive does not appear after partitioning.
    WriteError
        If the drive is unsuitable or erasing is declined.
    """  # ruff: ignore[docstring-extraneous-exception]
    manifest = await read_manifest(settings)
    _check(settings, drive, image=image)
    if not has_rescue_layout(drive, settings.drives):
        with paused():
            accepted = confirm_erase(drive)
        if not accepted:
            msg = f'Erasing {drive.serial} was declined. The drive was not written.'
            raise WriteError(msg)
        with step('Partition the drive and create the vault'):
            drive = await _partition(settings, drive, manifest)
    with step('Write the root and verity partitions'):
        await _write_root(settings, drive, manifest)
    with step('Update the EFI system partition'):
        async with anyio.TemporaryDirectory() as mount_dir:
            await run(
                'mount',
                '-o',
                'umask=0077',
                str(drive.partition(settings.drives.esp_label)),
                mount_dir,
            )
            try:
                copied, removed = await sync_esp(settings.build.out_dir / 'esp', Path(mount_dir))
            finally:
                await run('umount', mount_dir)
        for relative in copied:
            log.info('Copied `%s` to the ESP.', relative)
        for relative in removed:
            log.info('Removed `%s` from the ESP.', relative)
        await run('sync')
    return manifest


@asynccontextmanager
async def attach_test_image(
    settings: Settings, *, read_only: bool = False
) -> AsyncGenerator[Drive]:
    """
    Attach the test image (created sparse if missing) as a loop device.

    On exit the loop device is detached and the image is given to the user who ran ``sudo``.

    Parameters
    ----------
    settings : Settings
        Settings with the image path and size.
    read_only : bool
        Attach an existing image read-only, without changing the image or its directory.

    Yields
    ------
    Drive
        The loop device as a drive with serial :py:data:`TEST_IMAGE_SERIAL`.

    Raises
    ------
    DriveNotFound
        If the loop device is not found after it is attached.
    """  # ruff: ignore[docstring-extraneous-exception]
    image = anyio.Path(settings.vm.test_image)
    owner = (
        f'{uid}:{gid}'
        if not read_only
        and (uid := os.environ.get('SUDO_UID'))
        and (gid := os.environ.get('SUDO_GID'))
        else None
    )
    if not read_only:
        await image.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        await image.parent.chmod(0o700)
        if owner:
            await run('chown', owner, str(image.parent))
        if not await image.exists():
            log.info('Creating `%s`.', settings.vm.test_image)
            async with await anyio.open_file(settings.vm.test_image, 'wb') as f:
                await f.truncate(settings.vm.test_image_size)
        await image.chmod(0o600)
    attached = await output(
        'losetup', '--noheadings', '--output', 'NAME', '--associated', str(image)
    )
    if loop_name := next(iter(attached.split()), None):
        log.info('Reusing loop device `%s` of an earlier run.', loop_name)
    else:
        loop_name = await output(
            'losetup',
            *(('--read-only',) if read_only else ()),
            '--partscan',
            '--show',
            '--find',
            str(image),
        )
    loop = Path(loop_name.strip())
    try:
        await run('udevadm', 'settle', f'--timeout={_SETTLE_SECONDS}')
        yield await describe(loop, TEST_IMAGE_SERIAL)
    finally:
        await run('losetup', '--detach', str(loop))
        if owner:
            await run('chown', owner, str(image))
        if not read_only:
            await image.chmod(0o600)
