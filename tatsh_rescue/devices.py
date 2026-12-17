"""Finding the rescue drive."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, cast
import json
import re

import anyio

from .errors import RescueError
from .system import output

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from .config import DriveSettings
    from .typing import LsblkDevice, LsblkOutput

__all__ = ('Drive', 'DriveNotFound', 'block_devices', 'describe', 'find_drive', 'has_rescue_layout',
           'to_drive', 'usb_drives')

_LSBLK_COLUMNS = 'NAME,MOUNTPOINTS,PARTLABEL,PARTUUID,SERIAL,SIZE,TRAN,TYPE'
_STACKED_TYPES = re.compile(r'^(crypt|lvm|raid)')


class DriveNotFound(RescueError):
    """Raised when a requested drive is not plugged in or lacks an expected partition."""


@dataclass(frozen=True)
class Drive:
    """A USB drive and its partitions."""

    device: Path
    """Whole-disk device, such as ``/dev/sdb``."""
    serial: str
    """Serial number."""
    size: int
    """Size in bytes."""
    busy: tuple[Path, ...] = ()
    """Open LUKS mappings, LVM volumes, and RAID devices on the drive, at any depth."""
    mounted: tuple[Path, ...] = ()
    """The drive and the devices on it (at any depth) that are mounted."""
    partitions: dict[str, Path] = field(default_factory=dict)
    """GPT partition name to partition device."""
    def partition(self, label: str) -> Path:
        """
        Get the partition with a GPT partition name.

        Parameters
        ----------
        label : str
            GPT partition name.

        Returns
        -------
        Path
            The partition device.

        Raises
        ------
        DriveNotFound
            If the drive does not have a partition with that GPT partition name.
        """
        if (part := self.partitions.get(label)) is None:
            msg = f'{self.device} ({self.serial}) does not have a `{label}` partition.'
            raise DriveNotFound(msg)
        return part


async def block_devices() -> list[LsblkDevice]:
    """
    List block devices with ``lsblk``.

    Returns
    -------
    list[LsblkDevice]
        Whole devices with their partitions as children.
    """
    out = await output('lsblk', '--json', '--bytes', '--paths', '--output', _LSBLK_COLUMNS)
    return cast('LsblkOutput', json.loads(out))['blockdevices']


def usb_drives(devices: Iterable[LsblkDevice]) -> Iterator[Drive]:
    """
    Select the USB disks that report a serial number.

    Parameters
    ----------
    devices : Iterable[LsblkDevice]
        Devices from :py:func:`block_devices`.

    Yields
    ------
    Drive
        Each USB disk.
    """
    for dev in devices:
        if dev['type'] == 'disk' and dev['tran'] == 'usb' and dev['serial']:
            yield to_drive(dev, dev['serial'])


def _descendants(dev: LsblkDevice) -> Iterator[LsblkDevice]:
    for child in dev.get('children', []):
        yield child
        yield from _descendants(child)


def to_drive(dev: LsblkDevice, serial: str) -> Drive:
    """
    Describe a whole device from its ``lsblk`` entry.

    Parameters
    ----------
    dev : LsblkDevice
        The device.
    serial : str
        Serial number to record (a loop device reports none).

    Returns
    -------
    Drive
        The drive.
    """
    children = dev.get('children', [])
    stacked = list(_descendants(dev))
    return Drive(busy=tuple(Path(d['name']) for d in stacked if _STACKED_TYPES.match(d['type'])),
                 device=Path(dev['name']),
                 mounted=tuple(Path(d['name']) for d in (dev, *stacked) if any(d['mountpoints'])),
                 partitions={c['partlabel']: Path(c['name'])
                             for c in children if c['partlabel']},
                 serial=serial,
                 size=int(dev['size']))


async def describe(device: Path, serial: str) -> Drive:
    """
    Describe a whole device again, for example after partitioning it.

    Parameters
    ----------
    device : Path
        Whole-disk or loop device.
    serial : str
        Serial number to record.

    Returns
    -------
    Drive
        The drive.

    Raises
    ------
    DriveNotFound
        If the device does not exist.
    """
    for dev in await block_devices():
        if Path(dev['name']) == device:
            return to_drive(dev, serial)
    msg = f'`{device}` does not exist.'
    raise DriveNotFound(msg)


def has_rescue_layout(drive: Drive, drives: DriveSettings) -> bool:
    """
    Check whether a drive has every partition name of the rescue layout.

    Parameters
    ----------
    drive : Drive
        The drive.
    drives : DriveSettings
        Settings with the partition names.

    Returns
    -------
    bool
        Whether the drive is a rescue drive.
    """
    return all(label in drive.partitions for label in drives.labels)


async def find_drive(drives: DriveSettings, selector: str | None = None) -> Drive:
    """
    Find the rescue drive.

    Parameters
    ----------
    drives : DriveSettings
        Settings with the layout and the optional serial number.
    selector : str | None
        A serial number or a device path. When :py:data:`None`, the drive with the configured
        serial number is used, or else the only USB drive with the rescue layout.

    Returns
    -------
    Drive
        The drive.

    Raises
    ------
    DriveNotFound
        If no drive matches, or more than one USB drive has the rescue layout.
    """
    plugged = list(usb_drives(await block_devices()))
    if selector is not None and selector.startswith('/dev/'):
        wanted = Path(await anyio.Path(selector).resolve())
        found = [d for d in plugged if d.device == wanted]
    elif (serial := selector or drives.serial) is not None:
        found = [d for d in plugged if d.serial == serial]
    else:
        found = [d for d in plugged if has_rescue_layout(d, drives)]
    match found:
        case [drive]:
            return drive
        case [] if (wanted_name := selector or drives.serial) is not None:
            msg = f'No USB drive `{wanted_name}` is plugged in.'
            raise DriveNotFound(msg)
        case []:
            msg = (
                'No USB drive with the rescue layout is plugged in. Specify the serial number or '
                'device of a new drive.')
            raise DriveNotFound(msg)
        case _:
            msg = (
                'More than one USB drive has the rescue layout. Specify a serial number or device.')
            raise DriveNotFound(msg)
