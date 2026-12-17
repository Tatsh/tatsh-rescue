"""Typing helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal, NotRequired, TypeAlias, TypedDict

from pydantic import AfterValidator

__all__ = ('AbsolutePattern', 'AppendPhase', 'ExpandedPath', 'FailurePhase', 'LsblkDevice',
           'LsblkOutput', 'ResetPhase', 'SettingsSection')


def _absolute_pattern(pattern: Path) -> Path:
    if not (expanded := pattern.expanduser()).is_absolute():
        msg = f'`{pattern}` is not an absolute path or glob pattern.'
        raise ValueError(msg)
    return expanded


AbsolutePattern: TypeAlias = Annotated[Path, AfterValidator(_absolute_pattern)]
"""
Absolute glob pattern, with a leading ``~`` expanded to the home directory of the user who loads
the settings.

:meta hide-value:
"""
ExpandedPath: TypeAlias = Annotated[Path, AfterValidator(Path.expanduser)]
"""
Path with a leading ``~`` expanded to the home directory of the user who loads the settings.

:meta hide-value:
"""
FailurePhase: TypeAlias = Literal['append', 'keys', 'restore']
"""
Step of a Secure Boot variable write that failed.

:meta hide-value:
"""
AppendPhase: TypeAlias = Literal['done', 'present', 'rehearsed']
"""
Outcome of appending a certificate to the key exchange key.

:meta hide-value:
"""
ResetPhase: TypeAlias = Literal['done', 'dumped', 'rehearsed']
"""
How far a Secure Boot reset went.

:meta hide-value:
"""
SettingsSection: TypeAlias = Literal['', 'build', 'drives', 'image', 'sync_vault', 'vm']
"""
Section of the settings updated from command line options (empty for top-level settings).

:meta hide-value:
"""


class LsblkDevice(TypedDict):
    """A block device in ``lsblk --json`` output."""

    children: NotRequired[list[LsblkDevice]]
    """Partitions and other devices stacked on this one."""
    mountpoints: list[str | None]
    """Where the device is mounted."""
    name: str
    """Device path (``lsblk --paths``)."""
    partlabel: str | None
    """GPT partition name."""
    partuuid: NotRequired[str | None]
    """GPT partition UUID."""
    serial: str | None
    """Serial number of a disk."""
    size: int
    """Size in bytes (``lsblk --bytes``)."""
    tran: str | None
    """Transport of a disk, such as ``usb``."""
    type: str
    """Device type, such as ``disk`` or ``part``."""


class LsblkOutput(TypedDict):
    """Top level of ``lsblk --json`` output."""

    blockdevices: list[LsblkDevice]
    """Whole devices."""
