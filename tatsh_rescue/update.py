"""Building and writing the rescue drive in one run."""

from __future__ import annotations

from typing import TYPE_CHECKING
import logging

from .devices import Drive, find_drive
from .errors import RescueError
from .privilege import run_as_root
from .system import is_root
from .vm import power_off

if TYPE_CHECKING:
    from .config import Settings

__all__ = ('StepFailed', 'update', 'update_steps')

log = logging.getLogger(__name__)


class StepFailed(RescueError):
    """Raised when a step of an update exits with a non-zero status."""


def update_steps(
    drive: Drive, *, fresh: bool, skip_build: bool, sync: bool
) -> list[tuple[str, ...]]:
    """
    List the commands an update runs.

    Parameters
    ----------
    drive : Drive
        Drive to write.
    fresh : bool
        Start the build from a new stage3.
    skip_build : bool
        Write the last build without building.
    sync : bool
        Save this machine into the vault after writing the drive.

    Returns
    -------
    list[tuple[str, ...]]
        Arguments of each ``tatsh-rescue`` command.
    """
    return [
        *(() if skip_build else (('build', *(('--fresh',) if fresh else ())),)),
        ('write', str(drive.device)),
        *((('sync', str(drive.device)),) if sync else ()),
    ]


async def update(
    settings: Settings,
    selector: str | None = None,
    *,
    debug: bool = False,
    fresh: bool = False,
    skip_build: bool = False,
    sync: bool = False,
) -> Drive:
    """
    Build, then write (and optionally sync) the rescue drive.

    The test machine is powered off first. Each step runs as root through
    :py:func:`~tatsh_rescue.privilege.run_as_root`.

    Parameters
    ----------
    settings : Settings
        Settings.
    selector : str | None
        Serial number or device of the drive (see :py:func:`~tatsh_rescue.devices.find_drive`).
    debug : bool
        Enable debug logging in the steps.
    fresh : bool
        Start the build from a new stage3.
    skip_build : bool
        Write the last build without building.
    sync : bool
        Save this machine into the vault.

    Returns
    -------
    Drive
        The drive that was updated.

    Raises
    ------
    StepFailed
        If a step fails.
    """
    drive = await find_drive(settings.drives, selector)
    if not is_root():
        await power_off(settings)
    for step in update_steps(drive, fresh=fresh, skip_build=skip_build, sync=sync):
        log.info('Running `tatsh-rescue %s`.', ' '.join(step))
        if status := await run_as_root(settings, step, debug=debug):
            msg = f'`tatsh-rescue {" ".join(step)}` exited with status {status}.'
            raise StepFailed(msg)
    return drive
