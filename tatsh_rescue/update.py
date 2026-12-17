"""Building and writing the rescue drive in one run."""

from __future__ import annotations

from typing import TYPE_CHECKING
import logging

from .bundle import build_bundle
from .devices import Drive, describe, find_drive
from .errors import RescueError
from .privilege import run_as_root
from .system import is_frozen, is_root, run
from .vm import power_off
from .write import TEST_IMAGE_SERIAL

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .config import Settings

__all__ = ('StepFailed', 'unmount_automounted', 'update', 'update_steps')

log = logging.getLogger(__name__)


class StepFailed(RescueError):
    """Raised when a step of an update exits with a non-zero status."""


async def unmount_automounted(drive: Drive, *, apply: bool = True) -> None:
    """
    Unmount what is mounted on a drive with ``udisksctl`` (as the user who mounted it).

    Parameters
    ----------
    drive : Drive
        The drive.
    apply : bool
        Unmount. Otherwise only log what would be unmounted.
    """
    for device in drive.mounted:
        if not apply:
            log.info('Would unmount `%s` (automounted) with udisksctl.', device)
            continue
        log.info('Unmounting `%s` (automounted).', device)
        await run('udisksctl', 'unmount', '--block-device', str(device), interactive=True)


def update_steps(target: Sequence[str], *, apply: bool, fresh: bool, skip_build: bool,
                 sync: bool) -> list[tuple[str, ...]]:
    """
    List the commands an update runs.

    Parameters
    ----------
    target : Sequence[str]
        Arguments that select the drive of the ``write`` and ``sync-vault`` steps (a device, or
        ``--image`` for the test image).
    apply : bool
        Pass ``--apply`` to each command. Otherwise each command rehearses.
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
    applied = ('--apply',) if apply else ()
    return [
        *(() if skip_build else (('build', *(('--fresh',) if fresh else ()), *applied),)),
        ('write', *target, *applied), *((('sync-vault', *target, *applied),) if sync else ())
    ]


async def update(settings: Settings,
                 selector: str | None = None,
                 *,
                 apply: bool = False,
                 debug: bool = False,
                 fresh: bool = False,
                 image: bool = False,
                 skip_build: bool = False,
                 sync: bool = False) -> str:
    """
    Build, then write (and optionally sync) the rescue drive or the test image.

    The test machine is powered off first. Each step runs as root through
    :py:func:`~tatsh_rescue.privilege.run_as_root`. Before the drive is written, the partitions
    the desktop mounted on it are unmounted with ``udisksctl``. Without ``apply``, each step
    rehearses, and the test machine and the mounted partitions are not changed.

    Parameters
    ----------
    settings : Settings
        Settings.
    selector : str | None
        Serial number or device of the drive (see :py:func:`~tatsh_rescue.devices.find_drive`).
        Ignored with ``image``.
    apply : bool
        Build and write. Otherwise each step rehearses.
    debug : bool
        Enable debug logging in the steps.
    fresh : bool
        Start the build from a new stage3.
    image : bool
        Write the VirtualBox test image instead of a drive.
    skip_build : bool
        Write the last build without building.
    sync : bool
        Save this machine into the vault.

    Returns
    -------
    str
        Serial number of the drive that was updated, or
        :py:data:`~tatsh_rescue.write.TEST_IMAGE_SERIAL`.

    Raises
    ------
    StepFailed
        If a step fails.
    """
    drive: Drive | None = None
    if image:
        serial, target = TEST_IMAGE_SERIAL, ('--image',)
    else:
        drive = await find_drive(settings.drives, selector)
        serial, target = drive.serial, (str(drive.device),)
    if not apply:
        log.info('Would power off the test machine if it is on.')
    elif not is_root():
        await power_off(settings)
    if sync and not is_frozen():
        if apply:
            await build_bundle(settings)
        else:
            log.info('Would build the single-file program for the vault if it is out of date.')
    for step in update_steps(target, apply=apply, fresh=fresh, skip_build=skip_build, sync=sync):
        if step[0] == 'write' and drive is not None:
            await unmount_automounted(await describe(drive.device, drive.serial), apply=apply)
        log.info('Running `tatsh-rescue %s`.', ' '.join(step))
        if status := await run_as_root(settings, step, debug=debug):
            msg = f'`tatsh-rescue {" ".join(step)}` exited with status {status}.'
            raise StepFailed(msg)
    return serial
