"""Test machine that boots a rescue drive or the test image with Secure Boot."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, TypeVar
import logging
import os
import re

import anyio

from .devices import has_rescue_layout
from .progress import step
from .qemu import QEMU
from .system import as_root, run
from .virtualbox import VirtualBox
from .vmbase import Disk, VMError

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from .config import Settings
    from .devices import Drive
    from .vmbase import VMBackend

__all__ = ('BY_ID_DIR', 'DONE_MARKER', 'READY_MARKER', 'SELFTEST_COMMAND', 'SelfTestResult',
           'backend_for', 'boot_and_test', 'by_id_link', 'check_drive', 'grant_drive_access',
           'parse_results', 'power_off', 'run_selftest', 'secure_boot_lists')

log = logging.getLogger(__name__)

_T = TypeVar('_T')

READY_MARKER = 'tatsh-rescue-ready'
"""
Text the console probe writes to the serial port.

:meta hide-value:
"""
DONE_MARKER = 'tatsh-rescue-done'
"""
Text that ends the self-test output on the serial port (followed by the exit status).

:meta hide-value:
"""
SELFTEST_COMMAND = 'tatsh-rescue rescue selftest'
"""
Command typed into the console of the test machine.

:meta hide-value:
"""
BY_ID_DIR = Path('/dev/disk/by-id')
"""
Directory of block device links by ID.

:meta hide-value:
"""
_RESULT = re.compile(r'^(?P<status>PASS|FAIL) (?P<name>\S+)\s*$')
_DONE = re.compile(rf'^{DONE_MARKER} (?P<status>\d+)\s*$')
_POLL_SECONDS = 5


class SelfTestResult(NamedTuple):
    """Result of the self-test in the test machine."""

    failed: tuple[str, ...]
    """Checks that failed."""
    passed: tuple[str, ...]
    """Checks that passed."""
    status: int
    """Exit status of the self-test script."""
    @property
    def ok(self) -> bool:
        """Whether every check passed."""
        return not self.failed and self.status == 0


def backend_for(settings: Settings) -> VMBackend:
    """
    Get the virtual machine program of the settings.

    Parameters
    ----------
    settings : Settings
        Settings with ``vm.backend``.

    Returns
    -------
    VMBackend
        QEMU or VirtualBox.
    """
    match settings.vm.backend:
        case 'virtualbox':
            return VirtualBox(settings)
        case _:
            return QEMU(settings)


def parse_results(log_text: str) -> SelfTestResult | None:
    """
    Parse self-test output from the serial port log.

    Parameters
    ----------
    log_text : str
        Serial port log.

    Returns
    -------
    SelfTestResult | None
        The result, or :py:data:`None` while the end marker has not arrived.
    """
    passed: list[str] = []
    failed: list[str] = []
    for line in log_text.replace('\r', '').splitlines():
        if done := _DONE.match(line):
            return SelfTestResult(failed=tuple(failed),
                                  passed=tuple(passed),
                                  status=int(done['status']))
        if result := _RESULT.match(line):
            (passed if result['status'] == 'PASS' else failed).append(result['name'])
    return None


async def secure_boot_lists(settings: Settings) -> dict[str, bytes]:
    """
    Read this machine's Secure Boot variables as EFI signature lists.

    Parameters
    ----------
    settings : Settings
        Settings with the EFI variables directory.

    Returns
    -------
    dict[str, bytes]
        ``PK``, ``KEK``, ``db``, and ``dbx`` without their four attribute bytes.

    Raises
    ------
    VMError
        If a variable cannot be read.
    """
    lists: dict[str, bytes] = {}
    for name, var in sorted(settings.secure_boot.efi_variables.items()):
        path = settings.secure_boot.efivars_dir / var
        try:
            lists[name] = (await anyio.Path(path).read_bytes())[4:]
        except OSError as e:
            msg = f'Cannot read `{path}`: {e.strerror}.'
            raise VMError(msg) from e
    return lists


async def by_id_link(drive: Drive, directory: Path = BY_ID_DIR) -> Path:
    """
    Find the drive's ``usb-*`` link by ID (stable across ``/dev/sdX`` letter changes).

    Parameters
    ----------
    drive : Drive
        The drive.
    directory : Path
        Directory of links by ID.

    Returns
    -------
    Path
        The link.

    Raises
    ------
    VMError
        If the directory does not have a ``usb-`` link to the drive.
    """
    async for link in anyio.Path(directory).glob('usb-*'):
        if Path(await link.resolve()) == drive.device:
            return Path(link)
    msg = f'{directory} does not have a usb-* link to {drive.device}.'
    raise VMError(msg)


def check_drive(settings: Settings, drive: Drive) -> None:
    """
    Check that a drive can be booted in the test machine.

    Parameters
    ----------
    settings : Settings
        Settings with the partition names.
    drive : Drive
        The drive.

    Raises
    ------
    VMError
        If the drive does not have the rescue layout, or something on it is mounted or open.
    """
    if not has_rescue_layout(drive, settings.drives):
        missing = ', '.join(sorted(set(settings.drives.labels) - set(drive.partitions)))
        msg = f'{drive.device} does not have the {missing} partitions. Write the drive first.'
        raise VMError(msg)
    if drive.mounted:
        msg = f'{drive.device} has mounted devices ({", ".join(map(str, drive.mounted))}). '
        msg += 'Unmount them first.'
        raise VMError(msg)
    if drive.busy:
        msg = f'{drive.device} has an open vault or other mapping on it. Close it first.'
        raise VMError(msg)


async def grant_drive_access(settings: Settings, drive: Drive) -> None:
    """
    Let this user read and write the drive until it is unplugged.

    Parameters
    ----------
    settings : Settings
        Settings with the ``sudo`` prefix.
    drive : Drive
        The drive.
    """
    if os.access(drive.device, os.R_OK | os.W_OK):
        log.info('This user already has read and write access to `%s`.', drive.device)
    else:
        user = os.environ.get('USER') or str(os.getuid())
        await run(*as_root(settings, 'setfacl', '-m', f'u:{user}:rw', str(drive.device)),
                  interactive=True)
        log.info('Read and write access to `%s` granted until it is unplugged.', drive.device)


async def power_off(settings: Settings) -> None:
    """
    Power off the test machine if it is on (running, paused, or stuck).

    Parameters
    ----------
    settings : Settings
        Settings with the machine name and the virtual machine program.
    """
    await backend_for(settings).power_off()


async def _serial_text(settings: Settings) -> str:
    path = anyio.Path(settings.vm.serial_log)
    return await path.read_text(encoding='utf-8', errors='replace') if await path.exists() else ''


async def run_selftest(settings: Settings,
                       backend: VMBackend,
                       *,
                       keep_running: bool = False) -> SelfTestResult:
    """
    Boot the prepared test machine, type the self-test into its console, and collect the result.

    The machine has a window unless ``vm.hidden`` is set.

    Parameters
    ----------
    settings : Settings
        Settings with the machine name, window mode, serial log, and time limits.
    backend : VMBackend
        The virtual machine program.
    keep_running : bool
        Do not power off the machine afterwards.

    Returns
    -------
    SelfTestResult
        The result.

    Raises
    ------
    VMError
        If the console does not respond or the self-test does not finish in time.
    """
    name = settings.vm.name
    await anyio.Path(settings.vm.serial_log).unlink(missing_ok=True)
    await backend.start()
    try:

        async def ready() -> bool | None:
            if READY_MARKER in await _serial_text(settings):
                return True
            # The leading line declines the vault prompt of the login hook when it is shown.
            await backend.type_text(f'n\necho {READY_MARKER} >/dev/ttyS0\n')
            return None

        with step('Boot the test machine'):
            with anyio.move_on_after(settings.vm.boot_timeout) as boot:
                await _poll(ready)
            if boot.cancelled_caught:
                msg = (f'`{name}` did not show a shell prompt within {settings.vm.boot_timeout} '
                       'seconds.')
                raise VMError(msg)
        with step('Run the self-test'):
            await backend.type_text(
                f'{SELFTEST_COMMAND} >/dev/ttyS0 2>&1; echo "{DONE_MARKER} $?" >/dev/ttyS0\n')

            async def finished() -> SelfTestResult | None:
                return parse_results(await _serial_text(settings))

            with anyio.move_on_after(settings.vm.test_timeout):
                return await _poll(finished)
            msg = f'The self-test did not finish within {settings.vm.test_timeout} seconds.'
            raise VMError(msg)
    finally:
        if not keep_running:
            await backend.power_off()


async def boot_and_test(settings: Settings,
                        drive: Drive | None,
                        *,
                        keep_running: bool = False) -> SelfTestResult:
    """
    Prepare the test machine for a drive or the test image, boot it, and run the self-test.

    Parameters
    ----------
    settings : Settings
        Settings (``vm.backend`` selects QEMU or VirtualBox).
    drive : Drive | None
        The drive, or :py:data:`None` for the test image.
    keep_running : bool
        Do not power off the machine afterwards.

    Returns
    -------
    SelfTestResult
        The result.

    Raises
    ------
    VMError
        If run as root, the drive or the test image is not usable, or the self-test fails to run.
    """
    if os.geteuid() == 0:
        msg = 'Run this as the user who owns the test machine, not as root.'
        raise VMError(msg)
    image = settings.vm.test_image
    if drive is None:
        if not await anyio.Path(image).is_file():
            msg = f'No test image at {image}. Run `tatsh-rescue write --image`.'
            raise VMError(msg)
        if not os.access(image, os.R_OK | os.W_OK):
            msg = f'{image} is not readable and writable by this user. Run `tatsh-rescue write '
            msg += '--image` again.'
            raise VMError(msg)
    else:
        check_drive(settings, drive)
    backend = backend_for(settings)
    with step('Prepare the test machine'):
        lists = await secure_boot_lists(settings)
        if drive is None:
            disk = Disk(device=False, path=image)
        else:
            await grant_drive_access(settings, drive)
            disk = Disk(device=True, path=await by_id_link(drive))
        await backend.prepare(lists, disk)
    return await run_selftest(settings, backend, keep_running=keep_running)


async def _poll(check: Callable[[], Awaitable[_T | None]]) -> _T:
    while True:
        if (value := await check()) is not None:
            return value
        await anyio.sleep(_POLL_SECONDS)
