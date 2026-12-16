"""VirtualBox test machine that boots a rescue drive or the test image with Secure Boot."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple
import logging
import os
import re
import shlex
import uuid

import anyio

from .devices import has_rescue_layout
from .errors import CommandFailed, RescueError
from .progress import step
from .system import as_root, output, run, time_limit

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

    from .config import Settings
    from .devices import Drive

__all__ = (
    'BY_ID_DIR',
    'CONTROLLER',
    'DONE_MARKER',
    'READY_MARKER',
    'SELFTEST_COMMAND',
    'VBOXMANAGE_TIMEOUT',
    'SelfTestResult',
    'VMError',
    'attach_disk',
    'boot_and_test',
    'by_id_link',
    'check_drive',
    'configure_nvram',
    'ensure_vm',
    'grant_drive_access',
    'parse_results',
    'power_off',
    'run_selftest',
    'secure_boot_lists',
    'vm_info',
    'vmdk_descriptor',
)

log = logging.getLogger(__name__)

CONTROLLER = 'SATA'
"""
Name of the storage controller of the test machine.

:meta hide-value:
"""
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
VBOXMANAGE_TIMEOUT = 120
"""
Seconds after which a ``VBoxManage`` call is stopped (a stuck ``VBoxSVC`` blocks it).

:meta hide-value:
"""
_RESULT = re.compile(r'^(?P<status>PASS|FAIL) (?P<name>\S+)\s*$')
_DONE = re.compile(rf'^{DONE_MARKER} (?P<status>\d+)\s*$')
_OFF_STATES = frozenset({'aborted', 'poweroff', 'saved'})
_POLL_SECONDS = 5
_SECTOR = 512
BY_ID_DIR = Path('/dev/disk/by-id')
"""
Directory of block device links by ID.

:meta hide-value:
"""


class VMError(RescueError):
    """Raised when the test machine cannot be prepared or the self-test does not finish."""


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
            return SelfTestResult(
                failed=tuple(failed), passed=tuple(passed), status=int(done['status'])
            )
        if result := _RESULT.match(line):
            (passed if result['status'] == 'PASS' else failed).append(result['name'])
    return None


def vmdk_descriptor(target: Path, size: int, *, device: bool) -> str:
    """
    Write a VMDK descriptor that points at a raw image or device.

    Parameters
    ----------
    target : Path
        Image file or block device.
    size : int
        Size in bytes (a multiple of 512).
    device : bool
        Whether the target is a block device.

    Returns
    -------
    str
        Descriptor text.

    Raises
    ------
    VMError
        If the size is not a multiple of 512.
    """
    if size % _SECTOR:
        msg = f'`{target}` is {size} bytes, not a multiple of {_SECTOR}.'
        raise VMError(msg)
    kind = 'fullDevice' if device else 'monolithicFlat'
    return (
        '# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n'
        f'createType="{kind}"\n\n# Extent description\n'
        f'RW {size // _SECTOR} FLAT "{target}" 0\n\n'
        '# The Disk Data Base\n#DDB\n\nddb.virtualHWVersion = "4"\nddb.adapterType="ide"\n'
    )


def _extent(descriptor: str) -> list[str]:
    # VirtualBox adds UUID and geometry lines on attach. Only the type and the extent matter.
    return [line for line in descriptor.splitlines() if line.startswith(('createType=', 'RW '))]


async def _vbox(*args: str, quiet: bool = False) -> str:
    with time_limit(VBOXMANAGE_TIMEOUT, shlex.join(('VBoxManage', *args))):
        return await output('VBoxManage', *args, quiet=quiet)


async def vm_info(name: str) -> dict[str, str] | None:
    """
    Read ``VBoxManage showvminfo --machinereadable``.

    Parameters
    ----------
    name : str
        Machine name.

    Returns
    -------
    dict[str, str] | None
        Keys and values with quotes removed, or :py:data:`None` if the machine does not exist.

    Raises
    ------
    CommandTimedOut
        If a ``VBoxManage`` call does not finish within :py:data:`VBOXMANAGE_TIMEOUT` seconds.
    """  # ruff: ignore[docstring-extraneous-exception]
    if f'"{name}" {{' not in await _vbox('list', 'vms'):
        return None
    info: dict[str, str] = {}
    for line in (await _vbox('showvminfo', name, '--machinereadable')).splitlines():
        key, sep, value = line.partition('=')
        if sep:
            info[key.strip('"')] = value.strip('"')
    return info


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


async def ensure_vm(settings: Settings) -> Path:
    """
    Create the test machine if needed and set its hardware and serial port.

    Parameters
    ----------
    settings : Settings
        Settings with the machine name, memory, processors, and serial log.

    Returns
    -------
    Path
        The machine's directory.

    Raises
    ------
    CommandTimedOut
        If a ``VBoxManage`` call does not finish within :py:data:`VBOXMANAGE_TIMEOUT` seconds.
    VMError
        If the machine is running.
    """  # ruff: ignore[docstring-extraneous-exception]
    name = settings.vm.name
    if (info := await vm_info(name)) is None:
        await _vbox('createvm', '--name', name, '--ostype', settings.vm.os_type, '--register')
        await _vbox(
            'storagectl',
            name,
            '--name',
            CONTROLLER,
            '--add',
            'sata',
            '--controller',
            'IntelAhci',
            '--portcount',
            '1',
        )
        log.info('Created VirtualBox machine `%s`.', name)
        info = await vm_info(name) or {}
    if info.get('VMState') not in _OFF_STATES:
        msg = f'VirtualBox machine `{name}` is running. Power it off first.'
        raise VMError(msg)
    await anyio.Path(settings.vm.serial_log.parent).mkdir(parents=True, exist_ok=True)
    await _vbox(
        'modifyvm',
        name,
        '--memory',
        str(settings.vm.memory),
        '--cpus',
        str(settings.vm.cpus),
        '--firmware',
        'efi64',
        '--graphicscontroller',
        'vmsvga',
        '--vram',
        '16',
        '--nic1',
        'nat',
        '--audio-enabled',
        'off',
        '--usb-ohci',
        'off',
        '--usb-ehci',
        'off',
        '--usb-xhci',
        'off',
        '--rtc-use-utc',
        'on',
        '--boot1',
        'disk',
        '--boot2',
        'none',
        '--boot3',
        'none',
        '--boot4',
        'none',
        '--uart1',
        '0x3F8',
        '4',
        '--uart-mode1',
        'file',
        str(settings.vm.serial_log),
    )
    return Path(info['CfgFile']).parent


async def configure_nvram(settings: Settings, lists: Mapping[str, bytes]) -> None:
    """
    Give the test machine this machine's Secure Boot variables and turn Secure Boot on.

    Variables are replaced only when they differ.

    Parameters
    ----------
    settings : Settings
        Settings with the machine name.
    lists : Mapping[str, bytes]
        Signature lists from :py:func:`secure_boot_lists`.

    Raises
    ------
    CommandTimedOut
        If a ``VBoxManage`` call does not finish within :py:data:`VBOXMANAGE_TIMEOUT` seconds.
    VMError
        If a variable does not take the new value.
    """  # ruff: ignore[docstring-extraneous-exception]
    name = settings.vm.name
    try:
        await _vbox('modifynvram', name, 'listvars', quiet=True)
    except RescueError:
        await _vbox('modifynvram', name, 'inituefivarstore')
        await _vbox('modifynvram', name, 'enrollmssignatures')
        await _vbox('modifynvram', name, 'enrollorclpk')
    async with anyio.TemporaryDirectory() as tmp:
        current = anyio.Path(tmp) / 'current'
        wanted = anyio.Path(tmp) / 'wanted'
        for var, data in lists.items():
            await current.unlink(missing_ok=True)
            try:
                await _vbox(
                    'modifynvram',
                    name,
                    'queryvar',
                    f'--name={var}',
                    f'--filename={current}',
                    quiet=True,
                )
            except RescueError:
                log.debug('NVRAM variable `%s` is not set yet.', var)
            if await current.exists() and await current.read_bytes() == data:
                continue
            await wanted.write_bytes(data)
            await _vbox('modifynvram', name, 'changevar', f'--name={var}', f'--filename={wanted}')
            await _vbox('modifynvram', name, 'queryvar', f'--name={var}', f'--filename={current}')
            if await current.read_bytes() != data:
                msg = f'NVRAM variable `{var}` of `{name}` did not take the new value.'
                raise VMError(msg)
            log.info('NVRAM `%s` set from this machine.', var)
    await _vbox('modifynvram', name, 'secureboot', '--enable')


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
        await run(
            *as_root(settings, 'setfacl', '-m', f'u:{user}:rw', str(drive.device)), interactive=True
        )
        log.info('Read and write access to `%s` granted until it is unplugged.', drive.device)


async def attach_disk(settings: Settings, vm_dir: Path, target: Path, *, device: bool) -> None:
    """
    Point the test machine's disk at an image file or a block device.

    Parameters
    ----------
    settings : Settings
        Settings with the machine name.
    vm_dir : Path
        The machine's directory.
    target : Path
        Image file or block device (for a drive, its ``/dev/disk/by-id`` link).
    device : bool
        Whether the target is a block device.

    Raises
    ------
    CommandTimedOut
        If a ``VBoxManage`` call does not finish within :py:data:`VBOXMANAGE_TIMEOUT` seconds.
    VMError
        If the size of the target is not a multiple of 512.
    """  # ruff: ignore[docstring-extraneous-exception]
    name = settings.vm.name
    if device:
        size = int(await output('blockdev', '--getsize64', str(target)))
    else:
        size = (await anyio.Path(target).stat()).st_size
    vmdk = vm_dir / f'{uuid.uuid5(uuid.NAMESPACE_URL, str(target))}.vmdk'
    descriptor = vmdk_descriptor(target, size, device=device)
    info = await vm_info(name) or {}
    current = info.get(f'{CONTROLLER}-0-0', 'none')
    vmdk_file = anyio.Path(vmdk)
    existing = await vmdk_file.read_text(encoding='utf-8') if await vmdk_file.exists() else ''
    if current == str(vmdk) and _extent(existing) == _extent(descriptor):
        log.info('The disk `%s` is already attached.', vmdk)
        return
    if current != 'none':
        await _vbox(
            'storageattach',
            name,
            '--storagectl',
            CONTROLLER,
            '--port',
            '0',
            '--device',
            '0',
            '--medium',
            'none',
        )
        if Path(current).parent == vm_dir:
            await _vbox('closemedium', 'disk', current)
    if existing and current != str(vmdk):
        try:
            await _vbox('closemedium', 'disk', str(vmdk), quiet=True)
        except CommandFailed:
            log.debug('`%s` was not registered.', vmdk)
    await vmdk_file.write_text(descriptor, encoding='utf-8')
    await vmdk_file.chmod(0o600)
    await _vbox(
        'storageattach',
        name,
        '--storagectl',
        CONTROLLER,
        '--port',
        '0',
        '--device',
        '0',
        '--type',
        'hdd',
        '--medium',
        str(vmdk),
    )
    log.info('The disk of `%s` is `%s`.', name, target)


async def power_off(settings: Settings) -> None:
    """
    Power off the test machine unless it is off, aborted, or saved (running, paused, or stuck).

    Parameters
    ----------
    settings : Settings
        Settings with the machine name.

    Raises
    ------
    CommandTimedOut
        If a ``VBoxManage`` call does not finish within :py:data:`VBOXMANAGE_TIMEOUT` seconds.
    """  # ruff: ignore[docstring-extraneous-exception]
    if (info := await vm_info(settings.vm.name)) is not None and info.get(
        'VMState'
    ) not in _OFF_STATES:
        await _vbox('controlvm', settings.vm.name, 'poweroff', quiet=True)


async def _serial_text(settings: Settings) -> str:
    path = anyio.Path(settings.vm.serial_log)
    return await path.read_text(encoding='utf-8', errors='replace') if await path.exists() else ''


async def run_selftest(settings: Settings, *, keep_running: bool = False) -> SelfTestResult:
    """
    Boot the test machine, type the self-test into its console, and collect the result.

    The machine has a window unless ``vm.hidden`` is set.

    Parameters
    ----------
    settings : Settings
        Settings with the machine name, window mode, serial log, and time limits.
    keep_running : bool
        Do not power off the machine afterwards.

    Returns
    -------
    SelfTestResult
        The result.

    Raises
    ------
    CommandTimedOut
        If a ``VBoxManage`` call does not finish within :py:data:`VBOXMANAGE_TIMEOUT` seconds.
    VMError
        If the console does not respond or the self-test does not finish in time.
    """  # ruff: ignore[docstring-extraneous-exception]
    name = settings.vm.name
    await anyio.Path(settings.vm.serial_log).unlink(missing_ok=True)
    await _vbox('startvm', name, '--type', 'headless' if settings.vm.hidden else 'gui')
    try:

        async def ready() -> bool | None:
            if READY_MARKER in await _serial_text(settings):
                return True
            # The leading line declines the vault prompt of the login hook when it is shown.
            await _vbox(
                'controlvm', name, 'keyboardputstring', f'n\necho {READY_MARKER} >/dev/ttyS0\n'
            )
            return None

        with step('Boot the test machine'):
            with anyio.move_on_after(settings.vm.boot_timeout) as boot:
                await _poll(ready)
            if boot.cancelled_caught:
                msg = (
                    f'`{name}` did not show a shell prompt within {settings.vm.boot_timeout} '
                    'seconds.'
                )
                raise VMError(msg)
        with step('Run the self-test'):
            await _vbox(
                'controlvm',
                name,
                'keyboardputstring',
                f'{SELFTEST_COMMAND} >/dev/ttyS0 2>&1; echo "{DONE_MARKER} $?" >/dev/ttyS0\n',
            )

            async def finished() -> SelfTestResult | None:
                return parse_results(await _serial_text(settings))

            with anyio.move_on_after(settings.vm.test_timeout):
                return await _poll(finished)
            msg = f'The self-test did not finish within {settings.vm.test_timeout} seconds.'
            raise VMError(msg)
    finally:
        if not keep_running:
            await power_off(settings)


async def boot_and_test(
    settings: Settings, drive: Drive | None, *, keep_running: bool = False
) -> SelfTestResult:
    """
    Prepare the test machine for a drive or the test image, boot it, and run the self-test.

    Parameters
    ----------
    settings : Settings
        Settings.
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
    CommandTimedOut
        If a ``VBoxManage`` call does not finish within :py:data:`VBOXMANAGE_TIMEOUT` seconds.
    VMError
        If run as root, the test image is missing, or the self-test fails to run.
    """  # ruff: ignore[docstring-extraneous-exception]
    if os.geteuid() == 0:
        msg = 'Run this as the user who created the VirtualBox machine, not as root.'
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
    with step('Prepare the test machine'):
        lists = await secure_boot_lists(settings)
        vm_dir = await ensure_vm(settings)
        await configure_nvram(settings, lists)
        if drive is None:
            await attach_disk(settings, vm_dir, image, device=False)
        else:
            await grant_drive_access(settings, drive)
            await attach_disk(settings, vm_dir, await by_id_link(drive), device=True)
        for line in (await _vbox('modifynvram', settings.vm.name, 'listvars')).splitlines():
            log.info('NVRAM variable %s.', line.strip())
    return await run_selftest(settings, keep_running=keep_running)


async def _poll[T](check: Callable[[], Awaitable[T | None]]) -> T:
    while True:
        if (value := await check()) is not None:
            return value
        await anyio.sleep(_POLL_SECONDS)
