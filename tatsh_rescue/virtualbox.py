"""VirtualBox test machine."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, override
import logging
import shlex
import uuid

import anyio

from .errors import CommandFailed, RescueError
from .system import output, time_limit
from .vmbase import VMBackend, VMError

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .config import Settings
    from .vmbase import Disk

__all__ = (
    'CONTROLLER',
    'VBOXMANAGE_TIMEOUT',
    'VirtualBox',
    'attach_disk',
    'configure_nvram',
    'ensure_vm',
    'vm_info',
    'vmdk_descriptor',
)

log = logging.getLogger(__name__)

CONTROLLER = 'SATA'
"""
Name of the storage controller of the test machine.

:meta hide-value:
"""
VBOXMANAGE_TIMEOUT = 120
"""
Seconds after which a ``VBoxManage`` call is stopped (a stuck ``VBoxSVC`` blocks it).

:meta hide-value:
"""
_OFF_STATES = frozenset({'aborted', 'poweroff', 'saved'})
_SECTOR = 512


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
        Signature lists of ``PK``, ``KEK``, ``db``, and ``dbx``.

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


async def attach_disk(settings: Settings, vm_dir: Path, target: Path, *, device: bool) -> None:
    """
    Point the test machine's disk at an image file or a block device.

    The descriptor is rewritten only when its type or extent changes.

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


class VirtualBox(VMBackend):
    """The test machine in VirtualBox (``VBoxManage``)."""

    @override
    async def is_running(self) -> bool:
        info = await vm_info(self.settings.vm.name)
        return info is not None and info.get('VMState') not in _OFF_STATES

    @override
    async def power_off(self) -> None:
        if await self.is_running():
            await _vbox('controlvm', self.settings.vm.name, 'poweroff', quiet=True)

    @override
    async def prepare(self, lists: Mapping[str, bytes], disk: Disk) -> None:
        vm_dir = await ensure_vm(self.settings)
        await configure_nvram(self.settings, lists)
        await attach_disk(self.settings, vm_dir, disk.path, device=disk.device)
        for line in (await _vbox('modifynvram', self.settings.vm.name, 'listvars')).splitlines():
            log.info('NVRAM variable %s.', line.strip())

    @override
    async def start(self) -> None:
        kind = 'headless' if self.settings.vm.hidden else 'gui'
        await _vbox('startvm', self.settings.vm.name, '--type', kind)

    @override
    async def type_text(self, text: str) -> None:
        await _vbox('controlvm', self.settings.vm.name, 'keyboardputstring', text)
