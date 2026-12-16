"""QEMU test machine with OVMF and Secure Boot."""

from __future__ import annotations

from contextlib import asynccontextmanager
from fnmatch import fnmatch
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self, cast, override
import json
import logging
import os
import string

from anyio.streams.buffered import BufferedByteReceiveStream
from virt.firmware.efi import efivar  # type: ignore[import-untyped]
from virt.firmware.varstore import edk2  # type: ignore[import-untyped]
import anyio
import anyio.to_thread

from .system import run, time_limit
from .vmbase import VMBackend, VMError

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Mapping

    from anyio.abc import SocketStream

    from .config import QEMUSettings
    from .vmbase import Disk

__all__ = (
    'KVM_DEVICE',
    'QEMU',
    'QEMU_START_TIMEOUT',
    'QMP',
    'firmware_paths',
    'key_codes',
    'write_varstore',
)

log = logging.getLogger(__name__)

KVM_DEVICE = Path('/dev/kvm')
"""
KVM device.

:meta hide-value:
"""
QEMU_START_TIMEOUT = 60
"""
Seconds after which starting QEMU is stopped.

:meta hide-value:
"""
_KEY_SECONDS = 0.02
_MAX_LINE = 1 << 20
_POWER_OFF_SECONDS = 30
_CLOSED = (OSError, anyio.BrokenResourceError, anyio.EndOfStream, anyio.IncompleteRead)
_SHIFTED = dict(zip('!@#$%^&*()_+{}|:"~<>?', "1234567890-=[]\\;'`,./", strict=True))
_SYMBOLS = {
    '\n': 'ret',
    '\t': 'tab',
    ' ': 'spc',
    "'": 'apostrophe',
    ',': 'comma',
    '-': 'minus',
    '.': 'dot',
    '/': 'slash',
    ';': 'semicolon',
    '=': 'equal',
    '[': 'bracket_left',
    '\\': 'backslash',
    ']': 'bracket_right',
    '`': 'grave_accent',
}


def key_codes(char: str) -> list[str]:
    """
    Get the QEMU key codes that type a character on a US keyboard.

    Parameters
    ----------
    char : str
        Printable ASCII, a tab, or a newline.

    Returns
    -------
    list[str]
        Key codes pressed together (``shift`` first when needed).

    Raises
    ------
    VMError
        If the character cannot be typed.
    """
    if char in string.ascii_lowercase or char in string.digits:
        return [char]
    if char in string.ascii_uppercase:
        return ['shift', char.lower()]
    if char in _SYMBOLS:
        return [_SYMBOLS[char]]
    if char in _SHIFTED:
        return ['shift', *key_codes(_SHIFTED[char])]
    msg = f'Cannot type {char!r} on the console.'
    raise VMError(msg)


def _matches(descriptor: Mapping[str, Any]) -> tuple[Path, Path] | None:
    mapping = descriptor.get('mapping', {})
    features = set(descriptor.get('features', ()))
    executable = mapping.get('executable', {})
    template = mapping.get('nvram-template', {})
    wanted = (
        'uefi' in descriptor.get('interface-types', ()),
        (mapping.get('device'), mapping.get('mode', 'split')) == ('flash', 'split'),
        {'requires-smm', 'secure-boot'} <= features,
        'enrolled-keys' not in features,
        (executable.get('format'), template.get('format')) == ('raw', 'raw'),
    )
    if not all(wanted):
        return None
    for target in descriptor.get('targets', ()):
        if target.get('architecture') == 'x86_64' and any(
            fnmatch('pc-q35-10.0', machine) for machine in target.get('machines', ())
        ):
            return Path(executable['filename']), Path(template['filename'])
    return None


async def firmware_paths(qemu: QEMUSettings) -> tuple[Path, Path]:
    """
    Find OVMF code with Secure Boot and its empty variable store.

    Parameters
    ----------
    qemu : QEMUSettings
        Settings with the files, or the directory of firmware descriptors.

    Returns
    -------
    tuple[Path, Path]
        The code and the variable store template.

    Raises
    ------
    VMError
        If no descriptor describes raw OVMF code with Secure Boot and SMM for q35.
    """
    if qemu.firmware_code is not None and qemu.firmware_vars is not None:
        return qemu.firmware_code, qemu.firmware_vars
    directory = anyio.Path(qemu.firmware_descriptors)
    if await directory.is_dir():
        for path in sorted([p async for p in directory.glob('*.json')]):
            try:
                descriptor = json.loads(await path.read_text(encoding='utf-8'))
            except (OSError, json.JSONDecodeError):
                log.debug('Skipping firmware descriptor `%s`.', path)
                continue
            if isinstance(descriptor, dict) and (found := _matches(descriptor)) is not None:
                log.debug('Firmware from `%s`.', path)
                return found
    msg = (
        f'No firmware descriptor in {qemu.firmware_descriptors} describes OVMF with Secure Boot. '
        'Install OVMF (edk2) or set vm.qemu.firmware_code and vm.qemu.firmware_vars.'
    )
    raise VMError(msg)


def write_varstore(template: Path, dest: Path, lists: Mapping[str, bytes]) -> None:
    """
    Write an OVMF variable store with Secure Boot variables and Secure Boot on.

    Parameters
    ----------
    template : Path
        Empty variable store (raw).
    dest : Path
        New variable store.
    lists : Mapping[str, bytes]
        ``PK``, ``KEK``, ``db``, and ``dbx`` as EFI signature lists.

    Raises
    ------
    VMError
        If the template is not an OVMF variable store.
    """
    try:
        store = cast('Any', edk2).Edk2VarStore(str(template))
    except (OSError, RuntimeError, ValueError) as e:
        msg = f'`{template}` is not an OVMF variable store: {e}'
        raise VMError(msg) from e
    variables = store.get_varlist()
    for name, data in lists.items():
        variables[name] = cast('Any', efivar).EfiVar(name, data=data)
    variables.enable_secureboot()
    store.write_varstore(str(dest), variables)


class QMP:
    """A connection to the QEMU Machine Protocol socket."""

    def __init__(self, stream: SocketStream) -> None:
        self._reader = BufferedByteReceiveStream(stream)
        self._stream = stream

    @classmethod
    @asynccontextmanager
    async def connect(cls, path: Path) -> AsyncGenerator[Self]:
        """
        Connect and negotiate capabilities.

        Parameters
        ----------
        path : Path
            The socket.

        Yields
        ------
        Self
            The connection.

        Raises
        ------
        OSError
            If the socket does not accept connections.
        """  # ruff: ignore[docstring-extraneous-exception]
        async with await anyio.connect_unix(path) as stream:
            qmp = cls(stream)
            await qmp._message()
            await qmp.execute('qmp_capabilities')
            yield qmp

    async def _message(self) -> dict[str, Any]:
        while True:
            message = json.loads(await self._reader.receive_until(b'\n', _MAX_LINE))
            if 'event' not in message:
                return cast('dict[str, Any]', message)

    async def execute(self, command: str, **arguments: Any) -> Any:
        """
        Run a command.

        Parameters
        ----------
        command : str
            Command name.
        **arguments : Any
            Command arguments.

        Returns
        -------
        Any
            The ``return`` value.

        Raises
        ------
        VMError
            If QEMU reports an error.
        """
        request: dict[str, Any] = {'execute': command}
        if arguments:
            request['arguments'] = arguments
        await self._stream.send(json.dumps(request).encode() + b'\n')
        reply = await self._message()
        if 'error' in reply:
            msg = f'QMP `{command}` failed: {reply["error"].get("desc", reply["error"])}.'
            raise VMError(msg)
        return reply.get('return')


class QEMU(VMBackend):
    """The test machine in QEMU with OVMF (q35 with SMM, Secure Boot)."""

    _disk: Disk | None = None

    @property
    def _base(self) -> Path:
        return self.settings.vm.qemu.machine_dir / self.settings.vm.name

    @property
    def pid_file(self) -> Path:
        """Process ID file of the machine."""
        return self._base.with_suffix('.pid')

    @property
    def qmp_socket(self) -> Path:
        """QMP socket of the machine."""
        return self._base.with_suffix('.qmp')

    @property
    def varstore(self) -> Path:
        """OVMF variable store of the machine."""
        return self._base.with_suffix('.vars.fd')

    @override
    async def is_running(self) -> bool:
        try:
            async with QMP.connect(self.qmp_socket) as qmp:
                await qmp.execute('query-status')
        except _CLOSED:
            return False
        return True

    async def _process_alive(self) -> bool:
        try:
            pid = int(await anyio.Path(self.pid_file).read_text(encoding='utf-8'))
            os.kill(pid, 0)
        except (OSError, ValueError):
            return False
        return True

    @override
    async def power_off(self) -> None:
        if not await self.is_running():
            return
        try:
            async with QMP.connect(self.qmp_socket) as qmp:
                await qmp.execute('quit')
        except _CLOSED:
            log.debug('QEMU closed the QMP connection while quitting.')
        with time_limit(_POWER_OFF_SECONDS, f'QEMU machine `{self.settings.vm.name}` to stop'):
            while await self.is_running() or await self._process_alive():  # ruff: ignore[async-busy-wait]
                await anyio.sleep(0.5)

    @override
    async def prepare(self, lists: Mapping[str, bytes], disk: Disk) -> None:
        if await self.is_running():
            msg = f'QEMU machine `{self.settings.vm.name}` is running. Power it off first.'
            raise VMError(msg)
        _, template = await firmware_paths(self.settings.vm.qemu)
        await anyio.Path(self._base.parent).mkdir(mode=0o700, parents=True, exist_ok=True)
        await anyio.to_thread.run_sync(write_varstore, template, self.varstore, lists)
        await anyio.Path(self.varstore).chmod(0o600)
        log.info('Secure Boot variables of `%s` set from this machine.', self.settings.vm.name)
        self._disk = disk

    def _accelerator(self) -> str:
        match self.settings.vm.qemu.accelerator:
            case 'auto' if os.access(KVM_DEVICE, os.R_OK | os.W_OK):
                return 'kvm'
            case 'auto':
                log.warning(
                    '%s is not usable by this user (add the user to the kvm group). The test '
                    'machine is emulated and slow.',
                    KVM_DEVICE,
                )
                return 'tcg'
            case accelerator:
                return accelerator

    @override
    async def start(self) -> None:
        if self._disk is None:
            msg = 'Prepare the QEMU machine before starting it.'
            raise VMError(msg)
        vm = self.settings.vm
        code, _ = await firmware_paths(vm.qemu)
        accelerator = self._accelerator()
        await anyio.Path(vm.serial_log.parent).mkdir(parents=True, exist_ok=True)
        await anyio.Path(self.qmp_socket).unlink(missing_ok=True)
        with time_limit(QEMU_START_TIMEOUT, f'QEMU machine `{vm.name}` to start'):
            await run(
                vm.qemu.binary,
                '-name',
                vm.name,
                '-machine',
                f'q35,smm=on,accel={accelerator}',
                '-cpu',
                'host' if accelerator == 'kvm' else 'max',
                '-smp',
                str(vm.cpus),
                '-m',
                str(vm.memory),
                '-global',
                'driver=cfi.pflash01,property=secure,value=on',
                '-drive',
                f'if=pflash,format=raw,unit=0,readonly=on,file={_option(code)}',
                '-drive',
                f'if=pflash,format=raw,unit=1,file={_option(self.varstore)}',
                '-drive',
                f'if=none,id=rescue,format=raw,file={_option(self._disk.path)}',
                '-device',
                'ide-hd,drive=rescue,bus=ide.0,bootindex=0',
                '-nic',
                'user',
                '-rtc',
                'base=utc',
                '-serial',
                f'file:{vm.serial_log}',
                '-qmp',
                f'unix:{_option(self.qmp_socket)},server=on,wait=off',
                '-pidfile',
                str(self.pid_file),
                *(('-display', 'none') if vm.hidden else ()),
                '-daemonize',
            )

    @override
    async def type_text(self, text: str) -> None:
        async with QMP.connect(self.qmp_socket) as qmp:
            for char in text:
                keys = [{'data': key, 'type': 'qcode'} for key in key_codes(char)]
                await qmp.execute('send-key', keys=keys)
                await anyio.sleep(_KEY_SECONDS)


def _option(path: Path) -> str:
    return str(path).replace(',', ',,')
