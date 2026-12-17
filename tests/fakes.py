"""Test doubles for system programs."""

from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self
import json
import shutil

from anyio.streams.buffered import BufferedByteReceiveStream
import anyio

from tatsh_rescue.errors import CommandFailed
from tatsh_rescue.vm import DONE_MARKER, READY_MARKER, SELFTEST_COMMAND

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from anyio.abc import SocketStream

    from tatsh_rescue.config import Settings

__all__ = ('FakeBuildSystem', 'FakeFirmware', 'FakeQMP', 'FakeVBox')

KERNEL = '6.18.67-gentoo-dist'
ROOT_HASH = '0123456789abcdef' * 4
FINGERPRINT = '13EBBDBEDE7A12775DFDB1BABB572E0E2D182910'
INITRD_PATHS = ('usr/lib/systemd/systemd-veritysetup',
                'usr/lib/systemd/system-generators/systemd-veritysetup-generator')
LISTING = ('drwxr-xr-x 0/0 1 2026-12-15 00:00 /\n'
           'drwxr-xr-x 0/0 1 2026-12-15 00:00 //etc\n'
           '-rw-r--r-- 0/0 1 2026-12-15 00:00 //etc/hostname\n'
           'lrwxrwxrwx 0/0 1 2026-12-15 00:00 //etc/mtab -> ../proc/self/mounts\n')


@dataclass
class FakeBuildSystem:
    """Stand-in for the programs a build runs, creating the files they would create."""

    settings: Settings
    calls: list[tuple[str, ...]] = field(default_factory=list)
    gpg_fails: bool = False
    gpg_fingerprint: str = FINGERPRINT
    initrd_paths: tuple[str, ...] = INITRD_PATHS
    key_matches: bool = True
    listing: str = LISTING
    mounts: str = '/\n'
    root_size: int = 1024
    sbverify_fails: bool = False
    site_packages: bool = True
    subject: str = 'subject=CN=tatsh-rescue recovery drive signing key 2026'
    umount_fails: bool = False

    def make_chroot(self) -> None:
        """Create the files a stage3 archive would provide."""
        root = self.settings.build.chroot
        for directory in ('etc/portage', f'lib/modules/{KERNEL}', 'boot', 'var/lib/portage'):
            (root / directory).mkdir(parents=True, exist_ok=True)
        profile = root / 'etc/portage/make.profile'
        if not profile.is_symlink():
            profile.symlink_to(f'../../var/db/repos/gentoo/profiles/{self.settings.build.profile}')
        (root / 'etc/os-release').write_text('NAME=Gentoo\n', encoding='utf-8')
        (root / f'lib/modules/{KERNEL}/vmlinuz').write_bytes(b'kernel')
        (root / 'boot/memtest86plus').mkdir(exist_ok=True)
        (root / 'boot/memtest86plus/memtest.efi64').write_bytes(b'memtest')
        (root / 'etc/machine-id').write_bytes(b'')
        (root / 'etc/resolv.conf').write_text('nameserver 127.0.0.53\n', encoding='utf-8')
        (root / 'var/lib/portage/world').write_text('', encoding='utf-8')

    def run(self, *args: str, **kwargs: object) -> None:
        """
        Pretend to run a command shown on the terminal.

        Parameters
        ----------
        *args : str
            The command.
        **kwargs : object
            Ignored.

        Raises
        ------
        CommandFailed
            For ``umount`` when :py:attr:`umount_fails` is set.
        """
        self.calls.append(args)
        out = self.settings.build.out_dir
        match args:
            case ('umount', *_) if self.umount_fails:
                raise CommandFailed(' '.join(args), 32)
            case ('rm', *paths):
                for path in paths[-1:]:
                    shutil.rmtree(path, ignore_errors=True)
            case ('tar', *_):
                self.make_chroot()
            case ('chroot', root, *rest) if 'python3 -m venv' in rest[-1] and self.site_packages:
                (Path(root) / 'opt/tatsh-rescue/lib/python3.14/site-packages').mkdir(parents=True,
                                                                                     exist_ok=True)
            case ('chroot', _, *rest) if 'mksquashfs' in rest[-1]:
                (out / 'root.squashfs').write_bytes(b'r' * self.root_size)
            case ('chroot', _, *rest) if 'dracut' in rest[-1]:
                (out / 'initrd.img').write_bytes(b'initrd')
            case ('ukify', *options):
                target = next(o for o in options if o.startswith('--output='))
                Path(target.removeprefix('--output=')).write_bytes(b'uki')
            case ('sbsign', *options):
                Path(options[options.index('--output') + 1]).write_bytes(b'signed')
            case ('7z', *options):
                extracted = Path(next(o for o in options if o.startswith('-o'))[2:])
                for archive in self.settings.mei.archives:
                    for item in archive.files:
                        (extracted / item.source).parent.mkdir(parents=True, exist_ok=True)
                        (extracted / item.source).write_bytes(b'tool')
            case _:
                pass

    def output(self, *args: str, **kwargs: object) -> str:
        """
        Pretend to run a command and return its output.

        Parameters
        ----------
        *args : str
            The command.
        **kwargs : object
            Ignored.

        Returns
        -------
        str
            The output the program would print.

        Raises
        ------
        CommandFailed
            For ``gpg`` or ``sbverify`` when the matching failure flag is set.
        """
        self.calls.append(args)
        failed = ' '.join(args)
        match args:
            case ('openssl', 'x509', _, _, '-noout', '-pubkey'):
                return 'PUBLIC KEY\n'
            case ('openssl', 'pkey', *_):
                return 'PUBLIC KEY\n' if self.key_matches else 'OTHER KEY\n'
            case ('openssl', 'x509', *_):
                return f'{self.subject}\n'
            case ('gpg', '--batch', '--status-fd', *_) if self.gpg_fails:
                raise CommandFailed(failed, 1)
            case ('gpg', '--batch', '--status-fd', *_):
                return f'[GNUPG:] GOODSIG X\n[GNUPG:] VALIDSIG A B C {self.gpg_fingerprint}\n'
            case ('findmnt', *_):
                return self.mounts
            case ('chroot', _, *rest) if 'lsinitrd' in rest[-1]:
                return ''.join(
                    f'-rwxr-xr-x 1 root root 0 Dec 1 00:00 {p}\n' for p in self.initrd_paths)
            case ('chroot', _, *rest) if 'unsquashfs' in rest[-1]:
                return self.listing
            case ('veritysetup', 'format', *options):
                hash_file = next(o for o in options if o.startswith('--root-hash-file='))
                Path(hash_file.split('=', 1)[1]).write_text(f'{ROOT_HASH}\n', encoding='utf-8')
                Path(options[1]).write_bytes(b'verity')
                return 'VERITY header information\n'
            case ('sbverify', *_) if self.sbverify_fails:
                raise CommandFailed(failed, 1)
            case _:
                return ''


@dataclass
class FakeVBox:
    """Stand-in for ``VBoxManage`` (and ``blockdev``) with machines, NVRAM, and a serial log."""

    serial_log: Path
    vm_dir: Path
    calls: list[tuple[str, ...]] = field(default_factory=list)
    nvram: dict[str, bytes] | None = None
    ready: bool = True
    results: str = f'PASS a\nPASS b\n{DONE_MARKER} 0\n'
    state: str = 'poweroff'
    stuck_nvram: bool = False
    unregistered: frozenset[str] = frozenset()
    vms: dict[str, dict[str, str]] = field(default_factory=dict)

    def __call__(self, *args: str, **kwargs: object) -> str:
        if args[0] == 'blockdev':
            return '34359738368\n'
        cmd = args[1:]
        failed = f'VBoxManage {" ".join(cmd)}'
        self.calls.append(cmd)
        match cmd:
            case ('list', 'vms'):
                return ''.join(f'"{n}" {{uuid}}\n' for n in self.vms)
            case ('showvminfo', name, '--machinereadable'):
                return ''.join(f'"{k}"="{v}"\n' for k, v in self.vms[name].items()) + 'junk\n'
            case ('createvm', '--name', name, *_):
                self.vms[name] = {
                    'CfgFile': str(self.vm_dir / f'{name}.vbox'),
                    'SATA-0-0': 'none',
                    'VMState': self.state
                }
            case ('modifynvram', _, 'listvars') if self.nvram is None:
                raise CommandFailed(failed, 1)
            case ('modifynvram', _, 'listvars') if self.nvram is not None:
                return ''.join(f'{name}  {GLOBAL_GUID}\n' for name in sorted(self.nvram))
            case ('closemedium', 'disk', path) if path in self.unregistered:
                raise CommandFailed(failed, 1)
            case ('modifynvram', _, 'inituefivarstore'):
                self.nvram = {}
            case ('modifynvram', _, 'queryvar', var, filename):
                key = var.removeprefix('--name=')
                if self.nvram is None or key not in self.nvram:
                    raise CommandFailed(failed, 1)
                Path(filename.removeprefix('--filename=')).write_bytes(self.nvram[key])
            case ('modifynvram', _, 'changevar', var, filename):
                if self.nvram is not None and not self.stuck_nvram:
                    self.nvram[var.removeprefix('--name=')] = Path(
                        filename.removeprefix('--filename=')).read_bytes()
            case ('startvm', name, *_):
                self.vms[name]['VMState'] = 'running'
            case ('controlvm', name, 'poweroff'):
                self.vms[name]['VMState'] = 'poweroff'
            case ('controlvm', _, 'keyboardputstring', typed) if SELFTEST_COMMAND in typed:
                with self.serial_log.open('a') as f:
                    f.write(self.results)
            case ('controlvm', _, 'keyboardputstring',
                  typed) if self.ready and typed.startswith('n\n'):
                self.serial_log.write_text(f'{READY_MARKER}\n')
            case _:
                pass
        return ''


GLOBAL_GUID = '8be4df61-93ca-11d2-aa0d-00e098032b8c'
DB_GUID = 'd719b2cb-3d3a-4596-a3bc-dad00e67656f'


@dataclass
class FakeFirmware:
    """
    Stand-in for ``openssl``, efitools, ``chattr``, ``bootctl``, and ``find`` over EFI variables.

    Keys are text files ``KEY:<name>`` and certificates ``CERT:<name>``. A certificate in DER
    form is ``DER:<name>``. A signed ``.auth`` file is ``AUTH`` followed by the signature list.
    """

    efivars: Path
    calls: list[tuple[str, ...]] = field(default_factory=list)
    esp: Path | None = None
    fail_chattr: bool = False
    fail_write: frozenset[str] = frozenset()
    find_fails: bool = False
    found: tuple[str, ...] = ()
    ignore_write: frozenset[str] = frozenset()
    stuck_in_setup_mode: bool = False

    def path(self, var: str) -> Path:
        """
        Get the file of a variable.

        Parameters
        ----------
        var : str
            Variable name.

        Returns
        -------
        Path
            The ``efivarfs`` file.
        """
        return self.efivars / f'{var}-{DB_GUID if var in {"db", "dbx"} else GLOBAL_GUID}'

    def read(self, var: str) -> bytes:
        """
        Read a variable without its attribute bytes.

        Parameters
        ----------
        var : str
            Variable name.

        Returns
        -------
        bytes
            The data, empty when the variable does not exist.
        """
        path = self.path(var)
        return path.read_bytes()[4:] if path.exists() else b''

    def set(self, var: str, data: bytes | None) -> None:
        """
        Write or delete a variable.

        Parameters
        ----------
        var : str
            Variable name.
        data : bytes | None
            The data, or :py:data:`None` to delete it.
        """
        self.efivars.mkdir(parents=True, exist_ok=True)
        if data is None:
            self.path(var).unlink(missing_ok=True)
        else:
            self.path(var).write_bytes(b'\x07\x00\x00\x00' + data)

    # ruff: disable[complex-structure, too-many-branches]
    def __call__(self, *args: str, **kwargs: object) -> str:
        self.calls.append(args)
        failed = ' '.join(args)
        match args:
            case ('openssl', 'req', *options):
                name = options[options.index('-subj') + 1].removeprefix('/CN=')
                key = Path(options[options.index('-keyout') + 1])
                key.write_text(f'KEY:{name}', encoding='utf-8')
                Path(options[options.index('-out') + 1]).write_text(f'CERT:{name}',
                                                                    encoding='utf-8')
            case ('openssl', 'x509', '-in', crt, '-noout', '-pubkey'):
                return f'PUB {Path(crt).read_text(encoding="utf-8").removeprefix("CERT:")}\n'
            case ('openssl', 'pkey', '-in', key, '-pubout'):
                if not (text := Path(key).read_text(encoding='utf-8')).startswith('KEY:'):
                    raise CommandFailed(failed, 1)
                return f'PUB {text.removeprefix("KEY:")}\n'
            case ('openssl', 'x509', '-inform', 'DER', '-in', der, '-out', crt):
                Path(crt).write_text(f'CERT:{Path(der).read_bytes().decode().removeprefix("DER:")}',
                                     encoding='utf-8')
            case ('openssl', 'x509', '-in', crt, '-noout', '-fingerprint', '-sha256'):
                return 'sha256 Fingerprint=AA:BB\n'
            case ('openssl', 'x509', '-in', crt, '-noout', '-subject'):
                return f'subject=CN={Path(crt).read_text(encoding="utf-8").removeprefix("CERT:")}\n'
            case ('openssl', 'x509', '-in', crt, '-outform', 'DER', '-out', der):
                Path(der).write_bytes(
                    f'DER:{Path(crt).read_text(encoding="utf-8").removeprefix("CERT:")}'.encode())
            case ('openssl', 'x509', '-inform', 'DER', '-in', der, '-noout', '-pubkey'):
                return f'PUB {Path(der).read_bytes().decode().removeprefix("DER:")}'
            case ('openssl', 'x509', '-inform', 'DER', '-in', der, '-noout', '-subject', *_):
                name = Path(der).read_bytes().decode(errors='replace').removeprefix('DER:')
                return f'subject=CN={name}\n'
            case ('openssl', 'pkey', '-pubin', '-in', pem, '-outform', 'DER', '-out', der):
                Path(der).write_text(Path(pem).read_text(encoding='utf-8'), encoding='utf-8')
            case ('openssl', 'pkey', '-in', key, '-passin', _, '-pubout', '-outform', _, _, der):
                if 'encrypted' in key:
                    raise CommandFailed(failed, 1)
                Path(der).write_text(f'PUB {Path(key).name}', encoding='utf-8')
            case ('sign-efi-sig-list', *options):
                esl, auth = Path(options[-2]), Path(options[-1])
                auth.write_bytes(b'AUTH' + esl.read_bytes())
            case ('chattr', *_) if self.fail_chattr:
                raise CommandFailed(failed, 1)
            case ('efi-updatevar', *options):
                var = options[-1]
                if var in self.fail_write:
                    raise CommandFailed(failed, 1)
                if var not in self.ignore_write:
                    data = Path(options[options.index('-f') + 1]).read_bytes()[4:]
                    self.set(var, self.read(var) + data if '-a' in options else data)
                    if var == 'PK' and not self.stuck_in_setup_mode:
                        self.set('SetupMode', b'\0')
            case ('bootctl', *_) if self.esp is None:
                raise CommandFailed(failed, 1)
            case ('bootctl', *_):
                return f'{self.esp}\n'
            case ('find', *_) if self.find_fails:
                raise CommandFailed(failed, 1, ''.join(f'{f}\n' for f in self.found))
            case ('find', *_):
                return ''.join(f'{f}\n' for f in self.found)
            case ('efi-readvar',):
                return 'Variable PK, length 0\n'
            case _:
                pass
        return ''

    # ruff: enable[complex-structure, too-many-branches]


@dataclass
class FakeQMP:
    """A QEMU Machine Protocol server on a Unix socket."""

    path: Path
    close_on_quit: bool = False
    serve_after_quit: int = 0
    commands: list[str] = field(default_factory=list)
    keys: list[list[str]] = field(default_factory=list)
    stopped: anyio.Event = field(default_factory=anyio.Event)

    @staticmethod
    async def _reply(stream: SocketStream, message: dict[str, Any]) -> None:
        await stream.send(json.dumps(message).encode() + b'\n')

    async def _handle(self, stream: SocketStream) -> None:
        async with stream:
            reader = BufferedByteReceiveStream(stream)
            await self._reply(stream, {'QMP': {'version': {}, 'capabilities': []}})
            while True:
                try:
                    request = json.loads(await reader.receive_until(b'\n', 1 << 16))
                except (anyio.EndOfStream, anyio.IncompleteRead):
                    return
                command = request['execute']
                self.commands.append(command)
                await self._reply(stream, {'event': 'NOISE', 'data': {}})
                match command:
                    case 'quit' if self.close_on_quit:
                        self.stopped.set()
                        return
                    case 'quit':
                        await self._reply(stream, {'return': {}})
                        self.stopped.set()
                        return
                    case 'send-key':
                        self.keys.append([k['data'] for k in request['arguments']['keys']])
                        await self._reply(stream, {'return': {}})
                    case 'qmp_capabilities' | 'query-status':
                        await self._reply(stream, {'return': {'status': 'running'}})
                    case _:
                        await self._reply(stream, {'error': {'desc': f'no {command}'}})

    @asynccontextmanager
    async def serving(self) -> AsyncGenerator[Self]:
        """
        Serve until ``quit`` or the end of the block.

        Yields
        ------
        Self
            The server.
        """
        async with (await anyio.create_unix_listener(self.path) as
                    listener, anyio.create_task_group() as group):

            async def serve() -> None:
                while not self.stopped.is_set() or self.serve_after_quit > 0:
                    if self.stopped.is_set():
                        self.serve_after_quit -= 1
                    await self._handle(await listener.accept())
                self.path.unlink(missing_ok=True)

            group.start_soon(serve)
            try:
                yield self
            finally:
                group.cancel_scope.cancel()
        self.path.unlink(missing_ok=True)
