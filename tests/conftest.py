"""Configuration for Pytest."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, NoReturn
import os

from click.testing import CliRunner
import anyio
import pytest

from tatsh_rescue.build import Manifest
from tatsh_rescue.bundle import PROGRAM_NAME, BundleRecord, source_hash
from tatsh_rescue.config import Settings
from tatsh_rescue.devices import Drive
from tests.fakes import FakeBuildSystem, FakeFirmware, FakeVBox

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.typing import LsblkDevice

if os.getenv('_PYTEST_RAISE', '0') != '0':  # pragma no cover

    @pytest.hookimpl(tryfirst=True)
    def pytest_exception_interact(call: pytest.CallInfo[None]) -> NoReturn:
        assert call.excinfo is not None
        raise call.excinfo.value

    @pytest.hookimpl(tryfirst=True)
    def pytest_internalerror(excinfo: pytest.ExceptionInfo[BaseException]) -> NoReturn:
        raise excinfo.value


@pytest.fixture(autouse=True)
def recover_stale_process_cwd(request: pytest.FixtureRequest) -> None:
    """
    Recover when the process cwd was removed mid-session.

    Gentoo Portage test phases often run pytest with aggressive temporary-directory retention.
    The process working directory can then point at a path that no longer exists, so
    ``Path.cwd()`` raises ``FileNotFoundError`` before ``monkeypatch.chdir`` can save the
    prior cwd.
    """
    try:
        Path.cwd()
    except FileNotFoundError:
        os.chdir(Path(request.config.rootpath))


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path_factory: pytest.TempPathFactory,
                   monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path_factory.mktemp('cache')
    monkeypatch.setattr('platformdirs.user_cache_path', lambda *_, **__: path)
    return path


@pytest.fixture(autouse=True)
def isolated_config(tmp_path_factory: pytest.TempPathFactory,
                    monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path_factory.mktemp('config') / 'config.toml'
    monkeypatch.setattr('tatsh_rescue.config.CONFIG_PATH', path)
    monkeypatch.setattr('tatsh_rescue.main.CONFIG_PATH', path)
    monkeypatch.setattr('tatsh_rescue.main.IMAGE_SETTINGS_PATH', path.parent / 'image.json')
    return path


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings.model_validate({
        'build': {
            'work_dir': tmp_path / 'work'
        },
        'bundle': {
            'directory': tmp_path / 'bundle'
        },
        'data_dir': tmp_path / 'files',
        'drives': {
            'vault_mount': tmp_path / 'mnt'
        },
        'mei': {
            'directory': tmp_path / 'mei'
        },
        'known_hosts': {
            'path': tmp_path / 'known_hosts'
        },
        'secure_boot': {
            'efivars_dir': tmp_path / 'efivars',
            'signing_certificate': tmp_path / 'keys' / 'recovery-db' / 'db.crt',
            'signing_key': tmp_path / 'keys' / 'recovery-db' / 'db.key'
        },
        'ssh_key': {
            'public_copy': tmp_path / 'home' / 'rescue-ssh.pub'
        },
        'sync-vault': {
            'etc_dir': tmp_path / 'etc',
            'networkmanager_dir': tmp_path / 'nm',
            'shared_dir': tmp_path / 'keys',
            'ssh_dir': tmp_path / 'ssh'
        },
        'vm': {
            'serial_log': tmp_path / 'serial.log',
            'test_image': tmp_path / 'test.img'
        }
    })


@pytest.fixture
def aliased(settings: Settings) -> Settings:
    return settings.model_copy(
        update={
            'known_hosts':
                settings.known_hosts.model_copy(
                    update={
                        'aliases': {
                            'alpha': ('alpha', 'alpha-wifi'),
                            'beta': ('beta', 'beta.example.com'),
                            'nowhere': ('nowhere',),
                            'this-host': ('this-host',)
                        }
                    })
        })


@pytest.fixture
def manifest() -> Manifest:
    return Manifest(built='2026-12-15T00:00:00Z',
                    kernel='6.18.67-gentoo-dist',
                    root_hash='0123456789abcdef' * 4,
                    root_size=1024,
                    root_uuid='01234567-89ab-cdef-0123-456789abcdef',
                    signer='subject=CN=tatsh-rescue recovery drive signing key 2026',
                    stage3='stage3-amd64-systemd-20261213T170451Z.tar.xz',
                    verity_uuid='01234567-89ab-cdef-0123-456789abcdef')


@pytest.fixture
def built(settings: Settings, manifest: Manifest) -> Settings:
    out = settings.build.out_dir
    (out / 'esp' / 'EFI' / 'BOOT').mkdir(parents=True)
    (out / 'esp' / 'EFI' / 'BOOT' / 'BOOTX64.EFI').write_bytes(b'boot')
    (out / 'esp' / 'loader').mkdir()
    (out / 'esp' / 'loader' / 'loader.conf').write_bytes(b'timeout 5\n')
    (out / 'root.squashfs').write_bytes(b'r' * 1024)
    (out / 'verity.img').write_bytes(b'v' * 64)
    (out / 'manifest.json').write_text(manifest.model_dump_json(), encoding='utf-8')
    return settings


@pytest.fixture
def build_system(mocker: MockerFixture, settings: Settings) -> FakeBuildSystem:
    secure_boot = settings.secure_boot
    secure_boot.signing_key.parent.mkdir(parents=True)
    secure_boot.signing_key.write_text('KEY\n', encoding='utf-8')
    secure_boot.signing_certificate.write_text('CERT\n', encoding='utf-8')
    settings.known_hosts.path.write_text('alpha ssh-ed25519 AAAA\n', encoding='utf-8')
    fake = FakeBuildSystem(settings=settings)
    mocker.patch('tatsh_rescue.build.run', side_effect=fake.run)
    mocker.patch('tatsh_rescue.build.output', side_effect=fake.output)
    mocker.patch('tatsh_rescue.build.shutil.which', return_value='/usr/bin/program')

    def fake_download(url: str, dest: Path, **kwargs: object) -> None:
        dest.write_bytes(b'archive')

    mocker.patch('tatsh_rescue.build.download', side_effect=fake_download)
    return fake


@pytest.fixture
def vbox(mocker: MockerFixture, settings: Settings, tmp_path: Path) -> FakeVBox:
    fake = FakeVBox(serial_log=settings.vm.serial_log, vm_dir=tmp_path / 'vms')
    fake.vm_dir.mkdir()
    mocker.patch('tatsh_rescue.virtualbox.output', side_effect=fake)
    real_sleep = anyio.sleep

    async def short_sleep(_: float) -> None:
        await real_sleep(0.001)

    mocker.patch('tatsh_rescue.vm.anyio.sleep', side_effect=short_sleep)
    return fake


@pytest.fixture
def vbox_settings(settings: Settings) -> Settings:
    return settings.updated('vm', backend='virtualbox')


@pytest.fixture
def bundled(settings: Settings) -> Path:
    directory = settings.bundle.directory
    directory.mkdir(parents=True)
    program = directory / PROGRAM_NAME
    program.write_bytes(b'\x7fELF program')
    record = BundleRecord(built='2026-12-17T00:00:00Z',
                          python=settings.bundle.python,
                          source_sha256=source_hash(),
                          static=settings.bundle.static)
    (directory / 'bundle.json').write_text(record.model_dump_json(), encoding='utf-8')
    return program


@pytest.fixture
def firmware(mocker: MockerFixture, settings: Settings) -> FakeFirmware:
    fake = FakeFirmware(efivars=settings.secure_boot.efivars_dir)
    mocker.patch('tatsh_rescue.secureboot.output', side_effect=fake)
    mocker.patch('tatsh_rescue.secureboot.run', side_effect=fake)
    return fake


@pytest.fixture
def rescue_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    root = tmp_path / 'rescue-root'
    monkeypatch.setattr('tatsh_rescue.rescue.LOGIN_MARKER', root / 'run' / 'login.offered')
    monkeypatch.setattr('tatsh_rescue.rescue.NM_RUNTIME_DIR', root / 'run' / 'nm')
    monkeypatch.setattr('tatsh_rescue.rescue.ROOT_ADDITIONS_DIR',
                        root / 'usr' / 'share' / 'tatsh-rescue' / 'root')
    monkeypatch.setattr('tatsh_rescue.rescue.ROOT_HOME', root / 'root')
    monkeypatch.setattr('tatsh_rescue.rescue.ROOT_SSH_DIR', root / 'root' / '.ssh')
    monkeypatch.setattr('tatsh_rescue.rescue.SSH_DIR', root / 'etc' / 'ssh')
    (root / 'run').mkdir(parents=True)
    return root


@pytest.fixture
def as_root(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=0)


@pytest.fixture
def not_root(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=1000)


@pytest.fixture
def drive() -> Drive:
    return Drive(device=Path('/dev/sdb'),
                 partitions={
                     'rescue-esp': Path('/dev/sdb1'),
                     'rescue-root': Path('/dev/sdb2'),
                     'rescue-verity': Path('/dev/sdb3'),
                     'rescue-vault': Path('/dev/sdb4')
                 },
                 serial='SERIAL1',
                 size=32 * 1024 ** 3)


@pytest.fixture
def lsblk_devices() -> list[LsblkDevice]:
    return [{
        'children': [{
            'mountpoints': [None],
            'name': '/dev/sdb1',
            'partlabel': 'rescue-esp',
            'serial': None,
            'size': 1024 ** 3,
            'tran': None,
            'type': 'part'
        }, {
            'mountpoints': ['/run/media/user/disk'],
            'name': '/dev/sdb2',
            'partlabel': 'rescue-root',
            'serial': None,
            'size': 8 * 1024 ** 3,
            'tran': None,
            'type': 'part'
        }, {
            'mountpoints': [None],
            'name': '/dev/sdb3',
            'partlabel': 'rescue-verity',
            'serial': None,
            'size': 512 * 1024 ** 2,
            'tran': None,
            'type': 'part'
        }, {
            'mountpoints': [None],
            'name': '/dev/sdb4',
            'partlabel': 'rescue-vault',
            'serial': None,
            'size': 20 * 1024 ** 3,
            'tran': None,
            'type': 'part'
        }, {
            'mountpoints': [None],
            'name': '/dev/sdb5',
            'partlabel': None,
            'serial': None,
            'size': 1024,
            'tran': None,
            'type': 'part'
        }],
        'mountpoints': [None],
        'name': '/dev/sdb',
        'partlabel': None,
        'serial': 'SERIAL1',
        'size': 32 * 1024 ** 3,
        'tran': 'usb',
        'type': 'disk'
    }, {
        'mountpoints': [None],
        'name': '/dev/sdc',
        'partlabel': None,
        'serial': 'OTHER',
        'size': 64 * 1024 ** 3,
        'tran': 'usb',
        'type': 'disk'
    }, {
        'mountpoints': [None],
        'name': '/dev/sdd',
        'partlabel': None,
        'serial': 'SERIAL2',
        'size': 32 * 1024 ** 3,
        'tran': 'usb',
        'type': 'disk'
    }, {
        'mountpoints': ['/'],
        'name': '/dev/nvme0n1',
        'partlabel': None,
        'serial': 'NVME',
        'size': 1024 ** 4,
        'tran': 'nvme',
        'type': 'disk'
    }, {
        'mountpoints': [None],
        'name': '/dev/sde',
        'partlabel': None,
        'serial': None,
        'size': 1024,
        'tran': 'usb',
        'type': 'disk'
    }]
