from __future__ import annotations

from typing import TYPE_CHECKING
import json

import pytest

from tatsh_rescue.bundle import BundleError
from tatsh_rescue.errors import CommandFailed
from tatsh_rescue.sync import matching_profile, stage, sync_vault

if TYPE_CHECKING:
    from pathlib import Path

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings
    from tatsh_rescue.devices import Drive


def _fake_output(*args: str, **kwargs: object) -> str:
    failed = ' '.join(args)
    match args:
        case ('blkid', *_):
            return '/dev/nvme0n1p2\n/dev/sdb4\n'
        case ('cryptsetup', 'luksUUID', _):
            return 'uuid-1\n'
        case ('cryptsetup', 'luksDump', _):
            return 'LUKS header\n'
        case ('lsblk', '--nodeps', *_):
            return '/dev/nvme0n1 disk\n/dev/sdb disk\n/dev/sr0 rom\n/dev/sda disk\n'
        case ('sfdisk', '--dump', '/dev/sda'):
            raise CommandFailed(failed, 1)
        case ('sfdisk', '--dump', _):
            return 'label: gpt\n'
        case _:
            return 'lsblk output\n'


def _prepare_machine(settings: Settings) -> None:
    efivars = settings.secure_boot.efivars_dir
    efivars.mkdir()
    (efivars / 'PK-8be4df61-93ca-11d2-aa0d-00e098032b8c').write_bytes(b'\x07\x00\x00\x00pk')
    sync = settings.sync_vault
    etc = sync.etc_dir
    (etc / '.git').mkdir(parents=True)
    (etc / 'kernel').mkdir()
    (etc / 'kernel' / 'cmdline').write_text('quiet\n')
    (etc / 'lvm' / 'backup').mkdir(parents=True)
    sync.ssh_dir.mkdir()
    (sync.ssh_dir / 'ssh_host_ed25519_key').write_text('private\n')
    (sync.ssh_dir / 'ssh_host_ed25519_key.pub').write_text('public\n')
    (sync.ssh_dir / 'ssh_host_dir').mkdir()
    nm = sync.networkmanager_dir
    nm.mkdir()
    (nm / 'home.nmconnection').write_text('[connection]\nid=home\n')
    (nm / 'Other.nmconnection').write_text('[connection]\nid=Other\n')
    (nm / 'noid.nmconnection').write_text('[connection]\n')


def test_matching_profile() -> None:
    assert matching_profile('Office 5G', ('home', 'office*')) == 'office*'
    assert matching_profile('other', ('home',)) is None


@pytest.mark.parametrize('wallet', [True, False])
async def test_stage(mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch, settings: Settings,
                     drive: Drive, tmp_path: Path, caplog: pytest.LogCaptureFixture, bundled: Path,
                     *, wallet: bool) -> None:
    caplog.set_level('INFO')
    settings = settings.updated('sync_vault', wifi_patterns=('HOME', 'oth*'))
    _prepare_machine(settings)
    monkeypatch.setenv('SUDO_USER', 'user')
    mocker.patch('tatsh_rescue.sync.os.uname').return_value.nodename = 'this-host'
    mocker.patch('tatsh_rescue.sync.output', side_effect=_fake_output)
    run = mocker.patch('tatsh_rescue.sync.run')
    mocker.patch('tatsh_rescue.sync.shutil.which',
                 return_value='/usr/bin/kwallet-query' if wallet else None)
    fill = mocker.patch('tatsh_rescue.sync.fill_profile', side_effect=['filled', None])
    stage_dir = tmp_path / 'stage'
    stage_dir.mkdir()
    await stage(settings, drive, stage_dir)
    host = stage_dir / 'this-host'
    assert (host / 'luks' / 'uuid-1.dump').read_text() == 'LUKS header\n'
    assert (host / 'luks' / 'uuid-1.device').read_text() == '/dev/nvme0n1p2\n'
    assert (host / 'disks' / 'nvme0n1.sfdisk').exists()
    assert not (host / 'disks' / 'sda.sfdisk').exists()
    assert not (host / 'disks' / 'sdb.sfdisk').exists()
    assert (host / 'efivars' / 'PK.esl').read_bytes() == b'pk'
    assert not (host / 'efivars' / 'KEK.esl').exists()
    assert (host / 'ssh' / 'ssh_host_ed25519_key').read_text() == 'private\n'
    assert (host / 'etc' / 'cmdline').read_text() == 'quiet\n'
    assert (stage_dir / 'wifi' / 'home.nmconnection').exists()
    assert (stage_dir / 'wifi' / 'Other.nmconnection').exists()
    assert not (stage_dir / 'wifi' / 'noid.nmconnection').exists()
    tool = stage_dir / 'tatsh-rescue'
    assert (tool / 'tatsh-rescue').read_bytes() == b'\x7fELF program'
    assert (tool / 'tatsh-rescue').stat().st_mode & 0o777 == 0o700
    assert sorted(p.name for p in tool.iterdir()) == ['settings.json', 'tatsh-rescue']
    assert json.loads(
        (tool / 'settings.json').read_text())['sync-vault']['wifi-patterns'] == ['HOME', 'oth*']
    assert (stage_dir / 'README.md').read_text().startswith('# Recovery vault')
    commands = [c.args for c in run.call_args_list]
    assert any(c[:2] == ('cryptsetup', 'luksHeaderBackup') for c in commands)
    assert any(c[0] == 'git' for c in commands)
    assert any(c[0] == 'cp' for c in commands)
    assert fill.called is wallet
    assert ('filled' in caplog.text) is wallet


async def test_stage_without_luks(mocker: MockerFixture, settings: Settings, drive: Drive,
                                  tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    def no_luks(*args: str, **kwargs: object) -> str:
        if args[0] == 'blkid':
            raise CommandFailed(args[0], 2)
        return ''

    mocker.patch('tatsh_rescue.sync.os.uname').return_value.nodename = 'this-host'
    mocker.patch('tatsh_rescue.sync.output', side_effect=no_luks)
    mocker.patch('tatsh_rescue.sync.run')
    fill = mocker.patch('tatsh_rescue.sync.fill_profile')
    settings = settings.updated('sync_vault', wallet_user='root')
    stage_dir = tmp_path / 'stage'
    stage_dir.mkdir()
    await stage(settings, drive, stage_dir, apply=False)
    assert not (stage_dir / 'this-host' / 'luks').exists()
    assert 'KWallet are not copied without a desktop user' in caplog.text
    assert 'Applying needs `tatsh-rescue bundle` first' in caplog.text
    assert not (stage_dir / 'tatsh-rescue' / 'tatsh-rescue').exists()
    fill.assert_not_called()
    with pytest.raises(BundleError, match='Run `tatsh-rescue bundle` first'):
        await stage(settings, drive, tmp_path)


@pytest.mark.parametrize(('dry_run', 'was_mounted', 'shared', 'host_files', 'rsyncs'),
                         [(False, False, True, 'parent', 3), (True, True, True, 'other', 3),
                          (True, True, False, None, 1), (False, True, False, 'missing', 1)])
async def test_sync_vault(mocker: MockerFixture, settings: Settings, drive: Drive, tmp_path: Path,
                          host_files: str | None, rsyncs: int, *, dry_run: bool, was_mounted: bool,
                          shared: bool) -> None:
    if shared:
        settings.sync_vault.shared_dir.mkdir(parents=True)
    match host_files:
        case 'parent':
            settings = settings.updated('sync_vault', host_files_dir=tmp_path)
        case 'other':
            (tmp_path / 'files').mkdir()
            settings = settings.updated('sync_vault', host_files_dir=tmp_path / 'files')
        case 'missing':
            settings = settings.updated('sync_vault', host_files_dir=tmp_path / 'missing')
        case _:
            pass
    mocker.patch('tatsh_rescue.sync.os.uname').return_value.nodename = 'this-host'
    mocker.patch('tatsh_rescue.sync.is_mounted', return_value=was_mounted)
    mocker.patch('tatsh_rescue.sync.stage')
    mount = mocker.patch('tatsh_rescue.sync.mount_vault')
    unmount = mocker.patch('tatsh_rescue.sync.unmount_vault')
    run = mocker.patch('tatsh_rescue.sync.run')
    mocker.patch('anyio.Path.mkdir')
    await sync_vault(settings, drive, apply=not dry_run)
    assert mount.call_args.kwargs == {'read_only': dry_run}
    calls = [c for c in run.call_args_list if c.args[0] == 'rsync']
    assert len(calls) == rsyncs
    assert all(('--dry-run' in c.args) is dry_run for c in calls)
    assert all(c.kwargs['interactive'] for c in calls)
    for call in calls:
        to_host_files = call.args[-1].endswith('/this-host/stuff/')
        assert any(a.startswith('--chmod=') for a in call.args) is not to_host_files
    assert any('--exclude=/keys' in c.args for c in calls) is (host_files == 'parent')
    assert any(c.args[0] == 'btrfs' for c in run.call_args_list) is not dry_run
    assert unmount.called is not was_mounted
