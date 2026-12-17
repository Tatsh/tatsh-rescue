from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tatsh_rescue.build import BuildError
from tatsh_rescue.errors import CommandFailed
from tatsh_rescue.write import (
    WriteError,
    attach_test_image,
    partition_script,
    rehearse_write,
    sync_esp,
    write_drive,
)

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.build import Manifest
    from tatsh_rescue.config import Settings
    from tatsh_rescue.devices import Drive

CURRENT_UUIDS = '01234567-89ab-cdef-0123-456789abcdef\n01234567-89ab-cdef-0123-456789abcdef\n'


def _output(capacity: int = 10 ** 9, uuids: str = 'old\nold\n') -> object:
    def fake(*args: str, **kwargs: object) -> str:
        return uuids if args[0] == 'lsblk' else str(capacity)

    return fake


def test_partition_script(settings: Settings, manifest: Manifest) -> None:
    script = partition_script(settings, manifest)
    assert script.startswith('label: gpt\nsize=1024MiB')
    assert f'uuid={manifest.root_uuid}, attrs="GUID:60"' in script
    assert script.endswith('name="rescue-vault"\n')
    renamed = partition_script(settings.updated('drives', root_label='os'), manifest)
    assert 'name="os"' in renamed


async def test_write_update_current(mocker: MockerFixture, built: Settings, drive: Drive,
                                    tmp_path: Path) -> None:
    mocker.patch('tatsh_rescue.write.output', side_effect=_output(uuids=CURRENT_UUIDS))
    mocker.patch('tatsh_rescue.write.succeeds', return_value=True)
    run = mocker.patch('tatsh_rescue.write.run')
    manifest = await write_drive(built, drive, lambda _: False)
    assert manifest.root_hash.startswith('0123')
    commands = [c.args[0] for c in run.call_args_list]
    assert 'dd' not in commands
    assert commands[0] == 'mount'


async def test_write_fresh(mocker: MockerFixture, built: Settings, drive: Drive,
                           tmp_path: Path) -> None:
    blank = replace(drive, partitions={})
    mocker.patch('tatsh_rescue.write.describe', return_value=drive)
    mocker.patch('tatsh_rescue.write.output', side_effect=_output())
    mocker.patch('tatsh_rescue.write.succeeds', return_value=False)
    run = mocker.patch('tatsh_rescue.write.run')
    confirmed: list[str] = []

    def confirm(found: Drive) -> bool:
        confirmed.append(found.serial)
        return True

    await write_drive(built, blank, confirm)
    assert confirmed == ['SERIAL1']
    commands = [c.args for c in run.call_args_list]
    assert commands[0][0] == 'sfdisk'
    assert 'label: gpt' in run.call_args_list[0].kwargs['stdin_data'].decode()
    assert ('mkfs.vfat', '-F', '32', '-n', 'RESCUE', '/dev/sdb1') in commands
    assert any(c[:2] == ('cryptsetup', 'luksFormat') for c in commands)
    assert ('sfdisk', '--quiet', '--part-uuid', '/dev/sdb', '2',
            '01234567-89ab-cdef-0123-456789abcdef') in commands
    assert sum(1 for c in commands if c[0] == 'dd') == 2
    assert ('cryptsetup', 'close', 'rescue-vault-SERIAL1') in commands
    assert any(c[0] == 'umount' for c in commands)


async def test_write_wipes_existing_partitions(mocker: MockerFixture, built: Settings,
                                               drive: Drive) -> None:
    other = replace(drive, partitions={'F': Path('/dev/sdb1')})
    mocker.patch('tatsh_rescue.write.describe', return_value=drive)
    mocker.patch('tatsh_rescue.write.output', side_effect=_output(uuids=CURRENT_UUIDS))
    mocker.patch('tatsh_rescue.write.succeeds', return_value=True)
    run = mocker.patch('tatsh_rescue.write.run')
    await write_drive(built, other, lambda _: True)
    assert run.call_args_list[0].args == ('wipefs', '--quiet', '--all', '/dev/sdb1')


async def test_write_logs_esp_changes(mocker: MockerFixture, built: Settings, drive: Drive,
                                      caplog: pytest.LogCaptureFixture) -> None:
    mocker.patch('tatsh_rescue.write.output', side_effect=_output(uuids=CURRENT_UUIDS))
    mocker.patch('tatsh_rescue.write.succeeds', return_value=True)
    mocker.patch('tatsh_rescue.write.run')
    mocker.patch('tatsh_rescue.write.sync_esp', return_value=(['new.efi'], ['old.efi']))
    caplog.set_level('INFO')
    await write_drive(built, drive, lambda _: True)
    assert 'Copied `new.efi` to the ESP.' in caplog.text
    assert 'Removed `old.efi` from the ESP.' in caplog.text


async def test_write_declined(mocker: MockerFixture, built: Settings, drive: Drive) -> None:
    run = mocker.patch('tatsh_rescue.write.run')
    with pytest.raises(WriteError, match='was declined'):
        await write_drive(built, replace(drive, partitions={}), lambda _: False)
    run.assert_not_called()


@pytest.mark.parametrize(('changes', 'message'), [({
    'size': 1024
}, 'outside'), ({
    'mounted': (Path('/dev/sdb2'),)
}, 'Unmount /dev/sdb2'), ({
    'busy': (Path('/dev/sdb4'),)
}, 'Close what is open on /dev/sdb4')])
async def test_write_refuses(built: Settings, drive: Drive, changes: dict[str, object],
                             message: str) -> None:
    changed = replace(drive, **changes)  # type: ignore[arg-type]
    with pytest.raises(WriteError, match=message):
        await write_drive(built, changed, lambda _: True)


async def test_write_image_has_no_size_limit(mocker: MockerFixture, built: Settings,
                                             drive: Drive) -> None:
    mocker.patch('tatsh_rescue.write.output', side_effect=_output(uuids=CURRENT_UUIDS))
    mocker.patch('tatsh_rescue.write.succeeds', return_value=True)
    run = mocker.patch('tatsh_rescue.write.run')
    manifest = await write_drive(built, replace(drive, size=1024), lambda _: True, image=True)
    assert manifest.root_hash.startswith('0123')
    assert run.call_args_list[0].args[0] == 'mount'


async def test_write_without_build(settings: Settings, drive: Drive) -> None:
    with pytest.raises(BuildError, match='No build'):
        await write_drive(settings, drive, lambda _: True)


async def test_write_too_large(mocker: MockerFixture, built: Settings, drive: Drive) -> None:
    mocker.patch('tatsh_rescue.write.output', side_effect=_output(capacity=10))
    mocker.patch('tatsh_rescue.write.succeeds', return_value=False)
    run = mocker.patch('tatsh_rescue.write.run')
    with pytest.raises(WriteError, match='does not fit'):
        await write_drive(built, drive, lambda _: True)
    assert not any(c.args[0] == 'dd' for c in run.call_args_list)


async def test_write_verify_fails(mocker: MockerFixture, built: Settings, drive: Drive) -> None:
    mocker.patch('tatsh_rescue.write.output', side_effect=_output())
    mocker.patch('tatsh_rescue.write.succeeds', return_value=False)

    def fake_run(*args: str, **kwargs: object) -> None:
        if args[:2] == ('veritysetup', 'verify'):
            raise CommandFailed(' '.join(args), 1)

    mocker.patch('tatsh_rescue.write.run', side_effect=fake_run)
    with pytest.raises(WriteError, match='does not verify'):
        await write_drive(built, drive, lambda _: True)


async def test_sync_esp(mocker: MockerFixture, built: Settings, tmp_path: Path) -> None:
    mocker.patch('tatsh_rescue.write.run')
    target = tmp_path / 'esp-mount'
    (target / 'loader').mkdir(parents=True)
    (target / 'loader' / 'loader.conf').write_bytes(b'timeout 5\n')
    (target / 'old.efi').write_bytes(b'old')
    copied, removed = await sync_esp(built.build.out_dir / 'esp', target)
    assert copied == ['EFI/BOOT/BOOTX64.EFI']
    assert removed == ['old.efi']
    assert (target / 'EFI' / 'BOOT' / 'BOOTX64.EFI').read_bytes() == b'boot'


async def test_sync_esp_mismatch(mocker: MockerFixture, built: Settings, tmp_path: Path) -> None:
    target = tmp_path / 'esp-mount'
    target.mkdir()

    def corrupt(*args: str, **kwargs: object) -> None:
        (target / 'loader' / 'loader.conf').write_bytes(b'corrupt')

    mocker.patch('tatsh_rescue.write.run', side_effect=corrupt)
    with pytest.raises(WriteError, match='differs after copying'):
        await sync_esp(built.build.out_dir / 'esp', target)


@pytest.mark.parametrize('sudo', [True, False])
async def test_attach_test_image(mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch,
                                 settings: Settings, drive: Drive, *, sudo: bool) -> None:
    if sudo:
        monkeypatch.setenv('SUDO_UID', '1000')
        monkeypatch.setenv('SUDO_GID', '1000')
    else:
        monkeypatch.delenv('SUDO_UID', raising=False)
    settings = settings.updated('vm', test_image_size=4096)
    output = mocker.patch('tatsh_rescue.write.output', side_effect=['', '/dev/loop7\n'])
    describe = mocker.patch('tatsh_rescue.write.describe', return_value=drive)
    run = mocker.patch('tatsh_rescue.write.run')
    async with attach_test_image(settings) as found:
        assert found is drive
    assert describe.call_args.args == (Path('/dev/loop7'), 'test-image')
    assert output.call_args.args[:3] == ('losetup', '--partscan', '--show')
    image = settings.vm.test_image
    assert image.stat().st_size == 4096
    assert image.stat().st_mode & 0o777 == 0o600
    assert image.parent.stat().st_mode & 0o777 == 0o700
    commands = [c.args for c in run.call_args_list]
    assert ('losetup', '--detach', '/dev/loop7') in commands
    assert (('chown', '1000:1000', str(image)) in commands) is sudo
    assert (('chown', '1000:1000', str(image.parent)) in commands) is sudo
    with image.open('r+b') as f:
        f.write(b'marker')
    image.chmod(0o644)
    output.side_effect = ['/dev/loop3\n']
    async with attach_test_image(settings):
        pass
    assert describe.call_args.args == (Path('/dev/loop3'), 'test-image')
    assert image.read_bytes().startswith(b'marker')
    assert image.stat().st_size == 4096
    assert image.stat().st_mode & 0o777 == 0o600


async def test_attach_test_image_read_only(mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch,
                                           settings: Settings, drive: Drive) -> None:
    monkeypatch.setenv('SUDO_UID', '1000')
    monkeypatch.setenv('SUDO_GID', '1000')
    image = settings.vm.test_image
    image.write_bytes(b'image')
    image.chmod(0o644)
    output = mocker.patch('tatsh_rescue.write.output', side_effect=['', '/dev/loop7\n'])
    mocker.patch('tatsh_rescue.write.describe', return_value=drive)
    run = mocker.patch('tatsh_rescue.write.run')
    async with attach_test_image(settings, read_only=True) as found:
        assert found is drive
    assert output.call_args.args[:2] == ('losetup', '--read-only')
    assert [c.args[0] for c in run.call_args_list] == ['udevadm', 'losetup']
    assert image.stat().st_mode & 0o777 == 0o644
    assert image.read_bytes() == b'image'


@pytest.mark.parametrize('current', [True, False])
async def test_rehearse_write_update(mocker: MockerFixture, built: Settings, drive: Drive, *,
                                     current: bool) -> None:
    mocker.patch('tatsh_rescue.write.output', side_effect=_output(uuids=CURRENT_UUIDS))
    mocker.patch('tatsh_rescue.write.succeeds', return_value=current)
    run = mocker.patch('tatsh_rescue.write.run')
    steps = await rehearse_write(built, drive)
    run.assert_not_called()
    assert ('already match root hash' in steps[0]) is current
    assert steps[0].startswith('Root /dev/sdb2' if current else 'Write root.squashfs')
    assert steps[2] == 'The vault /dev/sdb4 is not changed.'
    assert steps[-1].startswith('Then check the root')


async def test_rehearse_write_blank_drive(mocker: MockerFixture, built: Settings,
                                          drive: Drive) -> None:
    run = mocker.patch('tatsh_rescue.write.run')
    steps = await rehearse_write(built, replace(drive, partitions={}))
    run.assert_not_called()
    assert steps[0] == 'Erase /dev/sdb after its serial number SERIAL1 is typed.'
    assert 'rescue-root 8192 MiB (PARTUUID 01234567-' in steps[1]


async def test_rehearse_write_missing_image(built: Settings) -> None:
    steps = await rehearse_write(built, None, image=True)
    image = built.vm.test_image
    assert steps[0].startswith(f'Create {image} (')
    assert steps[1] == f'Erase {image} after its serial number test-image is typed.'
    assert not image.exists()


async def test_rehearse_write_refuses(built: Settings, drive: Drive) -> None:
    with pytest.raises(WriteError, match='Unmount'):
        await rehearse_write(built, replace(drive, mounted=(Path('/dev/sdb1'),)))
