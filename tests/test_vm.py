from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import anyio
import pytest

from tatsh_rescue.vm import (
    DONE_MARKER,
    VMError,
    attach_disk,
    boot_and_test,
    by_id_link,
    check_drive,
    configure_nvram,
    ensure_vm,
    grant_drive_access,
    parse_results,
    power_off,
    run_selftest,
    secure_boot_lists,
    vm_info,
    vmdk_descriptor,
)

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings
    from tatsh_rescue.devices import Drive
    from tests.fakes import FakeVBox


def _write_efivars(settings: Settings) -> None:
    settings.secure_boot.efivars_dir.mkdir()
    for var in (
        'PK-8be4df61-93ca-11d2-aa0d-00e098032b8c',
        'KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c',
        'db-d719b2cb-3d3a-4596-a3bc-dad00e67656f',
        'dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f',
    ):
        (settings.secure_boot.efivars_dir / var).write_bytes(b'attr' + var[:2].encode())


def test_parse_results() -> None:
    assert parse_results('PASS a\r\n') is None
    result = parse_results(f'noise\nPASS a\nFAIL b\n{DONE_MARKER} 1\nPASS late\n')
    assert result is not None
    assert result.passed == ('a',)
    assert result.failed == ('b',)
    assert result.status == 1
    assert not result.ok


def test_vmdk_descriptor() -> None:
    text = vmdk_descriptor(Path('/dev/disk/by-id/usb-x'), 1024, device=True)
    assert 'createType="fullDevice"' in text
    assert 'RW 2 FLAT "/dev/disk/by-id/usb-x" 0' in text
    assert 'monolithicFlat' in vmdk_descriptor(Path('/img'), 512, device=False)
    with pytest.raises(VMError, match='not a multiple of 512'):
        vmdk_descriptor(Path('/img'), 513, device=False)


async def test_vm_info(vbox: FakeVBox) -> None:
    assert await vm_info('rescue-test') is None
    vbox.vms['rescue-test'] = {'VMState': 'poweroff'}
    assert await vm_info('rescue-test') == {'VMState': 'poweroff'}


async def test_secure_boot_lists(settings: Settings) -> None:
    _write_efivars(settings)
    lists = await secure_boot_lists(settings)
    assert sorted(lists) == ['KEK', 'PK', 'db', 'dbx']
    assert lists['PK'] == b'PK'


async def test_secure_boot_lists_unreadable(settings: Settings) -> None:
    with pytest.raises(VMError, match='Cannot read'):
        await secure_boot_lists(settings)


async def test_ensure_vm_creates(vbox: FakeVBox, settings: Settings) -> None:
    vm_dir = await ensure_vm(settings)
    assert vm_dir == vbox.vm_dir
    assert (
        'createvm',
        '--name',
        'rescue-test',
        '--ostype',
        'Gentoo_64',
        '--register',
    ) in vbox.calls
    modify = next(c for c in vbox.calls if c[0] == 'modifyvm')
    assert '--uart-mode1' in modify
    assert str(settings.vm.serial_log) in modify


async def test_ensure_vm_running(vbox: FakeVBox, settings: Settings) -> None:
    vbox.state = 'running'
    with pytest.raises(VMError, match='is running'):
        await ensure_vm(settings)


async def test_configure_nvram(vbox: FakeVBox, settings: Settings) -> None:
    vbox.vms['rescue-test'] = {}
    lists = {'PK': b'pk', 'db': b'db'}
    await configure_nvram(settings, lists)
    assert vbox.nvram == lists
    vbox.calls.clear()
    await configure_nvram(settings, lists)
    assert not any(c[2] == 'changevar' for c in vbox.calls if c[0] == 'modifynvram')
    assert vbox.calls[-1] == ('modifynvram', 'rescue-test', 'secureboot', '--enable')


async def test_configure_nvram_stuck(vbox: FakeVBox, settings: Settings) -> None:
    vbox.nvram = {'PK': b'old'}
    vbox.stuck_nvram = True
    with pytest.raises(VMError, match='did not take the new value'):
        await configure_nvram(settings, {'PK': b'new'})


async def test_by_id_link(drive: Drive, tmp_path: Path) -> None:
    links = tmp_path / 'by-id'
    links.mkdir()
    (links / 'usb-Other-0:0').symlink_to('/dev/sdz')
    (links / 'usb-SanDisk-0:0').symlink_to('/dev/sdb')
    assert await by_id_link(drive, links) == links / 'usb-SanDisk-0:0'
    with pytest.raises(VMError, match='does not have a usb-'):
        await by_id_link(replace(drive, device=Path('/dev/sdq')), links)


@pytest.mark.parametrize('accessible', [True, False])
async def test_grant_drive_access(
    mocker: MockerFixture, settings: Settings, drive: Drive, *, accessible: bool
) -> None:
    mocker.patch('tatsh_rescue.vm.os.access', return_value=accessible)
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=1000)
    run = mocker.patch('tatsh_rescue.vm.run')
    await grant_drive_access(settings, drive)
    commands = [c.args for c in run.call_args_list]
    assert not any(c[0] == 'udisksctl' for c in commands)
    assert any(c[:2] == ('sudo', 'setfacl') for c in commands) is not accessible


@pytest.mark.parametrize(
    ('problem', 'message'),
    [
        ('layout', 'does not have the rescue-esp, rescue-root'),
        ('mounted', r'has mounted devices \(/dev/sdb2\)'),
        ('busy', 'has an open vault'),
    ],
)
def test_check_drive(settings: Settings, drive: Drive, problem: str, message: str) -> None:
    check_drive(settings, drive)
    match problem:
        case 'layout':
            broken = replace(drive, partitions={})
        case 'mounted':
            broken = replace(drive, mounted=(Path('/dev/sdb2'),))
        case _:
            broken = replace(drive, busy=(Path('/dev/mapper/x'),))
    with pytest.raises(VMError, match=message):
        check_drive(settings, broken)


async def test_attach_disk(vbox: FakeVBox, settings: Settings) -> None:
    await ensure_vm(settings)
    settings.vm.test_image.write_bytes(b'\0' * 1024)
    await attach_disk(settings, vbox.vm_dir, settings.vm.test_image, device=False)
    attach = vbox.calls[-1]
    assert attach[:2] == ('storageattach', 'rescue-test')
    vmdk = Path(attach[-1])
    assert 'RW 2 FLAT' in await anyio.Path(vmdk).read_text(encoding='utf-8')
    assert (await anyio.Path(vmdk).stat()).st_mode & 0o777 == 0o600
    vbox.vms['rescue-test']['SATA-0-0'] = str(vmdk)
    vbox.calls.clear()
    await attach_disk(settings, vbox.vm_dir, settings.vm.test_image, device=False)
    assert not any(c[0] in {'closemedium', 'storageattach'} for c in vbox.calls)
    await attach_disk(settings, vbox.vm_dir, Path('/dev/disk/by-id/usb-x'), device=True)
    assert ('closemedium', 'disk', str(vmdk)) in vbox.calls
    vbox.vms['rescue-test']['SATA-0-0'] = '/elsewhere/disk.vmdk'
    vbox.calls.clear()
    vbox.unregistered = frozenset({str(vmdk)})
    await attach_disk(settings, vbox.vm_dir, settings.vm.test_image, device=False)
    assert ('closemedium', 'disk', '/elsewhere/disk.vmdk') not in vbox.calls
    assert ('closemedium', 'disk', str(vmdk)) in vbox.calls
    assert vbox.calls[-1][:2] == ('storageattach', 'rescue-test')


@pytest.mark.parametrize('state', ['running', 'paused', 'stuck'])
async def test_power_off(vbox: FakeVBox, settings: Settings, state: str) -> None:
    await power_off(settings)
    assert not any(c[0] == 'controlvm' for c in vbox.calls)
    vbox.vms['rescue-test'] = {'VMState': state}
    await power_off(settings)
    assert vbox.vms['rescue-test']['VMState'] == 'poweroff'
    vbox.calls.clear()
    await power_off(settings)
    assert not any(c[0] == 'controlvm' for c in vbox.calls)


@pytest.mark.parametrize(
    ('hidden', 'keep_running', 'kind'), [(True, False, 'headless'), (False, True, 'gui')]
)
async def test_run_selftest(
    vbox: FakeVBox, settings: Settings, kind: str, *, hidden: bool, keep_running: bool
) -> None:
    settings = settings.updated('vm', hidden=hidden)
    await ensure_vm(settings)
    result = await run_selftest(settings, keep_running=keep_running)
    assert result.ok
    assert result.passed == ('a', 'b')
    assert (vbox.vms['rescue-test']['VMState'] == 'running') is keep_running
    assert ('startvm', 'rescue-test', '--type', kind) in vbox.calls


async def test_run_selftest_no_shell(vbox: FakeVBox, settings: Settings) -> None:
    vbox.ready = False
    settings = settings.updated('vm', boot_timeout=1)
    await ensure_vm(settings)
    with pytest.raises(VMError, match='did not show a shell prompt'):
        await run_selftest(settings)
    assert vbox.vms['rescue-test']['VMState'] == 'poweroff'


async def test_run_selftest_unfinished(vbox: FakeVBox, settings: Settings) -> None:
    vbox.results = 'PASS a\n'
    settings = settings.updated('vm', test_timeout=1)
    await ensure_vm(settings)
    with pytest.raises(VMError, match='did not finish'):
        await run_selftest(settings)


@pytest.mark.usefixtures('not_root')
async def test_boot_and_test_image(
    mocker: MockerFixture,
    vbox: FakeVBox,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level('INFO')
    _write_efivars(settings)
    with pytest.raises(VMError, match='No test image'):
        await boot_and_test(settings, None)
    settings.vm.test_image.write_bytes(b'\0' * 512)
    assert (await boot_and_test(settings, None)).ok
    assert sum(1 for c in vbox.calls if c[0] == 'createvm') == 1
    assert any(c[0] == 'storageattach' for c in vbox.calls)
    assert 'NVRAM variable PK' in caplog.text
    assert (await boot_and_test(settings, None)).ok
    assert sum(1 for c in vbox.calls if c[0] == 'createvm') == 1
    mocker.patch('tatsh_rescue.vm.os.access', return_value=False)
    with pytest.raises(VMError, match='is not readable and writable by this user'):
        await boot_and_test(settings, None)


@pytest.mark.usefixtures('not_root')
async def test_boot_and_test_refuses_mounted_drive(
    vbox: FakeVBox, settings: Settings, drive: Drive
) -> None:
    with pytest.raises(VMError, match='has mounted devices'):
        await boot_and_test(settings, replace(drive, mounted=(Path('/dev/sdb2'),)))
    assert not vbox.calls


@pytest.mark.usefixtures('not_root')
async def test_boot_and_test_drive(
    mocker: MockerFixture, vbox: FakeVBox, settings: Settings, drive: Drive
) -> None:
    _write_efivars(settings)
    mocker.patch('tatsh_rescue.vm.os.access', return_value=True)
    mocker.patch('tatsh_rescue.vm.by_id_link', return_value=Path('/dev/disk/by-id/usb-x'))
    assert (await boot_and_test(settings, drive)).ok
    attach = next(c for c in reversed(vbox.calls) if c[0] == 'storageattach')
    descriptor = await anyio.Path(attach[-1]).read_text(encoding='utf-8')
    assert 'fullDevice' in descriptor
    assert '/dev/disk/by-id/usb-x' in descriptor


async def test_boot_and_test_as_root(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.vm.os.geteuid', return_value=0)
    with pytest.raises(VMError, match='not as root'):
        await boot_and_test(settings, None)
