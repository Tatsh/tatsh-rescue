from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import anyio
import pytest

from tatsh_rescue.virtualbox import (
    VirtualBox,
    attach_disk,
    configure_nvram,
    ensure_vm,
    vm_info,
    vmdk_descriptor,
)
from tatsh_rescue.vm import power_off
from tatsh_rescue.vmbase import Disk, VMError

if TYPE_CHECKING:
    from tatsh_rescue.config import Settings
    from tests.fakes import FakeVBox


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
    assert modify[modify.index('--usb-xhci') + 1] == 'off'
    assert modify[modify.index('--boot2') + 1] == 'none'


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
async def test_power_off(vbox: FakeVBox, vbox_settings: Settings, state: str) -> None:
    await power_off(vbox_settings)
    assert not any(c[0] == 'controlvm' for c in vbox.calls)
    vbox.vms['rescue-test'] = {'VMState': state}
    await power_off(vbox_settings)
    assert vbox.vms['rescue-test']['VMState'] == 'poweroff'
    vbox.calls.clear()
    await power_off(vbox_settings)
    assert not any(c[0] == 'controlvm' for c in vbox.calls)


async def test_backend(
    vbox: FakeVBox, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level('INFO')
    settings.vm.test_image.write_bytes(b'\0' * 512)
    backend = VirtualBox(settings)
    await backend.prepare({'PK': b'pk'}, Disk(device=False, path=settings.vm.test_image))
    assert 'NVRAM variable PK' in caplog.text
    assert not await backend.is_running()
    await backend.start()
    assert await backend.is_running()
    await backend.type_text('ls\n')
    assert vbox.calls[-1] == ('controlvm', 'rescue-test', 'keyboardputstring', 'ls\n')
