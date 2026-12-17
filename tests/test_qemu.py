from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import json
import os

import anyio
import pytest

from tatsh_rescue.qemu import QEMU, QMP, firmware_paths, key_codes, write_varstore
from tatsh_rescue.vmbase import Disk, VMError
from tests.fakes import FakeQMP

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings

SB_DESCRIPTOR = {
    'interface-types': ['uefi'],
    'mapping': {
        'device': 'flash',
        'executable': {
            'filename': '/fw/CODE.secboot.fd',
            'format': 'raw'
        },
        'nvram-template': {
            'filename': '/fw/VARS.fd',
            'format': 'raw'
        }
    },
    'targets': [{
        'architecture': 'aarch64',
        'machines': ['virt-*']
    }, {
        'architecture': 'x86_64',
        'machines': ['pc-q35-*']
    }],
    'features': ['requires-smm', 'secure-boot']
}


def _touch_varstore(_: Path, dest: Path, __: object) -> None:
    dest.write_bytes(b'')


def _qemu_settings(settings: Settings, tmp_path: Path) -> Settings:
    qemu = settings.vm.qemu.model_copy(
        update={
            'firmware_code': tmp_path / 'CODE.fd',
            'firmware_vars': tmp_path / 'VARS.fd',
            'machine_dir': tmp_path / 'qemu'
        })
    return settings.updated('vm', qemu=qemu)


@pytest.mark.parametrize(('char', 'keys'), [('a', ['a']), ('Z', ['shift', 'z']), ('7', ['7']),
                                            (' ', ['spc']), ('\n', ['ret']), ('/', ['slash']),
                                            ('>', ['shift', 'dot']), ('"', ['shift', 'apostrophe']),
                                            ('$', ['shift', '4']), ('|', ['shift', 'backslash'])])
def test_key_codes(char: str, keys: list[str]) -> None:
    assert key_codes(char) == keys


def test_key_codes_untypeable() -> None:
    with pytest.raises(VMError, match='Cannot type'):
        key_codes('\x01')


async def test_firmware_paths_configured(settings: Settings, tmp_path: Path) -> None:
    qemu = _qemu_settings(settings, tmp_path).vm.qemu
    assert await firmware_paths(qemu) == (tmp_path / 'CODE.fd', tmp_path / 'VARS.fd')


async def test_firmware_paths_from_descriptors(settings: Settings, tmp_path: Path) -> None:
    (tmp_path / '10-broken.json').write_text('{', encoding='utf-8')
    (tmp_path / '20-list.json').write_text('[]', encoding='utf-8')
    enrolled = {**SB_DESCRIPTOR, 'features': ['requires-smm', 'secure-boot', 'enrolled-keys']}
    (tmp_path / '30-enrolled.json').write_text(json.dumps(enrolled), encoding='utf-8')
    arm = {**SB_DESCRIPTOR, 'targets': [{'architecture': 'aarch64', 'machines': ['virt-*']}]}
    (tmp_path / '35-arm.json').write_text(json.dumps(arm), encoding='utf-8')
    (tmp_path / '40-sb.json').write_text(json.dumps(SB_DESCRIPTOR), encoding='utf-8')
    qemu = settings.vm.qemu.model_copy(update={'firmware_descriptors': tmp_path})
    assert await firmware_paths(qemu) == (Path('/fw/CODE.secboot.fd'), Path('/fw/VARS.fd'))


@pytest.mark.parametrize('directory', ['none', 'empty'])
async def test_firmware_paths_missing(settings: Settings, tmp_path: Path, directory: str) -> None:
    (tmp_path / 'empty').mkdir()
    (tmp_path / 'empty' / 'nosb.json').write_text(json.dumps({
        **SB_DESCRIPTOR, 'features': []
    }),
                                                  encoding='utf-8')
    qemu = settings.vm.qemu.model_copy(update={'firmware_descriptors': tmp_path / directory})
    with pytest.raises(VMError, match='describes OVMF with Secure Boot'):
        await firmware_paths(qemu)


def test_write_varstore(mocker: MockerFixture, tmp_path: Path) -> None:
    store = mocker.patch('tatsh_rescue.qemu.edk2.Edk2VarStore')
    efi_var = mocker.patch('tatsh_rescue.qemu.efivar.EfiVar')
    variables = store.return_value.get_varlist.return_value
    write_varstore(tmp_path / 'VARS.fd', tmp_path / 'out.fd', {'PK': b'pk'})
    store.assert_called_once_with(str(tmp_path / 'VARS.fd'))
    efi_var.assert_called_once_with('PK', data=b'pk')
    variables.__setitem__.assert_called_once_with('PK', efi_var.return_value)
    variables.enable_secureboot.assert_called_once_with()
    store.return_value.write_varstore.assert_called_once_with(str(tmp_path / 'out.fd'), variables)


def test_write_varstore_bad_template(mocker: MockerFixture, tmp_path: Path) -> None:
    mocker.patch('tatsh_rescue.qemu.edk2.Edk2VarStore', side_effect=RuntimeError('no nvdata'))
    with pytest.raises(VMError, match='is not an OVMF variable store: no nvdata'):
        write_varstore(tmp_path / 'VARS.fd', tmp_path / 'out.fd', {})


async def test_qmp_error(tmp_path: Path) -> None:
    async with FakeQMP(tmp_path / 'q.sock').serving(), QMP.connect(tmp_path / 'q.sock') as qmp:
        assert await qmp.execute('query-status') == {'status': 'running'}
        with pytest.raises(VMError, match='QMP `bogus` failed: no bogus'):
            await qmp.execute('bogus')


async def test_prepare_and_start(mocker: MockerFixture, settings: Settings, tmp_path: Path,
                                 caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level('INFO')
    settings = _qemu_settings(settings.updated('vm', hidden=True), tmp_path)
    machine = QEMU(settings)
    with pytest.raises(VMError, match='Prepare the QEMU machine'):
        await machine.start()

    def fake_write(template: Path, dest: Path, lists: dict[str, bytes]) -> None:
        dest.write_bytes(b'vars')

    write = mocker.patch('tatsh_rescue.qemu.write_varstore', side_effect=fake_write)
    disk = Disk(device=True, path=Path('/dev/disk/by-id/usb-a,b'))
    await machine.prepare({'PK': b'pk'}, disk)
    assert write.call_args.args == (tmp_path / 'VARS.fd', machine.varstore, {'PK': b'pk'})
    assert machine.varstore.stat().st_mode & 0o777 == 0o600
    mocker.patch('tatsh_rescue.qemu.os.access', return_value=True)
    run = mocker.patch('tatsh_rescue.qemu.run')
    await machine.start()
    command = run.call_args.args
    assert command[0] == 'qemu-system-x86_64'
    assert command[command.index('-machine') + 1] == 'q35,smm=on,accel=kvm'
    assert command[command.index('-cpu') + 1] == 'host'
    assert 'if=none,id=rescue,format=raw,file=/dev/disk/by-id/usb-a,,b' in command
    assert command[-3:] == ('-display', 'none', '-daemonize')
    assert f'file:{settings.vm.serial_log}' in command


@pytest.mark.parametrize(('accelerator', 'usable', 'expected', 'cpu'),
                         [('auto', False, 'tcg', 'max'), ('tcg', True, 'tcg', 'max'),
                          ('kvm', False, 'kvm', 'host')])
async def test_start_accelerator(mocker: MockerFixture, settings: Settings, tmp_path: Path,
                                 accelerator: str, expected: str, cpu: str,
                                 caplog: pytest.LogCaptureFixture, *, usable: bool) -> None:
    settings = _qemu_settings(settings.updated('vm', hidden=False), tmp_path)
    qemu = settings.vm.qemu.model_copy(update={'accelerator': accelerator})
    machine = QEMU(settings.updated('vm', qemu=qemu))
    mocker.patch('tatsh_rescue.qemu.write_varstore', side_effect=_touch_varstore)
    await machine.prepare({}, Disk(device=False, path=tmp_path / 'image'))
    mocker.patch('tatsh_rescue.qemu.os.access', return_value=usable)
    run = mocker.patch('tatsh_rescue.qemu.run')
    await machine.start()
    command = run.call_args.args
    assert command[command.index('-machine') + 1] == f'q35,smm=on,accel={expected}'
    assert command[command.index('-cpu') + 1] == cpu
    assert '-display' not in command
    assert ('add the user to the kvm group' in caplog.text) is (accelerator == 'auto')


async def test_running_machine(settings: Settings, tmp_path: Path) -> None:
    settings = _qemu_settings(settings, tmp_path)
    machine = QEMU(settings)
    assert not await machine.is_running()
    await anyio.Path(machine.qmp_socket.parent).mkdir(parents=True)
    async with FakeQMP(machine.qmp_socket).serving() as server:
        assert await machine.is_running()
        with pytest.raises(VMError, match=r'is running\. Power it off first\.'):
            await machine.prepare({}, Disk(device=False, path=tmp_path / 'image'))
        await machine.type_text('ls >X\n')
        assert server.keys == [['l'], ['s'], ['spc'], ['shift', 'dot'], ['shift', 'x'], ['ret']]
        await machine.power_off()
        assert 'quit' in server.commands
        assert not await machine.is_running()
    await machine.power_off()


async def test_power_off_waits_for_process(settings: Settings, tmp_path: Path) -> None:
    machine = QEMU(_qemu_settings(settings, tmp_path))
    await anyio.Path(machine.qmp_socket.parent).mkdir(parents=True)
    machine.pid_file.write_text(f'{os.getpid()}\n', encoding='utf-8')

    async def exit_later() -> None:
        await anyio.sleep(0.2)
        await anyio.Path(machine.pid_file).unlink()

    async with FakeQMP(machine.qmp_socket).serving(), anyio.create_task_group() as group:
        group.start_soon(exit_later)
        await machine.power_off()
    assert not machine.pid_file.exists()


@pytest.mark.parametrize(('close_on_quit', 'serve_after_quit'), [(True, 0), (False, 1)])
async def test_power_off_waits(settings: Settings, tmp_path: Path, serve_after_quit: int, *,
                               close_on_quit: bool) -> None:
    machine = QEMU(_qemu_settings(settings, tmp_path))
    await anyio.Path(machine.qmp_socket.parent).mkdir(parents=True)
    server = FakeQMP(machine.qmp_socket,
                     close_on_quit=close_on_quit,
                     serve_after_quit=serve_after_quit)
    async with server.serving():
        await machine.power_off()
        assert not await machine.is_running()
    assert server.commands.count('query-status') == 1 + serve_after_quit
