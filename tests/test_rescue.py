from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tatsh_rescue.errors import CommandFailed, RescueError
from tatsh_rescue.rescue import (
    BOOT_PARTITION_VARIABLE,
    boot_vault_partition,
    close_vault,
    host_key_fingerprints,
    load_vault,
    offer_login,
    open_vault,
    selftest,
    sshd_running,
    start_login,
)

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings
    from tatsh_rescue.typing import LsblkDevice

ESP_UUID = 'AAAAAAAA-0000-0000-0000-000000000001'
SECURE_BOOT = 'SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'


def _boot_variable(settings: Settings, uuid: str = ESP_UUID) -> None:
    efivars = settings.secure_boot.efivars_dir
    efivars.mkdir(exist_ok=True)
    (efivars / BOOT_PARTITION_VARIABLE).write_bytes(b'\x06\x00\x00\x00' +
                                                    f'{uuid}\0'.encode('utf-16-le'))


def _with_partuuids(devices: list[LsblkDevice]) -> list[LsblkDevice]:
    for index, child in enumerate(devices[0].get('children', []), start=1):
        child['partuuid'] = f'aaaaaaaa-0000-0000-0000-00000000000{index}'
    return devices


def _vault(tmp_path: Path) -> Path:
    vault = tmp_path / 'vault'
    (vault / 'wifi').mkdir(parents=True)
    (vault / 'wifi' / 'home.nmconnection').write_text(
        '[connection]\nid=home\npermissions=user:someone;\n'
        '[wifi-security]\nkey-mgmt=wpa-psk\npsk=secret\n')
    (vault / 'wifi' / 'cafe.nmconnection'
     ).write_text('[connection]\nid=cafe\n[wifi-security]\nkey-mgmt=wpa-psk\npsk-flags=1\n')
    (vault / 'rescue-ssh').mkdir()
    (vault / 'rescue-ssh' / 'id_ed25519').write_text('private\n')
    (vault / 'rescue-ssh' / 'id_ed25519.pub').write_text('ssh-ed25519 AAAAK\n')
    (vault / 'rescue-ssh' / 'id_ecdsa').write_text('private\n')
    (vault / 'alpha' / 'ssh').mkdir(parents=True)
    (vault / 'alpha' / 'ssh' / 'ssh_host_ed25519_key.pub').write_text('ssh-ed25519 AAAAA root@a\n')
    return vault


def _mounted_at(path: Path) -> object:
    @asynccontextmanager
    async def temporary_directory() -> AsyncGenerator[str]:
        yield str(path)

    return temporary_directory


async def test_boot_vault_partition(mocker: MockerFixture, settings: Settings,
                                    lsblk_devices: list[LsblkDevice]) -> None:
    mocker.patch('tatsh_rescue.rescue.block_devices', return_value=_with_partuuids(lsblk_devices))
    with pytest.raises(RescueError, match='did not boot through systemd-boot'):
        await boot_vault_partition(settings)
    _boot_variable(settings)
    assert await boot_vault_partition(settings) == Path('/dev/sdb4')
    _boot_variable(settings, 'BBBBBBBB-0000-0000-0000-000000000001')
    with pytest.raises(RescueError, match='No partition has the UUID'):
        await boot_vault_partition(settings)
    _boot_variable(settings)
    with pytest.raises(RescueError, match='/dev/sdb does not have a `other` partition'):
        await boot_vault_partition(settings.updated('drives', vault_label='other'))


@pytest.mark.usefixtures('rescue_root')
async def test_load_vault(mocker: MockerFixture, settings: Settings, tmp_path: Path,
                          rescue_root: Path) -> None:
    settings = settings.updated('image', ssh_keys=('id_ed25519', 'id_ecdsa', 'id_rsa'))
    mocker.patch('tatsh_rescue.rescue.boot_vault_partition', return_value=Path('/dev/sdb4'))
    mocker.patch('tatsh_rescue.rescue.anyio.TemporaryDirectory',
                 side_effect=_mounted_at(_vault(tmp_path)))
    run = mocker.patch('tatsh_rescue.rescue.run')
    result = await load_vault(settings)
    assert result.wifi_profiles == 1
    assert result.skipped_profiles == ('cafe',)
    assert result.ssh_keys == ('id_ed25519', 'id_ecdsa')
    assert result.known_hosts == ('alpha',)
    loaded = (rescue_root / 'run' / 'nm' / 'home.nmconnection').read_text()
    assert 'permissions=' not in loaded
    ssh = rescue_root / 'root' / '.ssh'
    assert (ssh / 'id_ed25519').stat().st_mode & 0o777 == 0o600
    assert (ssh / 'id_ed25519.pub').exists()
    assert not (ssh / 'id_ecdsa.pub').exists()
    assert (ssh / 'known_hosts').read_text() == 'alpha ssh-ed25519 AAAAA\n'
    commands = [c.args for c in run.call_args_list]
    assert commands[0][:3] == ('cryptsetup', 'open', '--readonly')
    assert ('nmcli', 'connection', 'reload') in commands
    assert commands[-1][:2] == ('cryptsetup', 'close')


@pytest.mark.usefixtures('rescue_root')
async def test_load_empty_vault(mocker: MockerFixture, settings: Settings, tmp_path: Path) -> None:
    (empty := tmp_path / 'empty').mkdir()
    mocker.patch('tatsh_rescue.rescue.boot_vault_partition', return_value=Path('/dev/sdb4'))
    mocker.patch('tatsh_rescue.rescue.anyio.TemporaryDirectory', side_effect=_mounted_at(empty))
    run = mocker.patch('tatsh_rescue.rescue.run')
    result = await load_vault(settings)
    assert result.wifi_profiles == 0
    assert not result.ssh_keys
    assert not any(c.args[0] == 'nmcli' for c in run.call_args_list)


@pytest.mark.parametrize('accept', [False, True])
async def test_offer_login_without_keys(mocker: MockerFixture, settings: Settings,
                                        rescue_root: Path, *, accept: bool) -> None:
    load = mocker.patch('tatsh_rescue.rescue.load_vault')
    load.return_value.ssh_keys = ()
    assert not await offer_login(settings, accept=accept)
    assert load.called is accept


@pytest.mark.usefixtures('rescue_root')
async def test_start_login() -> None:
    assert await start_login()
    assert not await start_login()


@pytest.mark.parametrize('active', [False, True])
async def test_sshd_running(mocker: MockerFixture, *, active: bool) -> None:
    succeeds = mocker.patch('tatsh_rescue.rescue.succeeds', return_value=active)
    assert await sshd_running() is active
    succeeds.assert_called_once_with('systemctl', 'is-active', '--quiet', 'sshd.service')


async def test_offer_login_adds_keys(mocker: MockerFixture, settings: Settings,
                                     rescue_root: Path) -> None:
    load = mocker.patch('tatsh_rescue.rescue.load_vault')
    load.return_value.ssh_keys = ('id_ed25519', 'id rsa')
    code = await offer_login(settings, accept=True)
    ssh = rescue_root / 'root' / '.ssh'
    assert code == (
        f'eval "$(ssh-agent -s)" >/dev/null; ssh-add {ssh / "id_ed25519"} \'{ssh / "id rsa"}\'\n')


@pytest.mark.parametrize(('mounted', 'mapped'), [(True, True), (False, False), (False, True)])
async def test_open_vault(mocker: MockerFixture, settings: Settings, tmp_path: Path, *,
                          mounted: bool, mapped: bool) -> None:
    settings = settings.updated('image', vault_mount=tmp_path / 'vault')
    mocker.patch('tatsh_rescue.rescue.succeeds', return_value=mounted)
    mocker.patch('tatsh_rescue.rescue.anyio.Path.exists',
                 autospec=True,
                 side_effect=lambda path: mapped and path.name == 'rescue-vault')
    mocker.patch('tatsh_rescue.rescue.boot_vault_partition', return_value=Path('/dev/sdb4'))
    run = mocker.patch('tatsh_rescue.rescue.run')
    assert await open_vault(settings) == tmp_path / 'vault'
    commands = [c.args[0] for c in run.call_args_list]
    assert ('cryptsetup' in commands) is (not mounted and not mapped)
    assert ('mount' in commands) is not mounted
    assert (tmp_path / 'vault' / 'logs').is_dir() is not mounted


async def test_open_vault_while_loading(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.rescue.succeeds', return_value=False)
    mocker.patch('tatsh_rescue.rescue.anyio.Path.exists',
                 autospec=True,
                 side_effect=lambda path: path.name == 'rescue-load-vault')
    run = mocker.patch('tatsh_rescue.rescue.run')
    with pytest.raises(RescueError, match='is using the vault'):
        await open_vault(settings)
    run.assert_not_called()


async def test_load_vault_while_open(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.rescue.anyio.Path.exists',
                 autospec=True,
                 side_effect=lambda path: path.name == 'rescue-vault')
    run = mocker.patch('tatsh_rescue.rescue.run')
    with pytest.raises(RescueError, match='The vault is open read-write'):
        await load_vault(settings)
    run.assert_not_called()


@pytest.mark.parametrize(('mounted', 'mapped', 'expected'),
                         [(True, True, [('sync',), ('umount', '/vault'),
                                        ('cryptsetup', 'close', 'rescue-vault')]),
                          (False, True, [('cryptsetup', 'close', 'rescue-vault')]),
                          (False, False, [])])
async def test_close_vault(mocker: MockerFixture, settings: Settings,
                           expected: list[tuple[str, ...]], *, mounted: bool, mapped: bool) -> None:
    mocker.patch('tatsh_rescue.rescue.succeeds', return_value=mounted)
    mocker.patch('tatsh_rescue.rescue.anyio.Path.exists', return_value=mapped)
    run = mocker.patch('tatsh_rescue.rescue.run')
    await close_vault(settings)
    assert [c.args for c in run.call_args_list] == expected


async def test_host_key_fingerprints(mocker: MockerFixture, tmp_path: Path) -> None:
    for kind in ('rsa', 'ed25519'):
        (tmp_path / f'ssh_host_{kind}_key.pub').write_text('key\n')
    output = mocker.patch('tatsh_rescue.rescue.output', side_effect=lambda *a: f'{a[-1]}\n')
    lines = await host_key_fingerprints(tmp_path)
    assert lines == [
        str(tmp_path / 'ssh_host_ed25519_key.pub'),
        str(tmp_path / 'ssh_host_rsa_key.pub')
    ]
    assert output.call_count == 2


@pytest.mark.parametrize('everything', [True, False])
async def test_selftest(mocker: MockerFixture, settings: Settings, rescue_root: Path, *,
                        everything: bool) -> None:
    efivars = settings.secure_boot.efivars_dir
    efivars.mkdir()
    ssh = rescue_root / 'etc' / 'ssh'
    ssh.mkdir(parents=True)
    (ssh / 'ssh_host_rsa_key.pub').write_text('')
    staged = rescue_root / 'usr' / 'share' / 'tatsh-rescue' / 'root'
    (staged / 'notes').mkdir(parents=True)
    (staged / 'todo.txt').write_text('fix it\n')
    if everything:
        (efivars / SECURE_BOOT).write_bytes(b'\x06\x00\x00\x00\x01')
        (ssh / 'ssh_host_ed25519_key.pub').write_text('key\n')
        (rescue_root / 'root' / 'notes').mkdir(parents=True)
        (rescue_root / 'root' / 'todo.txt').write_text('fix it\n')
        mocker.patch('tatsh_rescue.rescue.output', return_value='rescue\n')
    else:
        mocker.patch('tatsh_rescue.rescue.output', side_effect=CommandFailed('hostname', 1))
    mocker.patch('tatsh_rescue.rescue.succeeds', return_value=everything)
    results = {r.name: r.passed for r in await selftest(settings)}
    assert set(results.values()) == {everything}
    assert 'esp-read-only' in results
    assert 'command-tatsh-rescue' in results
    assert 'service-NetworkManager.service' in results
    assert 'not-running-sshd.service' in results
    assert 'added-notes' in results
    assert 'added-todo.txt' in results


async def test_selftest_added_partial(mocker: MockerFixture, settings: Settings,
                                      rescue_root: Path) -> None:
    staged = rescue_root / 'usr' / 'share' / 'tatsh-rescue' / 'root'
    (staged / 'notes').mkdir(parents=True)
    (staged / 'todo.txt').write_text('')
    (rescue_root / 'root').mkdir()
    (rescue_root / 'root' / 'todo.txt').write_text('')
    mocker.patch('tatsh_rescue.rescue.output', return_value='rescue\n')
    mocker.patch('tatsh_rescue.rescue.succeeds', return_value=True)
    results = [(r.name, r.passed) for r in await selftest(settings) if r.name.startswith('added-')]
    assert results == [('added-notes', False), ('added-todo.txt', True)]


async def test_selftest_without_optional_checks(mocker: MockerFixture, settings: Settings,
                                                rescue_root: Path) -> None:
    settings = settings.updated('image',
                                esp_read_only=False,
                                generate_ssh_host_keys=False,
                                selftest_commands=())
    mocker.patch('tatsh_rescue.rescue.output', return_value='rescue\n')
    mocker.patch('tatsh_rescue.rescue.succeeds', return_value=True)
    names = [r.name for r in await selftest(settings)]
    assert 'esp-read-only' not in names
    assert 'ssh-host-keys' not in names
    assert not any(n.startswith('command-') for n in names)
    assert not any(n.startswith('added-') for n in names)
