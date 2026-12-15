from __future__ import annotations

from typing import TYPE_CHECKING
import threading

from keyring.errors import KeyringError
import pytest

from tatsh_rescue.errors import RescueError
from tatsh_rescue.vault import (
    is_mounted,
    keyring_passphrase,
    mount_vault,
    store_passphrase,
    unmount_vault,
)

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings
    from tatsh_rescue.devices import Drive


pytestmark = pytest.mark.usefixtures('not_root')


def _from_keyring(settings: Settings) -> Settings:
    return settings.updated('drives', passphrase_from_keyring=True)


async def test_is_mounted(mocker: MockerFixture, settings: Settings) -> None:
    succeeds = mocker.patch('tatsh_rescue.vault.succeeds', return_value=True)
    assert await is_mounted(settings.drives.vault_mount)
    assert succeeds.call_args.args == ('findmnt', '--mountpoint', str(settings.drives.vault_mount))


@pytest.mark.parametrize('read_only', [False, True])
async def test_mount_prompts(
    mocker: MockerFixture, settings: Settings, drive: Drive, *, read_only: bool
) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=False)
    mocker.patch('tatsh_rescue.vault.succeeds', return_value=False)
    run = mocker.patch('tatsh_rescue.vault.run')
    target = await mount_vault(settings, drive, read_only=read_only)
    assert target == settings.drives.vault_mount
    commands = [c.args for c in run.call_args_list]
    readonly = ('--readonly',) if read_only else ()
    assert commands[0] == ('sudo', 'cryptsetup', 'open', *readonly, '/dev/sdb4', 'rescue-vault')
    assert commands[2][:2] == ('sudo', 'mount')
    assert ('-o' in commands[2]) is read_only


async def test_mount_from_keyring(mocker: MockerFixture, settings: Settings, drive: Drive) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=False)
    mocker.patch('tatsh_rescue.vault.succeeds', return_value=True)
    get_password = mocker.patch('tatsh_rescue.vault.keyring.get_password', return_value='secret')
    run = mocker.patch('tatsh_rescue.vault.run')
    await mount_vault(_from_keyring(settings), drive)
    get_password.assert_called_once_with('tatsh-rescue', 'vault')
    assert run.call_count == 1
    assert '--key-file=-' in run.call_args.args
    assert run.call_args.kwargs['stdin_data'] == b'secret'


async def test_mount_keyring_without_entry(
    mocker: MockerFixture, settings: Settings, drive: Drive
) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=False)
    mocker.patch('tatsh_rescue.vault.succeeds', return_value=True)
    mocker.patch('tatsh_rescue.vault.keyring.get_password', return_value=None)
    run = mocker.patch('tatsh_rescue.vault.run')
    await mount_vault(_from_keyring(settings), drive)
    assert '--key-file=-' not in run.call_args.args


async def test_mount_reuses_open_vault(
    mocker: MockerFixture, settings: Settings, drive: Drive
) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=True)
    mocker.patch('tatsh_rescue.vault.succeeds', return_value=True)
    run = mocker.patch('tatsh_rescue.vault.run')
    await mount_vault(settings, drive)
    run.assert_not_called()


async def test_keyring_unavailable(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.vault.keyring.get_password', side_effect=KeyringError('none'))
    assert await keyring_passphrase(settings) is None


async def test_keyring_timeout(
    mocker: MockerFixture, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    released = threading.Event()
    mocker.patch('tatsh_rescue.vault.keyring.get_password', side_effect=lambda *_: released.wait(5))
    try:
        assert await keyring_passphrase(settings.updated('drives', keyring_timeout=0.05)) is None
    finally:
        released.set()
    assert 'did not respond within 0.05 seconds' in caplog.text


async def test_store_passphrase(mocker: MockerFixture, settings: Settings) -> None:
    set_password = mocker.patch('tatsh_rescue.vault.keyring.set_password')
    await store_passphrase(settings, 'secret')
    set_password.assert_called_once_with('tatsh-rescue', 'vault', 'secret')


async def test_store_passphrase_unavailable(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.vault.keyring.set_password', side_effect=KeyringError('none'))
    with pytest.raises(RescueError, match='keyring is not available'):
        await store_passphrase(settings, 'secret')


@pytest.mark.parametrize(
    ('mounted', 'mapped', 'expected'),
    [(True, True, ['umount', 'cryptsetup']), (False, True, ['cryptsetup']), (False, False, [])],
)
async def test_unmount(
    mocker: MockerFixture,
    settings: Settings,
    expected: list[str],
    *,
    mounted: bool,
    mapped: bool,
) -> None:
    mocker.patch('tatsh_rescue.vault.succeeds', return_value=mounted)
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=mapped)
    run = mocker.patch('tatsh_rescue.vault.run')
    await unmount_vault(settings)
    assert [c.args[1] for c in run.call_args_list] == expected
    assert all(c.args[0] == 'sudo' for c in run.call_args_list)
