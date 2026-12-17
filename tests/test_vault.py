from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import threading

from keyring.errors import KeyringError
import pytest

from tatsh_rescue.devices import Drive
from tatsh_rescue.errors import CommandFailed, RescueError
from tatsh_rescue.system import Completed
from tatsh_rescue.vault import (
    MAPPER_DIR,
    is_mounted,
    keyring_passphrase,
    mount_source,
    mount_vault,
    store_passphrase,
    unmount_vault,
    vault_mapping,
)

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings

pytestmark = pytest.mark.usefixtures('not_root')


def _from_keyring(settings: Settings) -> Settings:
    return settings.updated('drives', passphrase_from_keyring=True)


async def test_is_mounted(mocker: MockerFixture, settings: Settings) -> None:
    succeeds = mocker.patch('tatsh_rescue.vault.succeeds', return_value=True)
    assert await is_mounted(settings.drives.vault_mount)
    assert succeeds.call_args.args == ('findmnt', '--mountpoint', str(settings.drives.vault_mount))


MAPPED = MAPPER_DIR / 'rescue-vault-SERIAL1'


def test_vault_mapping(settings: Settings, drive: Drive) -> None:
    assert vault_mapping(settings.drives, drive) == 'rescue-vault-SERIAL1'
    odd = Drive(device=drive.device, serial='A B/1', size=drive.size)
    assert vault_mapping(settings.drives, odd) == 'rescue-vault-A_B_1'


@pytest.mark.parametrize(('returncode', 'stdout', 'expected'),
                         [(0, '/dev/mapper/x\n', Path('/dev/mapper/x')), (1, '', None),
                          (0, '\n', None)])
async def test_mount_source(mocker: MockerFixture, settings: Settings, returncode: int, stdout: str,
                            expected: Path | None) -> None:
    completed = mocker.patch('tatsh_rescue.vault.completed',
                             return_value=Completed(returncode=returncode, stderr='',
                                                    stdout=stdout))
    assert await mount_source(settings.drives.vault_mount) == expected
    assert completed.call_args.args[-1] == str(settings.drives.vault_mount)


@pytest.mark.parametrize('read_only', [False, True])
async def test_mount_prompts(mocker: MockerFixture, settings: Settings, drive: Drive, *,
                             read_only: bool) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=False)
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=None)
    run = mocker.patch('tatsh_rescue.vault.run')
    target = await mount_vault(settings, drive, read_only=read_only)
    assert target == settings.drives.vault_mount
    commands = [c.args for c in run.call_args_list]
    readonly = ('--readonly',) if read_only else ()
    assert commands[0] == ('sudo', 'cryptsetup', 'open', *readonly, '/dev/sdb4',
                           'rescue-vault-SERIAL1')
    assert commands[2][:2] == ('sudo', 'mount')
    assert str(MAPPED) in commands[2]
    assert ('-o' in commands[2]) is read_only


@pytest.mark.parametrize(('mapped', 'closed'), [(False, True), (True, False)])
async def test_mount_failure_closes_what_it_opened(mocker: MockerFixture, settings: Settings,
                                                   drive: Drive, *, mapped: bool,
                                                   closed: bool) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=mapped)
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=None)

    def fake_run(*args: str, **kwargs: object) -> None:
        if 'mount' in args:
            raise CommandFailed(' '.join(args), 32)

    run = mocker.patch('tatsh_rescue.vault.run', side_effect=fake_run)
    with pytest.raises(CommandFailed):
        await mount_vault(settings, drive)
    commands = [c.args for c in run.call_args_list]
    assert (('sudo', 'cryptsetup', 'close', 'rescue-vault-SERIAL1') in commands) is closed


async def test_mount_from_keyring(mocker: MockerFixture, settings: Settings, drive: Drive) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=False)
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=None)
    get_password = mocker.patch('tatsh_rescue.vault.keyring.get_password', return_value='secret')
    run = mocker.patch('tatsh_rescue.vault.run')
    await mount_vault(_from_keyring(settings), drive)
    get_password.assert_called_once_with('tatsh-rescue', 'vault')
    opened = run.call_args_list[0]
    assert '--key-file=-' in opened.args
    assert opened.kwargs['stdin_data'] == b'secret'


async def test_mount_keyring_without_entry(mocker: MockerFixture, settings: Settings,
                                           drive: Drive) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=False)
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=None)
    mocker.patch('tatsh_rescue.vault.keyring.get_password', return_value=None)
    run = mocker.patch('tatsh_rescue.vault.run')
    await mount_vault(_from_keyring(settings), drive)
    assert '--key-file=-' not in run.call_args_list[0].args


async def test_mount_reuses_mounted_vault(mocker: MockerFixture, settings: Settings,
                                          drive: Drive) -> None:
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=MAPPED)
    run = mocker.patch('tatsh_rescue.vault.run')
    assert await mount_vault(settings, drive) == settings.drives.vault_mount
    run.assert_not_called()


async def test_mount_reuses_open_mapping(mocker: MockerFixture, settings: Settings,
                                         drive: Drive) -> None:
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=True)
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=None)
    run = mocker.patch('tatsh_rescue.vault.run')
    await mount_vault(settings, drive)
    assert [c.args[1] for c in run.call_args_list] == ['install', 'mount']


async def test_mount_refuses_other_vault(mocker: MockerFixture, settings: Settings,
                                         drive: Drive) -> None:
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=MAPPER_DIR / 'rescue-vault-B')
    run = mocker.patch('tatsh_rescue.vault.run')
    with pytest.raises(RescueError, match='not the vault of SERIAL1'):
        await mount_vault(settings, drive)
    run.assert_not_called()


async def test_keyring_unavailable(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.vault.keyring.get_password', side_effect=KeyringError('none'))
    assert await keyring_passphrase(settings) is None


async def test_keyring_timeout(mocker: MockerFixture, settings: Settings,
                               caplog: pytest.LogCaptureFixture) -> None:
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


@pytest.mark.parametrize(('source', 'with_drive', 'mapped', 'expected'),
                         [(MAPPED, False, True, [('umount',),
                                                 ('cryptsetup', 'close', 'rescue-vault-SERIAL1')]),
                          (MAPPED, True, False, [('umount',)]),
                          (None, True, True, [('cryptsetup', 'close', 'rescue-vault-SERIAL1')]),
                          (None, False, True, []), (Path('/dev/sdc1'), False, True, [('umount',)])])
async def test_unmount(mocker: MockerFixture, settings: Settings, drive: Drive, source: Path | None,
                       expected: list[tuple[str, ...]], *, with_drive: bool, mapped: bool) -> None:
    mocker.patch('tatsh_rescue.vault.mount_source', return_value=source)
    mocker.patch('tatsh_rescue.vault.anyio.Path.exists', return_value=mapped)
    run = mocker.patch('tatsh_rescue.vault.run')
    await unmount_vault(settings, drive if with_drive else None)
    assert [c.args[1:1 + len(e)]
            for c, e in zip(run.call_args_list, expected, strict=True)] == (expected)
    assert all(c.args[0] == 'sudo' for c in run.call_args_list)
