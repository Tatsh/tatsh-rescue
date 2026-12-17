from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import json
import logging

import niquests
import pytest

from tatsh_rescue.devices import DriveNotFound
from tatsh_rescue.errors import CommandFailed
from tatsh_rescue.main import main
from tatsh_rescue.progress import DisplayHandler, status, step
from tatsh_rescue.rescue import CheckResult, LoadResult
from tatsh_rescue.secureboot import KEKAppend, KeyCheck, PrivateKeyMatch
from tatsh_rescue.sshkey import RescueKey
from tatsh_rescue.system import Completed
from tatsh_rescue.vm import SelfTestResult

if TYPE_CHECKING:
    from collections.abc import Callable

    from click.testing import CliRunner
    from pytest_mock import MockerFixture

    from tatsh_rescue.build import Manifest
    from tatsh_rescue.config import Settings
    from tatsh_rescue.devices import Drive
    from tatsh_rescue.typing import AppendPhase, LsblkDevice


def test_help(runner: CliRunner) -> None:
    result = runner.invoke(main, ['--help'])
    assert result.exit_code == 0
    assert 'vault' in result.output


def test_config_shows_settings(runner: CliRunner, isolated_config: Path) -> None:
    isolated_config.write_text('[drives]\nserial = "A"\n', encoding='utf-8')
    result = runner.invoke(main, ['config'])
    assert result.exit_code == 0
    assert json.loads(result.output)['drives']['serial'] == 'A'


def test_config_falls_back_to_image_settings(runner: CliRunner, isolated_config: Path,
                                             settings: Settings) -> None:
    image = isolated_config.parent / 'image.json'
    image.write_text(settings.updated('drives', serial='IMAGE').model_dump_json())
    result = runner.invoke(main, ['config'])
    assert json.loads(result.output)['drives']['serial'] == 'IMAGE'
    isolated_config.write_text('[drives]\nserial = "USER"\n', encoding='utf-8')
    result = runner.invoke(main, ['config'])
    assert json.loads(result.output)['drives']['serial'] == 'USER'


def test_invalid_config(runner: CliRunner, isolated_config: Path) -> None:
    isolated_config.write_text('nope = 1\n', encoding='utf-8')
    result = runner.invoke(main, ['config'])
    assert result.exit_code == 1
    assert result.output.startswith('Error: Invalid settings')


def test_drives(runner: CliRunner, mocker: MockerFixture, lsblk_devices: list[LsblkDevice]) -> None:
    mocker.patch('tatsh_rescue.main.block_devices', return_value=lsblk_devices)
    result = runner.invoke(main, ['drives'])
    assert result.exit_code == 0
    lines = result.output.splitlines()
    assert lines[0].startswith('* SERIAL1  /dev/sdb  32 GiB  rescue-esp, rescue-root')
    assert lines[1].startswith('  OTHER')
    assert lines[1].endswith('no GPT partition names')


def test_drives_none(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.block_devices', return_value=[])
    result = runner.invoke(main, ['drives'])
    assert result.output == 'No USB drives are plugged in.\n'


def test_expected_error_has_no_traceback(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.block_devices', side_effect=CommandFailed('lsblk', 2))
    result = runner.invoke(main, ['drives'])
    assert result.exit_code == 1
    assert result.output == 'Error: `lsblk` exited with status 2.\n'


def test_http_error_has_no_traceback(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.block_devices', side_effect=niquests.HTTPError('down'))
    result = runner.invoke(main, ['drives'])
    assert result.exit_code == 1
    assert result.output == 'Error: down\n'


def test_unexpected_error_propagates(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.block_devices', side_effect=KeyError('bug'))
    result = runner.invoke(main, ['drives'])
    assert isinstance(result.exception, KeyError)


def test_vault_mount(runner: CliRunner, mocker: MockerFixture, drive: Drive,
                     tmp_path: Path) -> None:
    find = mocker.patch('tatsh_rescue.main.find_drive', return_value=drive)
    mount = mocker.patch('tatsh_rescue.main.mount_vault', return_value=tmp_path)
    result = runner.invoke(
        main, ['vault', 'mount', '--mount-point',
               str(tmp_path), '--keyring', '-r', 'SERIAL1'])
    assert result.exit_code == 0
    assert result.output == f'{tmp_path}\n'
    assert find.call_args.args[1] == 'SERIAL1'
    settings = mount.call_args.args[0]
    assert settings.drives.vault_mount == tmp_path
    assert settings.drives.passphrase_from_keyring is True
    assert mount.call_args.kwargs == {'read_only': True}


def test_vault_mount_not_found(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.find_drive', side_effect=DriveNotFound('No drive.'))
    result = runner.invoke(main, ['vault', 'mount'])
    assert result.exit_code == 1
    assert result.output == 'Error: No drive.\n'


def test_vault_unmount(runner: CliRunner, mocker: MockerFixture, tmp_path: Path) -> None:
    unmount = mocker.patch('tatsh_rescue.main.unmount_vault')
    result = runner.invoke(main, ['vault', 'unmount', '--mount-point', str(tmp_path)])
    assert result.exit_code == 0
    assert unmount.call_args.args[0].drives.vault_mount == tmp_path


def test_vault_store_passphrase(runner: CliRunner, mocker: MockerFixture) -> None:
    store = mocker.patch('tatsh_rescue.main.store_passphrase')
    result = runner.invoke(main, ['vault', 'store-passphrase'], input='pw\npw\n')
    assert result.exit_code == 0
    assert store.call_args.args[1] == 'pw'
    assert 'service tatsh-rescue, user vault' in result.output


def test_settings_json(runner: CliRunner, settings: Settings, tmp_path: Path) -> None:
    path = tmp_path / 'settings.json'
    path.write_text(settings.model_dump_json(), encoding='utf-8')
    result = runner.invoke(main, ['--settings-json', str(path), 'config'])
    assert result.exit_code == 0
    assert json.loads(result.output)['drives']['vault_mount'] == str(tmp_path / 'mnt')


def test_settings_json_invalid(runner: CliRunner, tmp_path: Path) -> None:
    path = tmp_path / 'settings.json'
    path.write_text('{"nope": 1}', encoding='utf-8')
    result = runner.invoke(main, ['--settings-json', str(path), 'config'])
    assert result.exit_code == 1
    assert result.output.startswith('Error: ')


@pytest.mark.usefixtures('not_root')
def test_root_command_reruns_as_root(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.sys.argv', ['tatsh-rescue', '-d', 'build'])
    run_as_root = mocker.patch('tatsh_rescue.main.run_as_root', return_value=4)
    build = mocker.patch('tatsh_rescue.main.build')
    result = runner.invoke(main, ['-d', 'build'])
    assert result.exit_code == 4
    assert run_as_root.call_args.args[1] == ['-d', 'build']
    assert run_as_root.call_args.kwargs == {'debug': True}
    build.assert_not_called()


@pytest.mark.usefixtures('as_root')
def test_build(runner: CliRunner, mocker: MockerFixture, manifest: Manifest,
               tmp_path: Path) -> None:
    build = mocker.patch('tatsh_rescue.main.build', return_value=manifest)
    result = runner.invoke(
        main, ['build', '--apply', '--fresh', '--no-cache', '--work-dir',
               str(tmp_path / 'w')])
    assert result.exit_code == 0
    assert 'Built stage3-amd64-systemd' in result.output
    assert f'Output is in {tmp_path / "w" / "out"}.' in result.output
    assert build.call_args.kwargs == {'fresh': True}


@pytest.mark.usefixtures('as_root')
def test_build_rehearsal(runner: CliRunner, mocker: MockerFixture) -> None:
    rehearse = mocker.patch('tatsh_rescue.main.rehearse_build', return_value=['One.', 'Two.'])
    build = mocker.patch('tatsh_rescue.main.build')
    result = runner.invoke(main, ['build', '--fresh'])
    assert result.exit_code == 0
    assert result.output == (
        '[dry-run] One.\n[dry-run] Two.\nRehearsal finished. Run with --apply to build.\n')
    assert rehearse.call_args.kwargs == {'fresh': True}
    build.assert_not_called()


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize(('args', 'exists'), [(['SERIAL1'], True), (['--image'], True),
                                              (['--image'], False)])
def test_write_rehearsal(runner: CliRunner, mocker: MockerFixture, drive: Drive,
                         isolated_config: Path, tmp_path: Path, args: list[str], *,
                         exists: bool) -> None:
    image = tmp_path / 'test.img'
    isolated_config.write_text(f'[vm]\ntest_image = "{image}"\n', encoding='utf-8')
    if exists:
        image.touch()
    mocker.patch('tatsh_rescue.main.find_drive', return_value=drive)
    attach = mocker.patch('tatsh_rescue.main.attach_test_image')
    attach.return_value.__aenter__.return_value = drive
    rehearse = mocker.patch('tatsh_rescue.main.rehearse_write', return_value=['One.'])
    write = mocker.patch('tatsh_rescue.main.write_drive')
    result = runner.invoke(main, ['write', *args])
    assert result.exit_code == 0
    assert result.output == '[dry-run] One.\nRehearsal finished. Run with --apply to write.\n'
    assert rehearse.call_args.args[1] is (drive if exists else None)
    assert attach.called is (args == ['--image'] and exists)
    write.assert_not_called()


@pytest.mark.usefixtures('as_root')
def test_progress_display(runner: CliRunner, mocker: MockerFixture, manifest: Manifest) -> None:
    mocker.patch('tatsh_rescue.main.os.isatty', return_value=True)
    seen: list[list[logging.Handler]] = []

    def fake_build(*args: object, **kwargs: object) -> Manifest:
        seen.append(logging.getLogger().handlers[:])
        with step('Do a thing'):
            status('working')
            logging.getLogger('tatsh_rescue').info('Detail.')
            logging.getLogger('tatsh_rescue').warning('Careful.')
        return manifest

    mocker.patch('tatsh_rescue.main.build', side_effect=fake_build)
    result = runner.invoke(main, ['build', '--apply'])
    assert result.exit_code == 0
    assert isinstance(seen[0][0], DisplayHandler)
    assert not any(isinstance(h, DisplayHandler) for h in logging.getLogger().handlers)
    assert 'Careful.' in result.output
    assert 'Do a thing' in result.output


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize(('typed', 'accepted'), [('SERIAL1\n', True), ('WRONG\n', False)])
def test_write_drive(runner: CliRunner, mocker: MockerFixture, drive: Drive, manifest: Manifest,
                     typed: str, *, accepted: bool) -> None:
    mocker.patch('tatsh_rescue.main.find_drive', return_value=drive)

    def fake_write(settings: Settings, found: Drive, confirm: Callable[[Drive], bool]) -> Manifest:
        assert confirm(found) is accepted
        return manifest

    mocker.patch('tatsh_rescue.main.write_drive', side_effect=fake_write)
    result = runner.invoke(main, ['write', 'SERIAL1', '--apply'], input=typed)
    assert result.exit_code == 0
    assert 'does not have the rescue layout' in result.output
    assert 'SERIAL1 has the build of 2026-12-15T00:00:00Z' in result.output


@pytest.mark.usefixtures('as_root')
def test_write_image(runner: CliRunner, mocker: MockerFixture, drive: Drive,
                     manifest: Manifest) -> None:
    attach = mocker.patch('tatsh_rescue.main.attach_test_image')
    attach.return_value.__aenter__.return_value = drive
    write = mocker.patch('tatsh_rescue.main.write_drive', return_value=manifest)
    result = runner.invoke(main, ['write', '--image', '--apply'])
    assert result.exit_code == 0
    assert write.call_args.kwargs == {'image': True}


@pytest.mark.usefixtures('as_root')
def test_sync(runner: CliRunner, mocker: MockerFixture, drive: Drive, tmp_path: Path) -> None:
    mocker.patch('tatsh_rescue.main.find_drive', return_value=drive)
    sync = mocker.patch('tatsh_rescue.main.sync_vault')
    result = runner.invoke(main, [
        'sync-vault', '--shared-dir',
        str(tmp_path), '--host-files-dir',
        str(tmp_path / 'files'), '--wallet-user', 'user'
    ])
    assert result.exit_code == 0
    settings = sync.call_args.args[0]
    assert settings.sync_vault.wallet_user == 'user'
    assert settings.sync_vault.shared_dir == tmp_path
    assert settings.sync_vault.host_files_dir == tmp_path / 'files'
    assert sync.call_args.kwargs == {'apply': False}


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize('apply', [False, True])
def test_sync_image(runner: CliRunner, mocker: MockerFixture, drive: Drive, *, apply: bool) -> None:
    attach = mocker.patch('tatsh_rescue.main.attach_test_image')
    attach.return_value.__aenter__.return_value = drive
    find = mocker.patch('tatsh_rescue.main.find_drive')
    sync = mocker.patch('tatsh_rescue.main.sync_vault')
    result = runner.invoke(main, ['sync-vault', '--image', *(['--apply'] if apply else [])])
    assert result.exit_code == 0
    assert sync.call_args.args[1] is drive
    assert sync.call_args.kwargs == {'apply': apply}
    assert attach.call_args.kwargs == {'read_only': not apply}
    find.assert_not_called()


def test_known_hosts(runner: CliRunner, mocker: MockerFixture, tmp_path: Path) -> None:
    source = tmp_path / 'known_hosts'
    source.write_text('', encoding='utf-8')
    mocker.patch('tatsh_rescue.main.write_known_hosts', return_value=3)
    result = runner.invoke(main, ['known-hosts', '--source', str(source)])
    assert result.exit_code == 0
    assert result.output.startswith('Wrote 3 keys to ')


@pytest.mark.parametrize(('apply', 'message'),
                         [(False, 'Rehearsal of SERIAL1 finished. Run with --apply.\n'),
                          (True, 'Updated SERIAL1.\n')])
def test_update(runner: CliRunner, mocker: MockerFixture, message: str, *, apply: bool) -> None:
    update = mocker.patch('tatsh_rescue.main.update', return_value='SERIAL1')
    result = runner.invoke(
        main, ['update', '--fresh', '--sync-vault', '/dev/sdb', *(['--apply'] if apply else [])])
    assert result.exit_code == 0
    assert result.output == message
    assert update.call_args.args[1] == '/dev/sdb'
    assert update.call_args.kwargs == {
        'apply': apply,
        'debug': False,
        'fresh': True,
        'image': False,
        'skip_build': False,
        'sync': True
    }


def test_update_debug_after_command(runner: CliRunner, mocker: MockerFixture) -> None:
    update = mocker.patch('tatsh_rescue.main.update', return_value='SERIAL1')
    assert runner.invoke(main, ['update', '--image', '-d']).exit_code == 0
    assert update.call_args.kwargs['debug'] is True


@pytest.mark.parametrize('command', ['sync-vault', 'update', 'write'])
def test_image_and_drive(runner: CliRunner, mocker: MockerFixture, command: str) -> None:
    update = mocker.patch('tatsh_rescue.main.update')
    result = runner.invoke(main, [command, '--image', '/dev/sdb'])
    assert result.exit_code == 2
    assert 'Give DRIVE or --image, not both.' in result.output
    update.assert_not_called()


@pytest.mark.parametrize(('failed', 'code'), [((), 0), (('dns',), 1)])
def test_vm_test(runner: CliRunner, mocker: MockerFixture, drive: Drive, failed: tuple[str, ...],
                 code: int) -> None:
    mocker.patch('tatsh_rescue.main.find_drive', return_value=drive)
    boot = mocker.patch('tatsh_rescue.main.boot_and_test',
                        return_value=SelfTestResult(failed=failed,
                                                    passed=('a',),
                                                    status=len(failed)))
    result = runner.invoke(main, ['vm', 'test', '--memory', '2048', 'SERIAL1'])
    assert result.exit_code == code
    assert result.output.endswith(f'1 passed, {len(failed)} failed.\n')
    assert ('FAIL dns' in result.output) is bool(failed)
    assert boot.call_args.args[0].vm.memory == 2048
    assert boot.call_args.args[1] is drive


def test_vm_test_image(runner: CliRunner, mocker: MockerFixture) -> None:
    boot = mocker.patch('tatsh_rescue.main.boot_and_test',
                        return_value=SelfTestResult(failed=(), passed=(), status=0))
    assert runner.invoke(main, ['vm', 'test']).exit_code == 0
    assert boot.call_args.args[1] is None


@pytest.mark.parametrize(('args', 'hidden'), [(['vm', 'test'], True),
                                              (['vm', 'test', '--no-hidden'], False),
                                              (['-d', 'vm', 'test'], False),
                                              (['-d', 'vm', 'test', '--hidden'], True),
                                              (['vm', '-d', 'test'], False),
                                              (['vm', 'test', '--debug'], False)])
def test_vm_test_hidden(runner: CliRunner, mocker: MockerFixture, args: list[str], *,
                        hidden: bool) -> None:
    boot = mocker.patch('tatsh_rescue.main.boot_and_test',
                        return_value=SelfTestResult(failed=(), passed=(), status=0))
    assert runner.invoke(main, args).exit_code == 0
    assert boot.call_args.args[0].vm.hidden is hidden


def test_manifest(runner: CliRunner, mocker: MockerFixture, manifest: Manifest) -> None:
    mocker.patch('tatsh_rescue.main.read_manifest', return_value=manifest)
    result = runner.invoke(main, ['manifest'])
    assert json.loads(result.output)['kernel'] == manifest.kernel


@pytest.mark.usefixtures('as_root')
def test_secureboot_keys(runner: CliRunner, mocker: MockerFixture, tmp_path: Path) -> None:
    generate = mocker.patch(
        'tatsh_rescue.main.generate_keys',
        return_value=[KeyCheck(fingerprint='AA:BB', path=tmp_path / 'PK.crt', subject='CN=pk')])
    result = runner.invoke(main, ['secureboot', 'keys', str(tmp_path)])
    assert result.exit_code == 0
    assert result.output.startswith(f'{tmp_path / "PK.crt"}: CN=pk (AA:BB)\n')
    assert generate.call_args.args[1] == tmp_path
    assert generate.call_args.kwargs == {'apply': False}
    assert result.output.endswith('Run with --apply to create the keys.\n')
    result = runner.invoke(main, ['secureboot', 'keys', '--apply'])
    assert result.exit_code == 0
    assert 'Rehearsal' not in result.output
    assert generate.call_args.args[1] == generate.call_args.args[0].sync_vault.shared_dir


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize(('phase', 'text'), [('done', 'Done.'),
                                             ('dumped', 'Saved the current keys'),
                                             ('rehearsed', 'Rehearsal')])
def test_secureboot_reset(runner: CliRunner, mocker: MockerFixture, tmp_path: Path, phase: str,
                          text: str) -> None:
    reset = mocker.patch('tatsh_rescue.main.reset', return_value=phase)
    result = runner.invoke(main,
                           ['secureboot', 'reset', '--apply', '--host', 'name',
                            str(tmp_path)])
    assert result.exit_code == 0
    assert text in result.output
    assert reset.call_args.kwargs == {'apply': True, 'host': 'name'}


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize(('phase', 'after', 'text'), [
    ('present', None, 'already includes the certificate'),
    ('rehearsed', None, 'Rehearsal finished. Run with --apply to write.'),
    ('done', 3000, 'KEK grew from 2000 to 3000 bytes. PCR 7 changed.'),
])
def test_secureboot_append_kek(runner: CliRunner, mocker: MockerFixture, tmp_path: Path,
                               phase: AppendPhase, after: int | None, text: str) -> None:
    append = mocker.patch('tatsh_rescue.main.append_kek',
                          return_value=KEKAppend(after=after, before=2000, phase=phase))
    result = runner.invoke(
        main, ['secureboot', 'append-kek', '--certificate', 'name',
               str(tmp_path / 'PK.key')])
    assert result.exit_code == 0
    assert text in result.output
    assert append.call_args.args[1:] == (tmp_path / 'PK.key', 'name')
    assert append.call_args.kwargs == {'apply': False}


@pytest.mark.parametrize(('built', 'text'), [(True, 'Built /b/tatsh-rescue.\n'),
                                             (False, '/b/tatsh-rescue is current.\n')])
def test_bundle(runner: CliRunner, mocker: MockerFixture, *, built: bool, text: str) -> None:
    build_bundle = mocker.patch('tatsh_rescue.main.build_bundle',
                                return_value=(Path('/b/tatsh-rescue'), built))
    result = runner.invoke(main, ['bundle', '--force'])
    assert result.exit_code == 0
    assert result.output == text
    assert build_bundle.call_args.kwargs == {'force': True}


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize(('key', 'apply'), [
    (RescueKey(fingerprint=None, public_key=None, steps=('Create a key.',)), False),
    (RescueKey(fingerprint='256 SHA256:abc', public_key='ssh-ed25519 AAAA', steps=()), True),
])
def test_ssh_key(runner: CliRunner, mocker: MockerFixture, tmp_path: Path, key: RescueKey, *,
                 apply: bool) -> None:
    create = mocker.patch('tatsh_rescue.main.create_key', return_value=key)
    result = runner.invoke(main, ['ssh-key', str(tmp_path), *(['--apply'] if apply else [])])
    assert result.exit_code == 0
    assert create.call_args.args[1] == tmp_path
    assert create.call_args.kwargs == {'apply': apply}
    if apply:
        assert result.output == ('ssh-ed25519 AAAA\n256 SHA256:abc\n'
                                 'Add the public key to ~/.ssh/authorized_keys on each machine.\n')
    else:
        assert result.output == ('[dry-run] Create a key.\n'
                                 'Rehearsal finished. Run with --apply to write.\n')


@pytest.mark.usefixtures('as_root')
def test_secureboot_find_keys(runner: CliRunner, mocker: MockerFixture) -> None:
    enrolled = [('1234', 'PK: CN = pk'), ('1234', 'KEK: CN = pk')]
    mocker.patch('tatsh_rescue.main.enrolled_fingerprints', return_value=enrolled)
    find = mocker.patch('tatsh_rescue.main.find_private_keys',
                        return_value=[
                            PrivateKeyMatch(enrolled=(), fingerprint=None, path=Path('/a')),
                            PrivateKeyMatch(enrolled=('PK: CN = pk', 'KEK: CN = pk'),
                                            fingerprint='1234',
                                            path=Path('/b')),
                            PrivateKeyMatch(enrolled=(), fingerprint='5678', path=Path('/c'))
                        ])
    result = runner.invoke(main, ['secureboot', 'find-keys'])
    assert result.exit_code == 0
    assert [line for line in result.output.splitlines() if 'Search for' not in line] == [
        'These are the enrolled certificates:', '1234  PK: CN = pk', '1234  KEK: CN = pk',
        '3 PEM private key files.',
        ('ENCRYPTED OR UNREADABLE  /a  (try `openssl pkey -in FILE -pubout -outform DER | '
         'sha256sum`)'), 'MATCH  1234  /b  <- PK: CN = pk; KEK: CN = pk', '       5678  /c',
        '1 files match an enrolled key. PK and KEK matter. db is the signing key of the UKI.'
    ]
    assert find.call_args.args == ((Path('/'),), enrolled)


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize('ssh_key', [True, False])
def test_rescue_load(runner: CliRunner, mocker: MockerFixture, *, ssh_key: bool) -> None:
    mocker.patch('tatsh_rescue.main.load_vault',
                 return_value=LoadResult(known_hosts=('alpha',) if ssh_key else (),
                                         skipped_profiles=('open',),
                                         ssh_keys=('id_rsa', 'id_ed25519') if ssh_key else (),
                                         wifi_profiles=2))
    result = runner.invoke(main, ['rescue', 'load'])
    assert result.exit_code == 0
    assert 'Loaded 2 Wi-Fi profiles.' in result.output
    assert 'Skipped Wi-Fi profile open' in result.output
    assert ('Loaded known hosts for alpha.' in result.output) is ssh_key
    assert ('Loaded SSH keys: id_rsa, id_ed25519.' in result.output) is ssh_key
    assert ('none of the configured SSH keys' in result.output) is not ssh_key


@pytest.mark.usefixtures('not_root')
def test_rescue_commands_need_root(runner: CliRunner) -> None:
    for args in (['rescue', 'load'], ['rescue', 'vault', 'open'], ['rescue', 'vault', 'close']):
        result = runner.invoke(main, args)
        assert result.exit_code == 1
        assert result.output == 'Error: This command must run as root.\n'


@pytest.mark.usefixtures('as_root')
def test_rescue_vault(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.open_vault', return_value=Path('/vault'))
    close = mocker.patch('tatsh_rescue.main.close_vault')
    assert runner.invoke(main, ['rescue', 'vault', 'open']).output == '/vault\n'
    assert runner.invoke(main, ['rescue', 'vault', 'close']).exit_code == 0
    close.assert_called_once()


@pytest.mark.usefixtures('as_root')
@pytest.mark.parametrize(('answer', 'accepted', 'running'), [('y\n', True, False),
                                                             ('yes\n', True, True),
                                                             ('\n', False, False),
                                                             ('n\n', False, True)])
def test_rescue_login(runner: CliRunner, mocker: MockerFixture, answer: str, *, accepted: bool,
                      running: bool) -> None:
    mocker.patch('tatsh_rescue.main.start_login', return_value=True)
    mocker.patch('tatsh_rescue.main.sshd_running', return_value=running)
    mocker.patch('tatsh_rescue.main.host_key_fingerprints', return_value=['256 SHA256:x (ED25519)'])
    offer = mocker.patch('tatsh_rescue.main.offer_login', return_value='eval code\n')
    result = runner.invoke(main, ['rescue', 'login'], input=answer)
    assert result.exit_code == 0
    assert f'The SSH server is {"on" if running else "off"}.' in result.output
    assert '  256 SHA256:x (ED25519)\n' in result.output
    assert ('systemctl start sshd' in result.output) is not running
    assert ('Skipped.' in result.output) is not accepted
    assert result.output.endswith('eval code\n')
    assert offer.call_args.kwargs == {'accept': accepted}


@pytest.mark.usefixtures('not_root')
def test_rescue_login_not_root(runner: CliRunner, mocker: MockerFixture) -> None:
    start = mocker.patch('tatsh_rescue.main.start_login')
    offer = mocker.patch('tatsh_rescue.main.offer_login')
    result = runner.invoke(main, ['rescue', 'login'])
    assert not result.output
    start.assert_not_called()
    offer.assert_not_called()


@pytest.mark.usefixtures('as_root')
def test_rescue_login_once(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.start_login', return_value=False)
    offer = mocker.patch('tatsh_rescue.main.offer_login')
    result = runner.invoke(main, ['rescue', 'login'])
    assert not result.output
    offer.assert_not_called()


@pytest.mark.parametrize('short', [True, False])
def test_rescue_dig(runner: CliRunner, mocker: MockerFixture, *, short: bool) -> None:
    resolved = 'example.com: 192.0.2.1  -- link: eth0\n'
    run = mocker.patch('tatsh_rescue.main.completed',
                       return_value=Completed(returncode=0, stderr='', stdout=resolved))
    args = ['rescue', 'dig', '+dnssec', 'example.com', *(['+short'] if short else [])]
    result = runner.invoke(main, args)
    assert result.exit_code == 0
    assert 'dig: +dnssec is ignored' in result.output
    assert "dig: This is a stand-in, not BIND's dig." in result.output
    assert result.output.endswith('192.0.2.1\n' if short else resolved)
    assert run.call_args.args[:2] == ('resolvectl', 'query')
    assert ('--legend=no' in run.call_args.args) is short


def test_rescue_dig_continues_after_failure(runner: CliRunner, mocker: MockerFixture) -> None:
    run = mocker.patch('tatsh_rescue.main.completed',
                       side_effect=[
                           Completed(returncode=1,
                                     stderr='a: resolve call failed: no such host\n',
                                     stdout=''),
                           Completed(returncode=0, stderr='', stdout='b: 192.0.2.2\n'),
                           Completed(returncode=3, stderr='', stdout='')
                       ])
    result = runner.invoke(main, ['rescue', 'dig', '-q', 'a', '-q', 'b', '-q', 'c'])
    assert result.exit_code == 9
    assert run.call_count == 3
    assert 'resolve call failed' in result.output
    assert 'b: 192.0.2.2\n' in result.output


def test_rescue_dig_status(runner: CliRunner, mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.main.completed',
                 return_value=Completed(returncode=3, stderr='', stdout=''))
    assert runner.invoke(main, ['rescue', 'dig', 'example.com']).exit_code == 3


def test_rescue_dig_dry_run(runner: CliRunner, mocker: MockerFixture,
                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('DIG_STANDIN_DRYRUN', '1')
    run = mocker.patch('tatsh_rescue.main.completed')
    result = runner.invoke(main, ['rescue', 'dig', 'example.com'])
    assert result.exit_code == 0
    assert result.output.endswith('resolvectl query -t A example.com\n')
    run.assert_not_called()


def test_rescue_dig_unsupported(runner: CliRunner) -> None:
    result = runner.invoke(main, ['rescue', 'dig', '@192.0.2.53', 'example.com'])
    assert result.exit_code == 2
    assert 'dig: @192.0.2.53 is not supported' in result.output
    assert 'Run `resolvectl query [-t TYPE] NAME` directly' in result.output


@pytest.mark.parametrize(('passed', 'code'), [(True, 0), (False, 1)])
def test_rescue_selftest(runner: CliRunner, mocker: MockerFixture, code: int, *,
                         passed: bool) -> None:
    mocker.patch(
        'tatsh_rescue.main.selftest',
        return_value=[CheckResult(name='a', passed=True),
                      CheckResult(name='b', passed=passed)])
    result = runner.invoke(main, ['rescue', 'selftest'])
    assert result.exit_code == code
    assert result.output == f'PASS a\n{"PASS" if passed else "FAIL"} b\n'
