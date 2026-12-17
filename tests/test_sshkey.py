from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tatsh_rescue.sshkey import SSHKeyError, create_key, key_path

if TYPE_CHECKING:
    from unittest.mock import MagicMock

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings

PUBLIC = 'ssh-ed25519 AAAA tatsh-rescue rescue drive\n'


def _keygen(mocker: MockerFixture, *, passphrase: bool = True) -> MagicMock:
    def fake_run(*args: str, **kwargs: object) -> None:
        new = Path(args[args.index('-f') + 1])
        new.write_text('PRIVATE', encoding='utf-8')
        Path(f'{new}.pub').write_text(PUBLIC, encoding='utf-8')

    mocker.patch('tatsh_rescue.sshkey.check_tools')
    mocker.patch('tatsh_rescue.sshkey.output', return_value='256 SHA256:abc comment (ED25519)\n')
    mocker.patch('tatsh_rescue.sshkey.succeeds', return_value=not passphrase)
    return mocker.patch('tatsh_rescue.sshkey.run', side_effect=fake_run)


def _existing(settings: Settings, public: str | None = PUBLIC) -> Path:
    key = key_path(settings)
    key.parent.mkdir(parents=True)
    key.write_text('PRIVATE', encoding='utf-8')
    if public is not None:
        Path(f'{key}.pub').write_text(public, encoding='utf-8')
    return key


async def test_create_key_rehearsal(mocker: MockerFixture, settings: Settings) -> None:
    settings.sync_vault.shared_dir.mkdir()
    run = _keygen(mocker)
    key = await create_key(settings)
    assert key.public_key is None
    assert key.steps[0].startswith("Create an Ed25519 key with ssh-keygen -C 'tatsh-rescue rescue")
    assert str(key_path(settings)) in key.steps[1]
    assert not key_path(settings).exists()
    run.assert_not_called()


@pytest.mark.parametrize('sudo', [True, False])
async def test_create_key(mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch,
                          settings: Settings, *, sudo: bool) -> None:
    if sudo:
        monkeypatch.setenv('SUDO_UID', '1000')
        monkeypatch.setenv('SUDO_GID', '100')
    else:
        monkeypatch.delenv('SUDO_UID', raising=False)
    chown = mocker.patch('tatsh_rescue.sshkey.os.chown')
    settings.sync_vault.shared_dir.mkdir()
    run = _keygen(mocker)
    key = await create_key(settings, apply=True)
    private = key_path(settings)
    assert key.public_key == PUBLIC.strip()
    assert key.fingerprint == '256 SHA256:abc comment (ED25519)'
    assert key.steps == ()
    assert private.read_text(encoding='utf-8') == 'PRIVATE'
    assert private.stat().st_mode & 0o777 == 0o400
    assert private.parent.stat().st_mode & 0o777 == 0o700
    assert private.with_name(f'{private.name}.pub').stat().st_mode & 0o777 == 0o444
    copy = settings.ssh_key.public_copy
    assert copy is not None
    assert copy.read_text(encoding='utf-8') == PUBLIC
    assert copy.stat().st_mode & 0o777 == 0o644
    assert (chown.call_args.args == (copy, 1000, 100)) if sudo else not chown.called
    assert run.call_args.kwargs == {'interactive': True}


async def test_create_key_without_passphrase(mocker: MockerFixture, settings: Settings) -> None:
    settings.sync_vault.shared_dir.mkdir()
    _keygen(mocker, passphrase=False)
    with pytest.raises(SSHKeyError, match='no passphrase'):
        await create_key(settings, apply=True)
    assert not key_path(settings).exists()


@pytest.mark.parametrize('apply', [False, True])
async def test_create_key_existing(mocker: MockerFixture, settings: Settings, *,
                                   apply: bool) -> None:
    key = _existing(settings)
    run = _keygen(mocker)
    result = await create_key(settings, apply=apply)
    run.assert_not_called()
    assert result.public_key == PUBLIC.strip()
    copy = settings.ssh_key.public_copy
    assert copy is not None
    if apply:
        assert result.steps == ()
        assert copy.read_text(encoding='utf-8') == PUBLIC
        assert (await create_key(settings, apply=True)).steps == ()
    else:
        assert result.steps == (f'Write {key}.pub with mode 0444.', f'Write {copy} with mode 0644.')
        assert not copy.exists()
    assert key.read_text(encoding='utf-8') == 'PRIVATE'


async def test_create_key_without_public_copy(mocker: MockerFixture, settings: Settings) -> None:
    settings = settings.model_copy(
        update={'ssh_key': settings.ssh_key.model_copy(update={'public_copy': None})})
    _existing(settings)
    _keygen(mocker)
    assert (await create_key(settings, apply=True)).steps == ()


async def test_create_key_errors(mocker: MockerFixture, settings: Settings, tmp_path: Path) -> None:
    _keygen(mocker)
    with pytest.raises(SSHKeyError, match='is not a directory'):
        await create_key(settings, tmp_path / 'missing')
    _existing(settings, public=None)
    with pytest.raises(SSHKeyError, match=r'\.pub` is missing'):
        await create_key(settings)


async def test_create_key_not_loaded(mocker: MockerFixture, settings: Settings,
                                     caplog: pytest.LogCaptureFixture) -> None:
    settings = settings.model_copy(
        update={'ssh_key': settings.ssh_key.model_copy(update={'name': 'id_rescue'})})
    settings.sync_vault.shared_dir.mkdir()
    _keygen(mocker)
    await create_key(settings)
    assert 'id_rescue is not in image.ssh-keys' in caplog.text
