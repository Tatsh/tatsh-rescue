from __future__ import annotations

from subprocess import CompletedProcess
from typing import TYPE_CHECKING
import json

import anyio
import pytest

from tatsh_rescue.kwallet import (
    fill_profile,
    keyfile_escape,
    keyfile_value,
    parse_profile,
    wallet_psk,
    with_psk,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pytest_mock import MockerFixture

AGENT = ('[connection]\nid=home\nuuid=05e9\npermissions=user:someone;\n\n'
         '[wifi-security]\nkey-mgmt=wpa-psk\npsk-flags=1\n\n[ipv4]\nmethod=auto\n')


def test_keyfile_escape() -> None:
    assert keyfile_escape(' a\\b\tc\nd\re') == '\\sa\\\\b\\tc\\nd\\re'
    assert keyfile_escape('plain') == 'plain'


def test_parse_profile() -> None:
    profile = parse_profile(AGENT.splitlines(keepends=True), 'file')
    assert profile.name == 'home'
    assert profile.uuid == '05e9'
    assert profile.needs_wallet
    assert parse_profile(['[wifi-security]\n', 'psk=x\n'], 'file').name == 'file'
    assert not parse_profile(['[wifi-security]\n', 'psk=x\n'], 'file').needs_wallet
    assert keyfile_value(['no section=1\n'], 'connection', 'id') is None


def test_with_psk() -> None:
    lines = with_psk(AGENT.splitlines(keepends=True), 'secret')
    assert lines is not None
    text = ''.join(lines)
    assert 'psk-flags=0\npsk=secret\n' in text
    assert text.endswith('method=auto\n')
    assert with_psk(['[wifi-security]\n', 'key-mgmt=wpa-psk\n'], 'x') is None


@pytest.mark.parametrize(('returncode', 'stdout', 'expected'), [(0, json.dumps({
    'psk': 'secret'
}).encode(), 'secret'), (0, json.dumps({
    'psk': ''
}).encode(), None), (0, json.dumps(['psk']).encode(), None), (0, b'not json', None),
                                                                (4, b'', None)])
async def test_wallet_psk(mocker: MockerFixture, returncode: int, stdout: bytes,
                          expected: str | None) -> None:
    mocker.patch('tatsh_rescue.kwallet.pwd.getpwnam').return_value.pw_uid = 1000
    run_process = mocker.patch('tatsh_rescue.kwallet.anyio.run_process',
                               return_value=CompletedProcess(('x',), returncode, stdout, b''))
    assert await wallet_psk('someone', '05e9') == expected
    command = run_process.call_args.args[0]
    assert command[:4] == ('runuser', '-u', 'someone', '--')
    assert 'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus' in command
    assert '{05e9};802-11-wireless-security' in command


async def test_wallet_psk_timeout(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.kwallet.pwd.getpwnam').return_value.pw_uid = 1000

    async def slow(*args: object, **kwargs: object) -> None:
        await anyio.sleep(1)

    mocker.patch('tatsh_rescue.kwallet.anyio.run_process', side_effect=slow)
    assert await wallet_psk('someone', '05e9', limit=0.01) is None


async def test_fill_profile(mocker: MockerFixture, tmp_path: Path) -> None:
    profile = tmp_path / 'home.nmconnection'
    profile.write_text(AGENT)
    mocker.patch('tatsh_rescue.kwallet.wallet_psk', return_value='secret')
    status = await fill_profile('someone', profile)
    assert status == 'Wi-Fi profile home has the password from the KWallet of someone.'
    assert 'psk=secret' in profile.read_text()


@pytest.mark.parametrize('content', [AGENT, AGENT.replace('uuid=05e9\n', '')])
async def test_fill_profile_drops_unusable(mocker: MockerFixture, tmp_path: Path,
                                           content: str) -> None:
    profile = tmp_path / 'home.nmconnection'
    profile.write_text(content)
    mocker.patch('tatsh_rescue.kwallet.wallet_psk', return_value=None)
    status = await fill_profile('someone', profile)
    assert status is not None
    assert status.startswith('Wi-Fi profile home was not copied')
    assert not profile.exists()


async def test_fill_profile_unexpected_layout(mocker: MockerFixture, tmp_path: Path) -> None:
    profile = tmp_path / 'home.nmconnection'
    profile.write_text(AGENT)
    mocker.patch('tatsh_rescue.kwallet.wallet_psk', return_value='secret')
    mocker.patch('tatsh_rescue.kwallet.with_psk', return_value=None)
    status = await fill_profile('someone', profile)
    assert status == 'Wi-Fi profile home has an unexpected layout and is copied unchanged.'
    assert profile.read_text() == AGENT


async def test_fill_profile_not_needed(tmp_path: Path) -> None:
    profile = tmp_path / 'open.nmconnection'
    profile.write_text('[connection]\nid=open\n')
    assert await fill_profile('someone', profile) is None
    assert profile.exists()
