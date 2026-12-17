from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from tatsh_rescue.errors import CommandFailed
from tatsh_rescue.knownhosts import KnownHostsError, collect_known_hosts, write_known_hosts

if TYPE_CHECKING:
    from pathlib import Path

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings

KEYS = {
    'alpha-wifi': '# Host alpha-wifi found: line 3\nalpha-wifi ssh-ed25519 AAAAA\n',
    'beta': '# Host beta found: line 1\nbeta ssh-ed25519 AAAAB\n',
    'beta.example.com': 'beta.example.com ssh-ed25519 AAAAB\nshort line\n',
}


def _fake_lookup(*args: str, **kwargs: object) -> str:
    if (found := KEYS.get(args[2])) is None:
        msg = 'ssh-keygen'
        raise CommandFailed(msg, 1)
    return found


async def test_collect(mocker: MockerFixture, aliased: Settings, tmp_path: Path) -> None:
    mocker.patch('tatsh_rescue.knownhosts.output', side_effect=_fake_lookup)
    mocker.patch('tatsh_rescue.knownhosts.os.uname').return_value.nodename = 'this-host'
    ssh_dir = aliased.sync_vault.ssh_dir
    ssh_dir.mkdir()
    (ssh_dir / 'ssh_host_ed25519_key.pub').write_text('ssh-ed25519 AAAAT root@this-host\n')
    lines = await collect_known_hosts(aliased, tmp_path / 'known_hosts')
    assert lines == [
        'alpha ssh-ed25519 AAAAA',
        'beta ssh-ed25519 AAAAB',
        'this-host ssh-ed25519 AAAAT',
    ]


async def test_conflict(mocker: MockerFixture, aliased: Settings, tmp_path: Path) -> None:
    conflicting = {**KEYS, 'beta.example.com': 'beta.example.com ssh-ed25519 OTHER\n'}
    mocker.patch(
        'tatsh_rescue.knownhosts.output', side_effect=lambda *a, **_: conflicting.get(a[2]) or ''
    )
    mocker.patch('tatsh_rescue.knownhosts.os.uname').return_value.nodename = 'elsewhere'
    with pytest.raises(KnownHostsError, match='Two different ssh-ed25519 keys for beta'):
        await collect_known_hosts(aliased, tmp_path / 'known_hosts')


async def test_write(mocker: MockerFixture, settings: Settings, tmp_path: Path) -> None:
    mocker.patch('tatsh_rescue.knownhosts.collect_known_hosts', return_value=['a b c'])
    target = tmp_path / 'out' / 'known'
    settings = settings.model_copy(
        update={'known_hosts': settings.known_hosts.model_copy(update={'path': target})}
    )
    assert await write_known_hosts(settings, tmp_path / 'source') == 1
    assert target.read_text().endswith('a b c\n')
    assert target.stat().st_mode & 0o777 == 0o644
