from __future__ import annotations

from subprocess import CompletedProcess
from typing import TYPE_CHECKING
import json

from anyio import Path as AsyncPath
import pytest

from tatsh_rescue.privilege import run_as_root

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings


@pytest.mark.parametrize(('uid', 'prefix'), [(1000, ['sudo']), (0, [])])
async def test_run_as_root(
    mocker: MockerFixture, settings: Settings, uid: int, prefix: list[str]
) -> None:
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=uid)
    mocker.patch('tatsh_rescue.privilege.sys.executable', '/usr/bin/python3')
    seen: dict[str, object] = {}

    async def fake_run(command: Sequence[str], **kwargs: object) -> CompletedProcess[bytes]:
        settings_file = AsyncPath(command[command.index('--settings-json') + 1])
        seen['mode'] = (await settings_file.stat()).st_mode & 0o777
        seen['settings'] = json.loads(await settings_file.read_text(encoding='utf-8'))
        seen['command'] = list(command)
        return CompletedProcess(command, 3)

    mocker.patch('tatsh_rescue.privilege.anyio.run_process', side_effect=fake_run)
    assert await run_as_root(settings, ('write', 'S'), debug=True) == 3
    command = seen['command']
    assert isinstance(command, list)
    assert command[: len(prefix) + 4] == [
        *prefix,
        '/usr/bin/python3',
        '-B',
        '-m',
        'tatsh_rescue',
    ]
    assert command[-3:] == ['--debug', 'write', 'S']
    assert seen['mode'] == 0o600
    assert isinstance(seen['settings'], dict)
    assert seen['settings']['drives']['vault_mount'] == str(settings.drives.vault_mount)
