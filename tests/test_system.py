from __future__ import annotations

from subprocess import PIPE, CalledProcessError, CompletedProcess
from typing import TYPE_CHECKING
import io
import os
import sys

from rich.console import Console
import anyio
import pytest

from tatsh_rescue.errors import CommandFailed, CommandTimedOut, RescueError
from tatsh_rescue.progress import ProgressDisplay, reporting, step
from tatsh_rescue.system import (
    Completed,
    as_root,
    completed,
    is_root,
    output,
    private_umask,
    run,
    succeeds,
    time_limit,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings


@pytest.mark.parametrize(('uid', 'expected'), [(0, True), (1000, False)])
def test_is_root(mocker: MockerFixture, uid: int, *, expected: bool) -> None:
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=uid)
    assert is_root() is expected


def test_as_root(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=0)
    assert as_root(settings, 'mount') == ('mount',)
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=1000)
    assert as_root(settings, 'mount') == ('sudo', 'mount')


async def test_run_passes_options(mocker: MockerFixture) -> None:
    run_process = mocker.patch('tatsh_rescue.system.anyio.run_process',
                               return_value=CompletedProcess(('x',), 0, None))
    mocker.patch.dict('tatsh_rescue.system.os.environ', {'BASE': '1'}, clear=True)
    await run('x', env={'EXTRA': '2'}, stdin_data=b'data')
    kwargs = run_process.call_args.kwargs
    assert kwargs['env'] == {'BASE': '1', 'EXTRA': '2'}
    assert kwargs['input'] == b'data'
    assert kwargs['stdout'] is None


async def test_output(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.anyio.run_process',
                 return_value=CompletedProcess(('x',), 0, b'text\n'))
    assert await output('x') == 'text\n'


async def test_output_quiet(mocker: MockerFixture) -> None:
    run_process = mocker.patch('tatsh_rescue.system.anyio.run_process',
                               return_value=CompletedProcess(('x',), 0, b''))
    await output('x', quiet=True)
    assert run_process.call_args.kwargs['stderr'] == PIPE
    await output('x')
    assert run_process.call_args.kwargs['stderr'] is None


async def test_output_empty(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.anyio.run_process',
                 return_value=CompletedProcess(('x',), 0, None))
    assert not await output('x')


async def test_run_failed(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.anyio.run_process',
                 side_effect=CalledProcessError(3, ('x', 'y z')))
    with pytest.raises(CommandFailed, match=r"`x 'y z'` exited with status 3") as info:
        await run('x', 'y z')
    assert info.value.returncode == 3


async def test_run_not_installed(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.anyio.run_process', side_effect=FileNotFoundError)
    with pytest.raises(RescueError, match='`x` is not installed'):
        await run('x')


@pytest.mark.parametrize(('returncode', 'expected'), [(0, True), (1, False)])
async def test_succeeds(mocker: MockerFixture, returncode: int, *, expected: bool) -> None:
    mocker.patch('tatsh_rescue.system.anyio.run_process',
                 return_value=CompletedProcess(('x',), returncode))
    assert await succeeds('x') is expected


def test_private_umask(tmp_path: Path) -> None:
    before = os.umask(0o022)
    try:
        with private_umask():
            (tmp_path / 'f').touch()
        (tmp_path / 'g').touch()
        assert os.umask(0o022) == 0o022
    finally:
        os.umask(before)
    assert (tmp_path / 'f').stat().st_mode & 0o777 == 0o600
    assert (tmp_path / 'g').stat().st_mode & 0o777 == 0o644


async def test_completed() -> None:
    result = await completed('sh', '-c', 'echo out; echo err >&2; exit 3')
    assert result == Completed(returncode=3, stderr='err\n', stdout='out\n')


async def test_completed_not_installed(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.anyio.run_process', side_effect=FileNotFoundError)
    with pytest.raises(RescueError, match='`x` is not installed'):
        await completed('x')


async def test_succeeds_not_installed(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.system.anyio.run_process', side_effect=FileNotFoundError)
    assert await succeeds('x') is False


async def test_run_captures_output_while_displayed() -> None:
    display = ProgressDisplay(console=Console(file=io.StringIO()))
    script = 'import sys; sys.stdout.write("one\\rtwo\\n\\nthree")'
    with display, reporting(display), step('Run'):
        await run(sys.executable, '-c', script, env={'X': '1'})
        assert display.message == 'two'
    with display, reporting(display), step('Fail'), pytest.raises(CommandFailed) as info:
        await run(sys.executable, '-c', 'import sys; print("why"); sys.exit(4)')
    assert info.value.detail == 'why'
    assert str(info.value).endswith('status 4.\nwhy')


async def test_run_interactive_pauses(mocker: MockerFixture) -> None:
    display = ProgressDisplay(console=Console(file=io.StringIO()))
    during: list[bool] = []

    def fake_run(*args: object, **kwargs: object) -> CompletedProcess[bytes]:
        during.append(display.active)
        return CompletedProcess(('x',), 0, None)

    mocker.patch('tatsh_rescue.system.anyio.run_process', side_effect=fake_run)
    with display, reporting(display):
        await run('x', interactive=True)
        assert display.active
    assert during == [False]


async def test_time_limit() -> None:
    with (pytest.raises(CommandTimedOut, match=r'`slow` did not finish within 0\.01 seconds'),
          time_limit(0.01, 'slow')):
        await anyio.sleep(1)
