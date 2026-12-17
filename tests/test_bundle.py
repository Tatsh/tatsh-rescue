from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import json
import sys

import anyio
import pytest

from tatsh_rescue.bundle import BundleError, build_bundle, source_hash, vault_program

if TYPE_CHECKING:
    from unittest.mock import MagicMock

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings


def _uv(mocker: MockerFixture, *, runs: bool = True) -> MagicMock:
    def fake_run(*args: str, **kwargs: object) -> None:
        tool = args[args.index('--') + 1]
        if tool == 'pyinstaller':
            dist = Path(args[args.index('--distpath') + 1])
            dist.mkdir(parents=True)
            (dist / 'tatsh-rescue').write_bytes(b'dynamic')
        else:
            Path(args[-1]).write_bytes(Path(args[-2]).read_bytes() + b' static')

    mocker.patch('tatsh_rescue.bundle.check_tools')
    mocker.patch('tatsh_rescue.bundle.succeeds', return_value=runs)
    return mocker.patch('tatsh_rescue.bundle.run', side_effect=fake_run)


@pytest.mark.parametrize('static', [True, False])
async def test_build_bundle(mocker: MockerFixture, settings: Settings, *, static: bool) -> None:
    settings = settings.model_copy(
        update={'bundle': settings.bundle.model_copy(update={'static': static})})
    run = _uv(mocker)
    program, built = await build_bundle(settings)
    assert built
    assert program == settings.bundle.directory / 'tatsh-rescue'
    assert program.read_bytes() == (b'dynamic static' if static else b'dynamic')
    assert program.stat().st_mode & 0o777 == 0o755
    record = json.loads((settings.bundle.directory / 'bundle.json').read_text(encoding='utf-8'))
    assert record['source_sha256'] == source_hash()
    assert record['static'] is static
    first = run.call_args_list[0]
    assert first.args[:6] == ('uv', 'run', '--no-project', '--managed-python', '--python', '3.14')
    assert not first.kwargs['env']['VIRTUAL_ENV']
    requirements = Path(first.args[first.args.index('--with-requirements') + 1])
    assert len(run.call_args_list) == (2 if static else 1)
    assert await vault_program(settings) == program
    assert not await anyio.Path(requirements).exists()
    assert await build_bundle(settings) == (program, False)
    assert len(run.call_args_list) == (2 if static else 1)
    assert (await build_bundle(settings, force=True))[1]


async def test_build_bundle_does_not_run(mocker: MockerFixture, settings: Settings) -> None:
    _uv(mocker, runs=False)
    with pytest.raises(BundleError, match='does not run'):
        await build_bundle(settings)
    assert not (settings.bundle.directory / 'tatsh-rescue').exists()


async def test_frozen(mocker: MockerFixture, monkeypatch: pytest.MonkeyPatch,
                      settings: Settings) -> None:
    monkeypatch.setattr(sys, 'frozen', True, raising=False)
    monkeypatch.setenv('STATICX_PROG_PATH', '/media/vault/tatsh-rescue/tatsh-rescue')
    run = _uv(mocker)
    with pytest.raises(BundleError, match='cannot build itself'):
        await build_bundle(settings)
    run.assert_not_called()
    assert await vault_program(settings) == Path('/media/vault/tatsh-rescue/tatsh-rescue')


@pytest.mark.usefixtures('bundled')
async def test_vault_program_out_of_date(settings: Settings) -> None:
    record = settings.bundle.directory / 'bundle.json'
    data = json.loads(record.read_text(encoding='utf-8'))
    record.write_text(json.dumps({**data, 'source_sha256': '0' * 64}), encoding='utf-8')
    with pytest.raises(BundleError, match='missing or older'):
        await vault_program(settings)
    (settings.bundle.directory / 'tatsh-rescue').unlink()
    with pytest.raises(BundleError, match='missing or older'):
        await vault_program(settings)
