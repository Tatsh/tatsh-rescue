from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import json
import subprocess as sp
import sys

import anyio
import pytest

from tatsh_rescue.bundle import (
    BundleError,
    build_bundle,
    source_hash,
    strip_run_paths,
    vault_program,
)

if TYPE_CHECKING:
    from unittest.mock import MagicMock

    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings


def _uv(mocker: MockerFixture, *, runs: bool = True, specs: list[str] | None = None) -> MagicMock:
    def fake_run(*args: str, **kwargs: object) -> None:
        tool = args[args.index('--') + 1]
        if tool == 'pyinstaller':
            if specs is not None:
                specs.append(Path(args[-1]).read_text(encoding='utf-8'))
            dist = Path(args[args.index('--distpath') + 1])
            dist.mkdir(parents=True)
            (dist / 'tatsh-rescue').write_bytes(b'dynamic')
        else:
            Path(args[-1]).write_bytes(Path(args[-2]).read_bytes() + b' static')

    mocker.patch('tatsh_rescue.bundle.check_tools')
    mocker.patch('tatsh_rescue.bundle.succeeds', return_value=runs)
    return mocker.patch('tatsh_rescue.bundle.run', side_effect=fake_run)


@pytest.mark.parametrize(('static', 'managed'), [(True, False), (False, True)])
async def test_build_bundle(mocker: MockerFixture, settings: Settings, *, managed: bool,
                            static: bool) -> None:
    settings = settings.model_copy(update={
        'bundle': settings.bundle.model_copy(update={
            'managed_python': managed,
            'static': static
        })
    })
    specs: list[str] = []
    run = _uv(mocker, specs=specs)
    check = mocker.patch('tatsh_rescue.bundle.check_tools')
    program, built = await build_bundle(settings)
    check.assert_called_once_with(('uv', 'patchelf') if static else ('uv',))
    spec = Path(run.call_args_list[0].args[-1])
    assert spec.name == 'tatsh-rescue.spec'
    compile(specs[0], str(spec), 'exec')
    assert (f'a.binaries = strip_run_paths(a.binaries, {str(spec.parent / "libraries")!r}, '
            "'patchelf')\n" in specs[0]) is static
    assert "datas=collect_data_files('tatsh_rescue')" in specs[0]
    assert f'pathex=[{str(spec.parent / "src")!r}]' in specs[0]
    assert built
    assert program == settings.bundle.directory / 'tatsh-rescue'
    assert program.read_bytes() == (b'dynamic static' if static else b'dynamic')
    assert program.stat().st_mode & 0o777 == 0o755
    record = json.loads((settings.bundle.directory / 'bundle.json').read_text(encoding='utf-8'))
    assert record['source_sha256'] == source_hash()
    assert record['static'] is static
    assert record['managed_python'] is managed
    first = run.call_args_list[0]
    assert first.args[:6] == ('uv', 'run', '--no-project',
                              '--managed-python' if managed else '--no-managed-python', '--python',
                              'python3')
    assert not first.kwargs['env']['VIRTUAL_ENV']
    requirements = Path(first.args[first.args.index('--with-requirements') + 1])
    assert len(run.call_args_list) == (2 if static else 1)
    assert await vault_program(settings) == program
    assert not await anyio.Path(requirements).exists()
    assert await build_bundle(settings) == (program, False)
    assert len(run.call_args_list) == (2 if static else 1)
    assert (await build_bundle(settings, force=True))[1]


def test_strip_run_paths(mocker: MockerFixture, tmp_path: Path) -> None:
    library = tmp_path / 'libsqlite3.so.0'
    library.write_bytes(b'\x7fELF sqlite')

    def fake_run(args: tuple[str, ...], **kwargs: object) -> sp.CompletedProcess[str]:
        return sp.CompletedProcess(args,
                                   0,
                                   stdout='/usr/lib64\n' if args[-1] == str(library) else '\n')

    run = mocker.patch('tatsh_rescue.bundle.sp.run', side_effect=fake_run)
    copies = tmp_path / 'libraries'
    entries = strip_run_paths(
        (('libsqlite3.so.0', str(library), 'BINARY'),
         ('lib-dynload/_ssl.so', '/usr/lib/_ssl.so', 'EXTENSION'),
         ('tatsh_rescue/data/vault-README.md', '/src/vault-README.md', 'DATA')), str(copies),
        'patchelf')
    assert entries == [('libsqlite3.so.0', str(copies / 'libsqlite3.so.0'), 'BINARY'),
                       ('lib-dynload/_ssl.so', '/usr/lib/_ssl.so', 'EXTENSION'),
                       ('tatsh_rescue/data/vault-README.md', '/src/vault-README.md', 'DATA')]
    assert (copies / 'libsqlite3.so.0').read_bytes() == b'\x7fELF sqlite'
    assert [c.args[0] for c in run.call_args_list
            ] == [('patchelf', '--print-rpath', str(library)),
                  ('patchelf', '--remove-rpath', str(copies / 'libsqlite3.so.0')),
                  ('patchelf', '--print-rpath', '/usr/lib/_ssl.so')]
    assert all(c.kwargs['check'] for c in run.call_args_list)
    assert not (copies / 'lib-dynload').exists()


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
@pytest.mark.parametrize(('key', 'value'), [('managed_python', True), ('python', '3.13'),
                                            ('static', False)])
async def test_vault_program_settings_changed(settings: Settings, key: str, value: object) -> None:
    assert await vault_program(settings) == settings.bundle.directory / 'tatsh-rescue'
    changed = settings.model_copy(
        update={'bundle': settings.bundle.model_copy(update={key: value})})
    with pytest.raises(BundleError, match='missing or older'):
        await vault_program(changed)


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
