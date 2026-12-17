"""The single-file build of this program that runs on other Linux systems."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
import hashlib
import logging
import shutil
import subprocess as sp

from pydantic import BaseModel, ConfigDict
import anyio
import anyio.to_thread

from .build import check_tools, runtime_requirements
from .errors import RescueError
from .progress import step
from .system import is_frozen, run, self_command, succeeds

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .config import Settings

__all__ = ('PROGRAM_NAME', 'BundleError', 'BundleRecord', 'build_bundle', 'source_hash',
           'strip_run_paths', 'vault_program')

log = logging.getLogger(__name__)

PROGRAM_NAME = 'tatsh-rescue'
"""
File name of the single-file program.

:meta hide-value:
"""
_LAUNCHER = 'from tatsh_rescue.main import main\n\nmain()\n'
_RECORD = 'bundle.json'
_SPEC = """from PyInstaller.utils.hooks import collect_data_files

from {package}.bundle import strip_run_paths

a = Analysis([{launcher!r}], datas=collect_data_files({package!r}), pathex=[{source!r}])
{strip}pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], console=True, name={name!r}, upx=False)
"""
_STRIP = 'a.binaries = strip_run_paths(a.binaries, {directory!r}, {patchelf!r})\n'
_ELF_KINDS = frozenset({'BINARY', 'EXTENSION'})


class BundleError(RescueError):
    """Raised when the single-file program is missing, out of date, or cannot be built."""


class BundleRecord(BaseModel):
    """What a single-file program was built from."""

    model_config = ConfigDict(extra='forbid', frozen=True)
    built: str
    """UTC time of the build."""
    managed_python: bool = False
    """Whether the Python was managed by uv."""
    python: str
    """Python requested from uv."""
    source_sha256: str
    """:py:func:`source_hash` of the package that was built."""
    static: bool
    """Whether ``staticx`` linked the program statically."""


def source_hash() -> str:
    """
    Hash the source files of this package.

    Returns
    -------
    str
        SHA-256 over the relative path and content of every file except compiled Python files.
    """
    package = Path(__file__).parent
    digest = hashlib.sha256()
    for path in sorted(
            p for p in package.rglob('*') if p.is_file() and '__pycache__' not in p.parts):
        digest.update(str(path.relative_to(package)).encode() + b'\0')
        digest.update(path.read_bytes())
    return digest.hexdigest()


def strip_run_paths(binaries: Iterable[tuple[str, str, str]], directory: str,
                    patchelf: str) -> list[tuple[str, str, str]]:
    """
    Replace libraries that have a run path with copies that do not.

    ``staticx`` refuses libraries with ``DT_RPATH`` or ``DT_RUNPATH``. Some distributions set a run
    path on system libraries. The PyInstaller spec written by :py:func:`build_bundle` passes the
    collected libraries to :py:func:`strip_run_paths`.

    Parameters
    ----------
    binaries : Iterable[tuple[str, str, str]]
        PyInstaller table of contents entries (destination, source, and kind).
    directory : str
        Directory for the copies.
    patchelf : str
        The patchelf program.

    Returns
    -------
    list[tuple[str, str, str]]
        The entries, with copies in place of libraries that had a run path.
    """
    entries = []
    for destination, source, kind in binaries:
        if kind in _ELF_KINDS and sp.run(
            (patchelf, '--print-rpath', source), capture_output=True, check=True,
                text=True).stdout.strip():
            copy = Path(directory) / destination
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, copy)
            sp.run((patchelf, '--remove-rpath', str(copy)), check=True)
            log.info('Removed the run path of `%s`.', source)
            entries.append((destination, str(copy), kind))
        else:
            entries.append((destination, source, kind))
    return entries


async def _read_record(settings: Settings) -> BundleRecord | None:
    record = anyio.Path(settings.bundle.directory / _RECORD)
    if not await record.is_file() or not await anyio.Path(settings.bundle.directory / PROGRAM_NAME
                                                          ).is_file():
        return None
    return BundleRecord.model_validate_json(await record.read_text(encoding='utf-8'))


def _current(settings: Settings, record: BundleRecord | None, digest: str) -> bool:
    bundle = settings.bundle
    return (record is not None and record.source_sha256 == digest
            and record.managed_python == bundle.managed_python and record.python == bundle.python
            and record.static == bundle.static)


async def build_bundle(settings: Settings, *, force: bool = False) -> tuple[Path, bool]:
    """
    Build this program into one file with PyInstaller (and ``staticx``) through uv.

    The program is built with the Python of :py:attr:`~tatsh_rescue.config.BundleSettings.python`,
    a system Python unless :py:attr:`~tatsh_rescue.config.BundleSettings.managed_python` is set.
    Before ``staticx`` runs, libraries with a run path are replaced with copies from
    :py:func:`strip_run_paths`. A program built from the same source and settings is retained
    unless ``force`` is set. Must not run as the single-file program.

    Parameters
    ----------
    settings : Settings
        Settings with the bundle directory and build options.
    force : bool
        Build even when the program is current.

    Returns
    -------
    tuple[Path, bool]
        The program, and whether it was built.

    Raises
    ------
    BundleError
        If this is the single-file program or the new program does not run.
    """
    if is_frozen():
        msg = 'The single-file program cannot build itself. Run `bundle` from an installed copy.'
        raise BundleError(msg)
    bundle = settings.bundle
    program = bundle.directory / PROGRAM_NAME
    digest = await anyio.to_thread.run_sync(source_hash)
    if not force and _current(settings, await _read_record(settings), digest):
        log.info('`%s` is current.', program)
        return program, False
    check_tools((bundle.uv, bundle.patchelf) if bundle.static else (bundle.uv,))
    async with anyio.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        built = await _build(settings, tmp)
        with step('Check the program'):
            if not await succeeds(str(built), '--help'):
                msg = f'`{built}` does not run.'
                raise BundleError(msg)
        await anyio.Path(bundle.directory).mkdir(parents=True, exist_ok=True)
        await anyio.to_thread.run_sync(shutil.copyfile, built, program)
    await anyio.Path(program).chmod(0o755)
    record = BundleRecord(built=datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ'),
                          managed_python=bundle.managed_python,
                          python=bundle.python,
                          source_sha256=digest,
                          static=bundle.static)
    await anyio.Path(bundle.directory / _RECORD).write_text(record.model_dump_json(indent=2) + '\n',
                                                            encoding='utf-8')
    log.info('Wrote `%s`.', program)
    return program, True


async def _build(settings: Settings, tmp: Path) -> Path:
    bundle = settings.bundle
    source = Path(__file__).parent
    await anyio.to_thread.run_sync(lambda: shutil.copytree(
        source, tmp / 'src' / source.name, ignore=shutil.ignore_patterns('__pycache__')))
    requirements = tmp / 'requirements.txt'
    await anyio.Path(requirements).write_text(''.join(
        f'{r}\n' for r in (*runtime_requirements(), *bundle.requirements)),
                                              encoding='utf-8')
    await anyio.Path(tmp / 'launcher.py').write_text(_LAUNCHER, encoding='utf-8')
    spec = tmp / f'{PROGRAM_NAME}.spec'
    await anyio.Path(spec).write_text(_SPEC.format(
        launcher=str(tmp / 'launcher.py'),
        name=PROGRAM_NAME,
        package=source.name,
        source=str(tmp / 'src'),
        strip=_STRIP.format(directory=str(tmp / 'libraries'), patchelf=bundle.patchelf)
        if bundle.static else ''),
                                      encoding='utf-8')
    uv_run = (bundle.uv, 'run', '--no-project',
              '--managed-python' if bundle.managed_python else '--no-managed-python', '--python',
              bundle.python, '--with-requirements', str(requirements), '--')
    # uv prefers an active virtual environment to the requested Python.
    env = {'PYTHONPATH': str(tmp / 'src'), 'VIRTUAL_ENV': ''}
    dist = tmp / 'dist'
    with step('Build the single-file program with PyInstaller'):
        await run(*uv_run,
                  'pyinstaller',
                  '--noconfirm',
                  '--log-level',
                  'WARN',
                  '--distpath',
                  str(dist),
                  '--workpath',
                  str(tmp / 'work'),
                  str(spec),
                  env=env)
    if not bundle.static:
        return dist / PROGRAM_NAME
    with step('Link the program statically with staticx'):
        await run(*uv_run, 'staticx', str(dist / PROGRAM_NAME), str(tmp / PROGRAM_NAME), env=env)
    return tmp / PROGRAM_NAME


async def vault_program(settings: Settings) -> Path:
    """
    Get the single-file program to copy into the vault.

    The running program when it is the single-file program, otherwise the one from
    :py:func:`build_bundle` if it was built from this source.

    Parameters
    ----------
    settings : Settings
        Settings with the bundle directory.

    Returns
    -------
    Path
        The program.

    Raises
    ------
    BundleError
        If the program is missing or was built from other source.
    """
    if is_frozen():
        return Path(self_command()[0])
    digest = await anyio.to_thread.run_sync(source_hash)
    if not _current(settings, await _read_record(settings), digest):
        msg = (f'`{settings.bundle.directory / PROGRAM_NAME}` is missing or older than this '
               'program. Run `tatsh-rescue bundle` first.')
        raise BundleError(msg)
    return settings.bundle.directory / PROGRAM_NAME
