"""Running system commands."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager, nullcontext
from subprocess import PIPE, STDOUT, CalledProcessError
from typing import TYPE_CHECKING, NamedTuple
import logging
import os
import re
import shlex
import sys

import anyio

from .errors import CommandFailed, CommandTimedOut, RescueError
from .progress import paused, reporter, status

if TYPE_CHECKING:
    from collections.abc import Generator, Mapping

    from .config import Settings

__all__ = ('OUTPUT_TAIL_LINES', 'Completed', 'as_root', 'completed', 'is_frozen', 'is_root',
           'output', 'private_umask', 'run', 'self_command', 'succeeds', 'time_limit')

log = logging.getLogger(__name__)

OUTPUT_TAIL_LINES = 20
"""
Lines of captured output included in the error of a failed command.

:meta hide-value:
"""
_LINE_END = re.compile(rb'[\r\n]')


def is_root() -> bool:
    """
    Report whether the process runs as root.

    Returns
    -------
    bool
        Whether the effective user ID is 0.
    """
    return os.geteuid() == 0


def is_frozen() -> bool:
    """
    Report whether this program runs as the single-file build from ``tatsh-rescue bundle``.

    Returns
    -------
    bool
        Whether PyInstaller built the running program.
    """
    return bool(getattr(sys, 'frozen', False))


def self_command() -> tuple[str, ...]:
    """
    Get the command that runs this program again.

    Returns
    -------
    tuple[str, ...]
        The single-file program (the outer ``staticx`` file when there is one), or the Python
        interpreter with ``-B -m tatsh_rescue``.
    """
    if is_frozen():
        return (os.environ.get('STATICX_PROG_PATH', sys.executable),)
    return (sys.executable, '-B', '-m', 'tatsh_rescue')


def as_root(settings: Settings, *args: str) -> tuple[str, ...]:
    """
    Prefix a command with the configured ``sudo`` command unless already running as root.

    Parameters
    ----------
    settings : Settings
        Settings with the ``sudo`` prefix.
    *args : str
        The command.

    Returns
    -------
    tuple[str, ...]
        The command to run.
    """
    return args if is_root() else (*settings.sudo, *args)


@contextmanager
def private_umask() -> Generator[None]:
    """
    Create files and directories readable only by their owner (umask 077) in the block.

    Yields
    ------
    None
        While the umask is in effect.
    """
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


@contextmanager
def time_limit(seconds: float, what: str) -> Generator[None]:
    """
    Stop the commands in the block when they take too long.

    Parameters
    ----------
    seconds : float
        Time limit.
    what : str
        Description for the error, such as a command line.

    Yields
    ------
    None
        While the block runs.

    Raises
    ------
    CommandTimedOut
        When the limit passes.
    """
    try:
        with anyio.fail_after(seconds):
            yield
    except TimeoutError as e:
        raise CommandTimedOut(what, seconds) from e


def _environment(env: Mapping[str, str] | None) -> dict[str, str] | None:
    return None if env is None else {**os.environ, **env}


async def _captured(args: tuple[str, ...], command: str, env: Mapping[str, str] | None) -> None:
    tail: deque[str] = deque(maxlen=OUTPUT_TAIL_LINES)
    async with await anyio.open_process(args,
                                        env=_environment(env),
                                        stderr=STDOUT,
                                        stdin=None,
                                        stdout=PIPE) as proc:
        if proc.stdout is None:  # pragma: no cover
            msg = 'No output pipe.'
            raise RescueError(msg)
        pending = b''
        async for chunk in proc.stdout:
            *lines, pending = _LINE_END.split(pending + chunk)
            for line in (x.decode(errors='replace').rstrip() for x in lines):
                if line:
                    tail.append(line)
                    status(line)
        if pending.strip():
            tail.append(pending.decode(errors='replace').rstrip())
        await proc.wait()
    if proc.returncode:
        raise CommandFailed(command, proc.returncode, detail='\n'.join(tail))


async def _run(args: tuple[str, ...],
               *,
               capture: bool,
               env: Mapping[str, str] | None,
               interactive: bool = False,
               quiet: bool = False,
               stdin_data: bytes | None) -> bytes:
    command = shlex.join(args)
    log.debug('Running `%s`.', command)
    try:
        if not capture and not interactive and stdin_data is None and reporter().active:
            await _captured(args, command, env)
            return b''
        with paused() if interactive else nullcontext():
            proc = await anyio.run_process(args,
                                           check=True,
                                           env=_environment(env),
                                           input=stdin_data,
                                           stderr=PIPE if quiet else None,
                                           stdin=None if stdin_data is None else PIPE,
                                           stdout=PIPE if capture else None)
    except CalledProcessError as e:
        raise CommandFailed(command, e.returncode, (e.stdout
                                                    or b'').decode(errors='replace')) from e
    except FileNotFoundError as e:
        msg = f'`{args[0]}` is not installed.'
        raise RescueError(msg) from e
    return proc.stdout or b''


async def run(*args: str,
              env: Mapping[str, str] | None = None,
              interactive: bool = False,
              stdin_data: bytes | None = None) -> None:
    """
    Run a command whose output belongs on the terminal.

    While a progress display is drawn, the output of a non-interactive command is shown as the
    status instead, and its last lines are included in the error when it fails. A non-zero exit
    status raises :py:class:`~tatsh_rescue.errors.CommandFailed`, and a missing program raises
    :py:class:`~tatsh_rescue.errors.RescueError`. Use :py:func:`time_limit` to limit the time.

    Parameters
    ----------
    *args : str
        The command.
    env : Mapping[str, str] | None
        Variables added to the environment.
    interactive : bool
        The command may prompt (for a passphrase or a ``sudo`` password). The progress display is
        paused while it runs.
    stdin_data : bytes | None
        Data for standard input. When :py:data:`None`, standard input is the terminal.

    Raises
    ------
    CommandFailed
        If the command exits with a non-zero status.
    RescueError
        If the program is not installed.
    """  # ruff: ignore[docstring-extraneous-exception]
    await _run(args, capture=False, env=env, interactive=interactive, stdin_data=stdin_data)


async def output(*args: str, env: Mapping[str, str] | None = None, quiet: bool = False) -> str:
    """
    Run a command and return its standard output.

    Failures raise the same exceptions as :py:func:`run`.

    Parameters
    ----------
    *args : str
        The command.
    env : Mapping[str, str] | None
        Variables added to the environment.
    quiet : bool
        Discard standard error (for probes whose failure is an expected result).

    Returns
    -------
    str
        Standard output decoded as UTF-8.

    Raises
    ------
    CommandFailed
        If the command exits with a non-zero status.
    RescueError
        If the program is not installed.
    """  # ruff: ignore[docstring-extraneous-exception]
    return (await _run(args, capture=True, env=env, quiet=quiet, stdin_data=None)).decode()


class Completed(NamedTuple):
    """A finished command whose exit status the caller handles."""

    returncode: int
    """Exit status."""
    stderr: str
    """Standard error decoded as UTF-8."""
    stdout: str
    """Standard output decoded as UTF-8."""


async def completed(*args: str) -> Completed:
    """
    Run a command and return its exit status and output without raising for a non-zero status.

    Parameters
    ----------
    *args : str
        The command.

    Returns
    -------
    Completed
        The exit status and output.

    Raises
    ------
    RescueError
        If the program is not installed.
    """
    log.debug('Running `%s`.', shlex.join(args))
    try:
        proc = await anyio.run_process(args, check=False)
    except FileNotFoundError as e:
        msg = f'`{args[0]}` is not installed.'
        raise RescueError(msg) from e
    return Completed(returncode=proc.returncode,
                     stderr=proc.stderr.decode(errors='replace'),
                     stdout=proc.stdout.decode(errors='replace'))


async def succeeds(*args: str) -> bool:
    """
    Run a probing command whose exit status is the result.

    Parameters
    ----------
    *args : str
        The command.

    Returns
    -------
    bool
        Whether the command is installed and exited with status 0.
    """
    log.debug('Probing with `%s`.', shlex.join(args))
    try:
        proc = await anyio.run_process(args, check=False)
    except FileNotFoundError:
        return False
    return proc.returncode == 0
