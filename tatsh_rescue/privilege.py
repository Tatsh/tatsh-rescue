"""Running a command of this program as root with the caller's settings."""

from __future__ import annotations

from typing import TYPE_CHECKING
import logging
import shlex
import sys

import anyio

from .progress import paused
from .system import as_root

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .config import Settings

__all__ = ('run_as_root',)

log = logging.getLogger(__name__)


async def run_as_root(settings: Settings, args: Sequence[str], *, debug: bool = False) -> int:
    """
    Run ``tatsh-rescue ARGS`` as root (through ``sudo`` unless already root).

    The resolved settings are handed over in a private temporary file. The root process does not
    read the user's configuration file. Prompts of the root process appear on the same terminal.

    Parameters
    ----------
    settings : Settings
        Settings to use.
    args : Sequence[str]
        Command and options, such as ``('write', 'SERIAL1')``.
    debug : bool
        Enable debug logging in the root process.

    Returns
    -------
    int
        Exit status of the root process.
    """
    async with anyio.TemporaryDirectory() as tmp:
        settings_file = anyio.Path(tmp) / 'settings.json'
        await settings_file.write_text(settings.model_dump_json(), encoding='utf-8')
        await settings_file.chmod(0o600)
        command = as_root(settings, sys.executable, '-B', '-m', 'tatsh_rescue', '--settings-json',
                          str(settings_file), *(('--debug',) if debug else ()), *args)
        log.debug('Running `%s`.', shlex.join(command))
        with paused():
            proc = await anyio.run_process(command,
                                           check=False,
                                           stderr=None,
                                           stdin=None,
                                           stdout=None)
    return proc.returncode
