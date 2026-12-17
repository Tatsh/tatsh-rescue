"""Stopping a command cleanly on a hang-up or a termination request."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar
import logging
import os
import signal

if TYPE_CHECKING:
    from collections.abc import Coroutine, Generator
    from types import FrameType

__all__ = ('STOP_SIGNALS', 'child_processes', 'interruptible', 'stop_like_interrupt')

log = logging.getLogger(__name__)

_T = TypeVar('_T')

STOP_SIGNALS = (signal.SIGHUP, signal.SIGTERM)
"""
Signals that stop a command like Ctrl-C.

:meta hide-value:
"""
_TASKS_DIR = Path('/proc/self/task')


def child_processes(tasks_dir: Path = _TASKS_DIR) -> list[int]:
    """
    List the child processes of this process.

    Parameters
    ----------
    tasks_dir : Path
        The ``task`` directory of this process in ``/proc``.

    Returns
    -------
    list[int]
        Process IDs.
    """
    pids: list[int] = []
    for children in tasks_dir.glob('*/children'):
        try:
            pids.extend(int(pid) for pid in children.read_text(encoding='utf-8').split())
        except OSError:
            continue
    return pids


@contextmanager
def stop_like_interrupt() -> Generator[None]:
    """
    Make :py:data:`STOP_SIGNALS` stop the running command like Ctrl-C.

    The signal goes to the running child processes first (as Ctrl-C does for the processes of a
    terminal). Then the handler of ``SIGINT`` runs, and clean-up code (unmounting, closing the
    vault, detaching a loop device) runs as for Ctrl-C.

    Yields
    ------
    None
        While the handlers are installed.
    """
    interrupt = signal.getsignal(signal.SIGINT)
    if not callable(interrupt):
        yield
        return

    def handler(signum: int, frame: FrameType | None) -> None:
        log.debug('Stopping on signal %d.', signum)
        for pid in child_processes():
            try:
                os.kill(pid, signum)
            except ProcessLookupError:
                continue
        interrupt(signal.SIGINT, frame)

    previous = {signum: signal.signal(signum, handler) for signum in STOP_SIGNALS}
    try:
        yield
    finally:
        for signum, old in previous.items():
            signal.signal(signum, old)


async def interruptible(coroutine: Coroutine[None, None, _T]) -> _T:
    """
    Await a command with :py:func:`stop_like_interrupt` in effect.

    Parameters
    ----------
    coroutine : Coroutine[None, None, T]
        The command.

    Returns
    -------
    T
        The result of the command.
    """
    with stop_like_interrupt():
        return await coroutine
