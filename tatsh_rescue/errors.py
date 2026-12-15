"""Exceptions for failures the commands report without a traceback."""

from __future__ import annotations

__all__ = ('CommandFailed', 'CommandTimedOut', 'RescueError')


class RescueError(Exception):
    """An expected failure, reported to the user as a message."""


class CommandFailed(RescueError):
    """A system command exited with a non-zero status."""

    def __init__(self, command: str, returncode: int, stdout: str = '', detail: str = '') -> None:
        message = f'`{command}` exited with status {returncode}.'
        super().__init__(f'{message}\n{detail}' if detail else message)
        self.command = command
        """The command line."""
        self.detail = detail
        """Last lines of output shown while a progress display was drawn."""
        self.returncode = returncode
        """Exit status."""
        self.stdout = stdout
        """Captured standard output."""


class CommandTimedOut(RescueError):
    """A system command did not finish in time and was stopped."""

    def __init__(self, command: str, timeout: float) -> None:
        super().__init__(f'`{command}` did not finish within {timeout:g} seconds and was stopped.')
        self.command = command
        """The command line or a description of the stopped step."""
        self.timeout = timeout
        """Time limit in seconds."""
