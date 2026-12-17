"""Progress of long commands as a checklist with a spinner on a terminal, or as log messages."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Self
import logging
import sys
import time

from rich.console import Console, Group
from rich.live import Live
from rich.spinner import Spinner
from rich.text import Text
from typing_extensions import override

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

__all__ = ('DisplayHandler', 'ProgressDisplay', 'Reporter', 'StepState', 'paused', 'reporter',
           'reporting', 'status', 'step')

log = logging.getLogger(__name__)


class StepState(Enum):
    """State of a step in the checklist."""

    DONE = 'done'
    """The step finished."""
    FAILED = 'failed'
    """The step raised an exception."""
    RUNNING = 'running'
    """The step is running."""


_STATE_STYLES = {
    StepState.DONE: ('☑', 'bold green', 'green'),
    StepState.FAILED: ('☒', 'bold red', 'red'),
    StepState.RUNNING: ('☐', 'bold cyan', 'bold cyan')
}


class Reporter:
    """Reports steps as log messages. The base for :py:class:`ProgressDisplay`."""
    @property
    def active(self) -> bool:
        """Whether a live display is drawn (command output is then captured)."""
        return False

    def finish(self, label: str, *, ok: bool) -> None:  # ruff: ignore[no-self-use]
        """
        Record the end of a step.

        Parameters
        ----------
        label : str
            Step label.
        ok : bool
            Whether the step finished without an exception.
        """
        if not ok:
            log.debug('Step `%s` failed.', label)

    @contextmanager
    def paused(self) -> Generator[None]:  # ruff: ignore[no-self-use]
        """
        Give the terminal to an interactive program.

        Yields
        ------
        None
            While the terminal is free.
        """
        yield

    def start(self, label: str) -> None:  # ruff: ignore[no-self-use]
        """
        Record the start of a step.

        Parameters
        ----------
        label : str
            Step label.
        """
        log.info('%s.', label)

    def status(self, message: str) -> None:  # ruff: ignore[no-self-use]
        """
        Show a status message for the running step.

        Parameters
        ----------
        message : str
            The message.
        """
        log.debug('%s', message)


@dataclass
class _Step:
    label: str
    started: float
    state: StepState = StepState.RUNNING
    ended: float | None = None


def _duration(seconds: float) -> str:
    minutes, secs = divmod(int(seconds), 60)
    return f'{minutes}m {secs:02d}s' if minutes else f'{secs}s'


@dataclass
class ProgressDisplay(Reporter):
    """
    Checklist of steps with a spinner and the latest status message.

    Finished steps get a green checkmark and their duration. The running step shows its elapsed
    time. Use it as a context manager around the command.
    """

    clock: Callable[[], float] = time.monotonic
    """Monotonic clock for durations."""
    console: Console = field(default_factory=lambda: Console(file=sys.stderr))
    """Console to draw on."""
    _live: Live | None = field(default=None, init=False)
    _message: str = field(default='', init=False)
    _spinner: Spinner = field(default_factory=lambda: Spinner('dots'), init=False)
    _steps: list[_Step] = field(default_factory=list, init=False)

    def __enter__(self) -> Self:
        """
        Start drawing.

        Returns
        -------
        Self
            The display.
        """
        self._resume()
        return self

    def __exit__(self, *_: object) -> None:
        """Stop drawing and print the final checklist."""
        self._suspend()
        if self._steps:
            self.console.print(self._checklist())

    @property
    @override
    def active(self) -> bool:
        """Whether the display is drawn."""
        return self._live is not None

    @property
    def message(self) -> str:
        """Status message on the spinner line."""
        return self._message

    @override
    def finish(self, label: str, *, ok: bool) -> None:
        """
        Mark the latest step with a label as finished.

        Parameters
        ----------
        label : str
            Step label.
        ok : bool
            Whether the step finished without an exception.
        """
        for item in reversed(self._steps):
            if item.label == label and item.state is StepState.RUNNING:
                item.state = StepState.DONE if ok else StepState.FAILED
                item.ended = self.clock()
                break
        self._message = ''

    @contextmanager
    @override
    def paused(self) -> Generator[None]:
        """
        Stop drawing while an interactive program uses the terminal.

        Yields
        ------
        None
            While the terminal is free.
        """
        was_active = self.active
        self._suspend()
        try:
            yield
        finally:
            if was_active:
                self._resume()

    def print(self, text: str) -> None:
        """
        Print a line above the checklist.

        Parameters
        ----------
        text : str
            The line.
        """
        self.console.print(Text(text), highlight=False)

    @override
    def start(self, label: str) -> None:
        """
        Add a running step.

        Parameters
        ----------
        label : str
            Step label.
        """
        self._steps.append(_Step(label=label, started=self.clock()))
        self._message = ''

    @override
    def status(self, message: str) -> None:
        """
        Show a status message on the spinner line.

        Parameters
        ----------
        message : str
            The message.
        """
        self._message = message.strip()

    def _checklist(self) -> Group:
        lines: list[Text] = []
        now = self.clock()
        for item in self._steps:
            elapsed = _duration((item.ended or now) - item.started)
            box, box_style, label_style = _STATE_STYLES[item.state]
            line = Text.assemble((f'  {box} ', box_style), (item.label, label_style))
            line.append(f' ({elapsed})', style='dim')
            lines.append(line)
        return Group(*lines)

    def _render(self) -> Group:
        running = any(item.state is StepState.RUNNING for item in self._steps)
        if not running:
            return self._checklist()
        self._spinner.update(text=Text(self._message or '...', style='bold', overflow='ellipsis'))
        return Group(self._checklist(), self._spinner)

    def _resume(self) -> None:
        self._live = Live(console=self.console,
                          get_renderable=self._render,
                          refresh_per_second=8,
                          transient=True)
        self._live.start()

    def _suspend(self) -> None:
        if self._live is not None:
            self._live.stop()
            self._live = None


class DisplayHandler(logging.Handler):
    """Log handler that shows messages on a :py:class:`ProgressDisplay`."""
    def __init__(self, display: ProgressDisplay, level: int = logging.INFO) -> None:
        super().__init__(level)
        self.display = display
        """The display that receives the messages."""

    @override
    def emit(self, record: logging.LogRecord) -> None:
        """
        Show a warning or error above the checklist and other messages as the status.

        Parameters
        ----------
        record : logging.LogRecord
            The record.
        """
        message = self.format(record)
        if record.levelno >= logging.WARNING or not self.display.active:
            self.display.print(message)
        else:
            self.display.status(message)


_REPORTER: ContextVar[Reporter] = ContextVar(
    'tatsh_rescue_reporter', default=Reporter())  # ruff: ignore[mutable-contextvar-default]


def reporter() -> Reporter:
    """
    Get the reporter of the current context.

    Returns
    -------
    Reporter
        The reporter.
    """
    return _REPORTER.get()


@contextmanager
def reporting(value: Reporter) -> Generator[Reporter]:
    """
    Use a reporter for steps in the current context.

    Parameters
    ----------
    value : Reporter
        The reporter.

    Yields
    ------
    Reporter
        The reporter.
    """
    token = _REPORTER.set(value)
    try:
        yield value
    finally:
        _REPORTER.reset(token)


@contextmanager
def step(label: str) -> Generator[None]:
    """
    Report a step of a command.

    Parameters
    ----------
    label : str
        What the step does, in the imperative (``Download the stage3``).

    Yields
    ------
    None
        While the step runs.
    """
    current = reporter()
    current.start(label)
    try:
        yield
    except BaseException:
        current.finish(label, ok=False)
        raise
    current.finish(label, ok=True)


def status(message: str) -> None:
    """
    Show a status message for the running step.

    Parameters
    ----------
    message : str
        The message.
    """
    reporter().status(message)


@contextmanager
def paused() -> Generator[None]:
    """
    Give the terminal to an interactive program.

    Yields
    ------
    None
        While the terminal is free.
    """
    with reporter().paused():
        yield
