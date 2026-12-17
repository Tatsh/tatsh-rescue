from __future__ import annotations

from typing import TYPE_CHECKING
import io
import logging

from rich.console import Console
import pytest

from tatsh_rescue.progress import (
    DisplayHandler,
    ProgressDisplay,
    Reporter,
    paused,
    reporter,
    reporting,
    status,
    step,
)

if TYPE_CHECKING:
    from collections.abc import Callable


def _display(clock: Callable[[], float] = lambda: 0.0) -> ProgressDisplay:
    return ProgressDisplay(clock=clock,
                           console=Console(color_system=None,
                                           file=io.StringIO(),
                                           force_terminal=True,
                                           width=80))


def _fail() -> None:
    msg = 'bad'
    raise ValueError(msg)


def _text(display: ProgressDisplay) -> str:
    file = display.console.file
    assert isinstance(file, io.StringIO)
    return file.getvalue()


def test_default_reporter_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger='tatsh_rescue')
    assert type(reporter()) is Reporter
    assert not reporter().active
    with paused(), step('Do it'):
        status('detail')
    with pytest.raises(ValueError, match='bad'), step('Break it'):
        _fail()
    assert 'Do it.' in caplog.text
    assert 'detail' in caplog.text
    assert 'Step `Break it` failed.' in caplog.text


def test_display_checklist() -> None:
    now = [0.0]
    display = _display(lambda: now[0])
    with display, reporting(display):
        with step('Long step'):
            status('  working  ')
            assert display.message == 'working'
            now[0] = 125.0
        with pytest.raises(ValueError, match='bad'), step('Failing step'):
            _fail()
        display.start('Pending step')
        display.finish('Unknown step', ok=True)
    assert not display.active
    text = _text(display)
    assert '☑ Long step (2m 05s)' in text
    assert '☒ Failing step' in text
    assert '☐ Pending step' in text
    assert 'Unknown step' not in text


def test_display_running_step_renders_spinner() -> None:
    display = _display()
    with display, reporting(display):
        display.start('Waiting')
        display.status('almost')
        assert display.active
    assert '☐ Waiting' in _text(display)


def test_display_pause() -> None:
    display = _display()
    with display.paused():
        assert not display.active
    assert not display.active
    with display:
        with display.paused():
            assert not display.active
        assert display.active


def test_display_without_steps_prints_nothing() -> None:
    display = _display()
    with display:
        pass
    assert '☐' not in _text(display)


def test_display_handler() -> None:
    display = _display()
    handler = DisplayHandler(display)
    record = logging.LogRecord('x', logging.INFO, __file__, 1, 'Info line.', None, None)
    warning = logging.LogRecord('x', logging.WARNING, __file__, 1, 'Warn line.', None, None)
    handler.emit(record)
    assert 'Info line.' in _text(display)
    with display:
        handler.emit(record)
        assert display.message == 'Info line.'
        handler.emit(warning)
    assert 'Warn line.' in _text(display)
