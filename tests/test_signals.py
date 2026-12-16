from __future__ import annotations

from typing import TYPE_CHECKING
import os
import signal
import threading
import time

import anyio
import anyio.lowlevel
import pytest

from tatsh_rescue.signals import child_processes, interruptible, stop_like_interrupt

if TYPE_CHECKING:
    from pathlib import Path
    from types import FrameType

    from pytest_mock import MockerFixture


def test_child_processes(tmp_path: Path) -> None:
    (tmp_path / '1').mkdir()
    (tmp_path / '1' / 'children').write_text('12 13 ', encoding='utf-8')
    (tmp_path / '2').mkdir()
    (tmp_path / '2' / 'children').write_text('', encoding='utf-8')
    (tmp_path / '3' / 'children').mkdir(parents=True)
    assert sorted(child_processes(tmp_path)) == [12, 13]


@pytest.mark.parametrize('signum', [signal.SIGHUP, signal.SIGTERM])
def test_stop_like_interrupt(mocker: MockerFixture, signum: int) -> None:
    received: list[int] = []

    def on_interrupt(number: int, _: FrameType | None) -> None:
        received.append(number)

    previous = signal.signal(signal.SIGINT, on_interrupt)
    try:
        mocker.patch('tatsh_rescue.signals.child_processes', return_value=[101, 102])
        kill = mocker.patch('tatsh_rescue.signals.os.kill', side_effect=[ProcessLookupError, None])
        before = signal.getsignal(signum)
        with stop_like_interrupt():
            signal.raise_signal(signum)
        assert signal.getsignal(signum) is before
    finally:
        signal.signal(signal.SIGINT, previous)
    assert received == [signal.SIGINT]
    assert [c.args for c in kill.call_args_list] == [(101, signum), (102, signum)]


def test_stop_like_interrupt_without_interrupt_handler() -> None:
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        before = signal.getsignal(signal.SIGTERM)
        with stop_like_interrupt():
            assert signal.getsignal(signal.SIGTERM) is before
    finally:
        signal.signal(signal.SIGINT, previous)


def test_interruptible_stops_children_and_cleans_up() -> None:
    cleaned: list[str] = []

    async def command() -> None:
        try:
            await anyio.run_process(('sleep', '30'))
        finally:
            await anyio.lowlevel.checkpoint()
            cleaned.append('cleaned')

    timer = threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    start = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        anyio.run(lambda: interruptible(command()))
    timer.join()
    assert time.monotonic() - start < 10
    assert cleaned == ['cleaned']


def test_interruptible_returns_result() -> None:
    async def command() -> int:
        await anyio.lowlevel.checkpoint()
        return 3

    assert anyio.run(lambda: interruptible(command())) == 3
