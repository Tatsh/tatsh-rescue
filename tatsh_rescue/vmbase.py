"""The interface of a virtual machine program that runs the test machine."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, NamedTuple

from .errors import RescueError

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

    from .config import Settings

__all__ = ('Disk', 'VMBackend', 'VMError')


class VMError(RescueError):
    """Raised when the test machine cannot be prepared or the self-test does not finish."""


class Disk(NamedTuple):
    """The disk of the test machine."""

    device: bool
    """Whether :py:attr:`path` is a block device (else an image file)."""
    path: Path
    """Image file or block device (for a drive, its ``/dev/disk/by-id`` link)."""


class VMBackend(ABC):
    """A virtual machine program that boots the test machine with Secure Boot."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        """Settings with the machine name, hardware, and serial log."""

    @abstractmethod
    async def is_running(self) -> bool:
        """
        Check whether the test machine is on (running, paused, or stuck).

        Returns
        -------
        bool
            Whether the machine is on.
        """

    @abstractmethod
    async def power_off(self) -> None:
        """Power off the test machine if it is on."""

    @abstractmethod
    async def prepare(self, lists: Mapping[str, bytes], disk: Disk) -> None:
        """
        Create the test machine if needed, give it the Secure Boot variables, and attach the disk.

        Parameters
        ----------
        lists : Mapping[str, bytes]
            ``PK``, ``KEK``, ``db``, and ``dbx`` as EFI signature lists. Secure Boot is turned on.
        disk : Disk
            The disk to boot.

        Raises
        ------
        VMError
            If the machine is on or cannot be prepared.
        """

    @abstractmethod
    async def start(self) -> None:
        """
        Start the prepared test machine.

        Its first serial port writes to ``vm.serial_log``. It has a window unless ``vm.hidden`` is
        set.
        """

    @abstractmethod
    async def type_text(self, text: str) -> None:
        """
        Type text on the console of the running test machine.

        Parameters
        ----------
        text : str
            Printable ASCII and newlines.
        """
