"""Packaged data files (installed into the image and the vault) with user overrides."""

from __future__ import annotations

from importlib.resources import files
from typing import TYPE_CHECKING

import anyio

if TYPE_CHECKING:
    from .config import Settings

__all__ = ('read_data',)


async def read_data(settings: Settings, relative: str) -> bytes:
    """
    Read a data file, preferring the copy in :py:attr:`~tatsh_rescue.config.Settings.data_dir`.

    Parameters
    ----------
    settings : Settings
        Settings with the override directory.
    relative : str
        Path under the data directory, such as ``vault-README.md``.

    Returns
    -------
    bytes
        File contents.
    """
    if await (override := anyio.Path(settings.data_dir) / relative).is_file():
        return await override.read_bytes()
    return (files('tatsh_rescue') / 'data' / relative).read_bytes()
