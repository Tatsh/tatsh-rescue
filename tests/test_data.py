from __future__ import annotations

from typing import TYPE_CHECKING

from tatsh_rescue.data import read_data

if TYPE_CHECKING:
    from pathlib import Path

    from tatsh_rescue.config import Settings


async def test_read_packaged(settings: Settings) -> None:
    assert b'# Recovery vault' in await read_data(settings, 'vault-README.md')


async def test_read_override(settings: Settings, tmp_path: Path) -> None:
    override = tmp_path / 'files'
    override.mkdir(parents=True)
    (override / 'vault-README.md').write_bytes(b'custom\n')
    settings = settings.model_copy(update={'data_dir': override})
    assert await read_data(settings, 'vault-README.md') == b'custom\n'
