from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from tatsh_rescue.config import SYSTEM_STATE_DIR, ConfigError, Settings, load_settings

if TYPE_CHECKING:
    from pathlib import Path


def test_defaults_without_file() -> None:
    settings = load_settings()
    assert settings.drives.serial is None
    assert settings.drives.labels == ('rescue-esp', 'rescue-root', 'rescue-verity', 'rescue-vault')
    assert settings.image.hostname == 'rescue'
    assert settings.mei.archives == ()
    assert settings.build.chroot == settings.build.work_dir / 'root'
    assert settings.build.out_dir == settings.build.work_dir / 'out'
    assert settings.build.work_dir == SYSTEM_STATE_DIR / 'build'
    assert settings.secure_boot.signing_key.name == 'db.key'
    assert settings.secure_boot.signer_subject in settings.secure_boot.key_names.db
    assert len(settings.secure_boot.extra_kek) == 2


def test_default_file_and_overrides(isolated_config: Path) -> None:
    isolated_config.write_text('[drives]\nserial = "A"\n[vm]\ncpus = 4\nmemory = 2048\n',
                               encoding='utf-8')
    settings = load_settings(overrides={'vm': {'memory': 1024}})
    assert settings.drives.serial == 'A'
    assert settings.vm.memory == 1024
    assert settings.vm.cpus == 4


def test_explicit_file(tmp_path: Path) -> None:
    path = tmp_path / 'other.toml'
    path.write_text('[image]\nhostname = "other"\n', encoding='utf-8')
    assert load_settings(path).image.hostname == 'other'


def test_explicit_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match='does not exist'):
        load_settings(tmp_path / 'missing.toml')


def test_invalid_toml(isolated_config: Path) -> None:
    isolated_config.write_text('serial = [', encoding='utf-8')
    with pytest.raises(ConfigError, match='not valid TOML'):
        load_settings()


@pytest.mark.parametrize('text',
                         ['unknown_key = 1\n', '[vm]\ncpus = 0\n', '[image]\nunknown = 1\n'])
def test_invalid_values(isolated_config: Path, text: str) -> None:
    isolated_config.write_text(text, encoding='utf-8')
    with pytest.raises(ConfigError, match='Invalid settings'):
        load_settings()


def test_settings_are_frozen() -> None:
    assert Settings.model_config.get('frozen') is True
    assert Settings.model_config.get('extra') == 'forbid'


def test_updated() -> None:
    settings = Settings()
    assert settings.updated('vm', cpus=None) is settings
    assert settings.updated('vm', cpus=8).vm.cpus == 8
    assert settings.updated(sudo=('doas',)).sudo == ('doas',)
