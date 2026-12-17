from __future__ import annotations

from pathlib import Path

import pytest

from tatsh_rescue.config import (
    SYSTEM_STATE_DIR,
    ConfigError,
    MEIArchive,
    MEIFile,
    MEISettings,
    Settings,
    load_settings,
)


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


def test_hyphenated_keys(tmp_path: Path) -> None:
    path = tmp_path / 'other.toml'
    path.write_text(
        '[secure-boot]\nappend-kek = "other"\n[image]\nadd-dir = ["~/notes*"]\n'
        '[image.bash]\nset-options = ["vi"]\n[image.bash.aliases]\ngrep-non-ascii = "grep -P x"\n',
        encoding='utf-8')
    settings = load_settings(path)
    assert settings.image.add_dir == (Path.home() / 'notes*',)
    assert settings.secure_boot.append_kek == 'other'
    assert settings.image.bash.set_options == ('vi',)
    assert settings.image.bash.aliases == {'grep-non-ascii': 'grep -P x'}
    dumped = settings.model_dump(mode='json')
    assert dumped['secure-boot']['append-kek'] == 'other'
    assert dumped['image']['bash']['aliases'] == {'grep-non-ascii': 'grep -P x'}


def test_settings_json_round_trip(settings: Settings, tmp_path: Path) -> None:
    settings = settings.updated('image',
                                add_dir=(tmp_path / 'notes*',),
                                add_file=(tmp_path / '*.txt',),
                                autologin_tty='tty2')
    settings = settings.updated('sync_vault', host_files_vault_dir='files')
    archive = MEIArchive(description='Tools',
                         files=(MEIFile(executable=True, source='a', target='b'),),
                         name='tools.rar',
                         sha256='0' * 64,
                         target='tools')
    settings = settings.model_copy(
        update={'mei': MEISettings(archives=(archive,), directory=tmp_path / 'mei')})
    dumped = settings.model_dump(mode='json')
    assert dumped['image']['add-dir'] == [str(tmp_path / 'notes*')]
    assert dumped['sync-vault']['host-files-vault-dir'] == 'files'
    assert not [key for key in dumped['image'] if '_' in key]
    assert Settings.model_validate_json(settings.model_dump_json()) == settings


def test_explicit_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match='does not exist'):
        load_settings(tmp_path / 'missing.toml')


def test_invalid_toml(isolated_config: Path) -> None:
    isolated_config.write_text('serial = [', encoding='utf-8')
    with pytest.raises(ConfigError, match='not valid TOML'):
        load_settings()


@pytest.mark.parametrize('text', [
    'unknown_key = 1\n', '[vm]\ncpus = 0\n', '[image]\nunknown = 1\n',
    '[image]\nadd-file = ["notes/*.txt"]\n'
])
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
