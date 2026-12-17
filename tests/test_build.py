from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import hashlib
import json

import niquests
import pytest

from tatsh_rescue.build import (
    BuildError,
    build,
    check_mei_archives,
    check_tools,
    chroot_mounts,
    download,
    in_chroot,
    read_bash_scripts,
    read_manifest,
    rehearse_build,
)
from tatsh_rescue.config import (
    BashSettings,
    ImageSettings,
    MEIArchive,
    MEIFile,
    MEISettings,
    PortageSettings,
    Repository,
    SSHHost,
)

if TYPE_CHECKING:
    from niquests_mock import MockRouter
    from pytest_mock import MockerFixture

    from tatsh_rescue.build import Manifest
    from tatsh_rescue.config import Settings
    from tests.fakes import FakeBuildSystem

LATEST = ('-----BEGIN PGP SIGNED MESSAGE-----\n\n'
          '# Latest as of Sun, 13 Dec 2026\n'
          '20261213T170451Z/stage3-amd64-nomultilib-systemd-20261213T170451Z.tar.xz 1\n'
          '20261213T170451Z/stage3-amd64-systemd-20261213T170451Z.tar.xz 283230784\n')


async def _build(settings: Settings, router: MockRouter, **kwargs: bool) -> Manifest:
    build_settings = settings.build
    router.get(
        f'{build_settings.mirror}/latest-stage3-{build_settings.stage3_flavour}.txt').respond(
            200, text=LATEST)
    async with niquests.AsyncSession() as session:
        return await build(settings, session, **kwargs)


def _with_marker(fake: FakeBuildSystem) -> None:
    fake.make_chroot()
    (fake.settings.build.chroot / '.rescue-stage3').write_text(
        'stage3-amd64-systemd-20261201T000000Z.tar.xz\n', encoding='utf-8')


async def test_build_from_new_stage3(build_system: FakeBuildSystem,
                                     niquests_mock: MockRouter) -> None:
    settings = build_system.settings
    manifest = await _build(settings, niquests_mock)
    assert manifest.stage3 == 'stage3-amd64-systemd-20261213T170451Z.tar.xz'
    assert manifest.kernel == '6.18.67-gentoo-dist'
    assert manifest.root_uuid == '01234567-89ab-cdef-0123-456789abcdef'
    assert manifest.intel_me == ()
    root, out = settings.build.chroot, settings.build.out_dir
    assert (root / 'etc/hostname').read_text(encoding='utf-8') == 'rescue\n'
    assert (root / 'etc/machine-id').stat().st_mode & 0o777 == 0o444
    assert (root / 'etc/resolv.conf').readlink() == Path('../run/systemd/resolve/stub-resolv.conf')
    assert (root / 'etc/ssh/ssh_known_hosts').exists()
    assert (root / 'usr/local/bin/tatsh-rescue').stat().st_mode & 0o777 == 0o755
    assert (root / 'usr/local/bin/dig').stat().st_mode & 0o777 == 0o755
    assert (root / 'etc/systemd/system/getty@tty1.service.d/autologin.conf').exists()
    assert (root / 'etc/systemd/system/boot.mount.d/read-only.conf').exists()
    assert (root / 'etc/systemd/system/rescue-ssh-keygen.service').exists()
    assert (root / 'etc/sysctl.d/50-tatsh-rescue.conf').exists()
    assert not (root / 'etc/ssh/ssh_config.d/50-tatsh-rescue.conf').exists()
    assert not (root / 'etc/portage/repos.conf/tatsh-rescue.conf').exists()
    assert 'tatsh-rescue rescue login' in (root / 'etc/profile.d/zz-tatsh-rescue.sh').read_text()
    image_settings = json.loads((root / 'etc/tatsh-rescue/settings.json').read_text())
    assert image_settings['image']['hostname'] == 'rescue'
    site = root / 'opt/tatsh-rescue/lib/python3.14/site-packages/tatsh_rescue'
    assert (site / 'main.py').exists()
    assert 'MAKEOPTS=' in (root / 'etc/portage/make.conf').read_text(encoding='utf-8')
    assert 'omit_dracutmodules' in (root / 'etc/dracut.conf.d/tatsh-rescue.conf').read_text()
    world = (root / 'var/lib/portage/world').read_text(encoding='utf-8').splitlines()
    assert world == sorted(world)
    assert (out / 'esp/EFI/memtest86+/memtest.efi').exists()
    assert (out / 'esp/EFI/systemd/systemd-bootx64.efi').read_bytes() == b'signed'
    assert json.loads(
        (out / 'manifest.json').read_text(encoding='utf-8'))['kernel'] == (manifest.kernel)
    sums = (out / 'SHA256SUMS').read_text(encoding='utf-8')
    assert '  root.squashfs\n' in sums
    assert '  esp/EFI/BOOT/BOOTX64.EFI\n' in sums
    assert not (out / 'squashfs-exclude').exists()
    assert await read_manifest(settings) == manifest


async def test_build_existing_chroot_with_mei(build_system: FakeBuildSystem,
                                              niquests_mock: MockRouter, tmp_path: Path,
                                              caplog: pytest.LogCaptureFixture) -> None:
    _with_marker(build_system)
    (build_system.settings.build.chroot / 'etc/resolv.conf').unlink()
    (build_system.settings.build.chroot / 'boot/memtest86plus/memtest.efi64').unlink()
    build_system.settings.known_hosts.path.unlink()
    mei_dir = tmp_path / 'mei'
    mei_dir.mkdir()
    (mei_dir / 'tools.rar').write_bytes(b'rar')
    archive = MEIArchive(description='Tools 1.0',
                         files=(MEIFile(executable=True, source='Tools/run',
                                        target='LINUX64/run'),),
                         name='tools.rar',
                         sha256=hashlib.sha256(b'rar').hexdigest(),
                         target='tools-1.0')
    settings = build_system.settings.model_copy(
        update={'mei': MEISettings(archives=(archive,), directory=mei_dir)})
    build_system.settings = settings
    manifest = await _build(settings, niquests_mock)
    assert manifest.intel_me == ('Tools 1.0',)
    assert manifest.stage3 == 'stage3-amd64-systemd-20261201T000000Z.tar.xz'
    mei = settings.build.chroot / 'opt/intel-me'
    assert (mei / 'tools-1.0/LINUX64/run').stat().st_mode & 0o777 == 0o755
    assert './tools-1.0/LINUX64/run' in (mei / 'SHA256SUMS').read_text(encoding='utf-8')
    assert not (settings.build.out_dir / 'esp/EFI/memtest86+').exists()
    assert 'does not have preset SSH host keys' in caplog.text
    assert 'does not get a memtest entry' in caplog.text
    assert not any(c[0] == 'tar' for c in build_system.calls)


async def test_build_options_off(build_system: FakeBuildSystem, niquests_mock: MockRouter) -> None:
    _with_marker(build_system)
    settings = build_system.settings.model_copy(
        update={
            'image':
                ImageSettings(autologin=False,
                              console_loglevel=None,
                              dig_fallback=False,
                              esp_read_only=False,
                              generate_ssh_host_keys=False,
                              memtest=False,
                              ssh_hosts=(SSHHost(options={'User': 'admin'}, patterns=(
                                  'server',)),)),
            'portage':
                PortageSettings(
                    repositories=(Repository(name='extra', sync_uri='https://example.com/x.git'),))
        })
    build_system.settings = settings
    root = settings.build.chroot
    (root / 'usr/local/bin').mkdir(parents=True)
    (root / 'usr/local/bin/dig').write_text('old\n', encoding='utf-8')
    await _build(settings, niquests_mock)
    assert not (root / 'usr/local/bin/dig').exists()
    assert not (root / 'etc/systemd/system/getty@tty1.service.d/autologin.conf').exists()
    assert not (root / 'etc/systemd/system/boot.mount.d/read-only.conf').exists()
    assert not (root / 'etc/sysctl.d/50-tatsh-rescue.conf').exists()
    assert 'Host server' in (root / 'etc/ssh/ssh_config.d/50-tatsh-rescue.conf').read_text()
    assert '[extra]' in (root / 'etc/portage/repos.conf/tatsh-rescue.conf').read_text()
    assert not (settings.build.out_dir / 'esp/EFI/memtest86+').exists()
    scripts = [c[-1] for c in build_system.calls if c[0] == 'chroot']
    assert any('emaint sync' in s and 'extra' in s for s in scripts)
    assert not any('rescue-ssh-keygen' in s for s in scripts)


async def _rehearse(settings: Settings, router: MockRouter, **kwargs: bool) -> list[str]:
    build_settings = settings.build
    router.get(
        f'{build_settings.mirror}/latest-stage3-{build_settings.stage3_flavour}.txt').respond(
            200, text=LATEST)
    async with niquests.AsyncSession() as session:
        return await rehearse_build(settings, session, **kwargs)


async def test_rehearse_build_new_chroot(build_system: FakeBuildSystem,
                                         niquests_mock: MockRouter) -> None:
    steps = await _rehearse(build_system.settings, niquests_mock)
    assert steps[0].startswith('Download and verify 20261213T170451Z/stage3-amd64-systemd-')
    assert steps[1].endswith('run emerge-webrsync and getuto.')
    assert steps[3].endswith('and this program).')
    assert 'signed with subject=' in steps[4]
    assert {c[0] for c in build_system.calls} == {'gpg', 'openssl'}


async def test_rehearse_build_existing_chroot(build_system: FakeBuildSystem,
                                              niquests_mock: MockRouter, tmp_path: Path) -> None:
    _with_marker(build_system)
    settings = build_system.settings.model_copy(
        update={
            'mei':
                MEISettings(archives=(), directory=tmp_path),
            'portage':
                PortageSettings(
                    repositories=(Repository(name='extra', sync_uri='https://example.com/x.git'),))
        })
    build_system.settings = settings
    steps = await _rehearse(settings, niquests_mock)
    assert steps[0] == 'Update the existing chroot (stage3-amd64-systemd-20261201T000000Z.tar.xz).'
    assert steps[1].endswith(', then sync extra.')
    assert steps[3].endswith(f', with the Intel ME tools from {tmp_path}.')


async def test_rehearse_build_fresh(build_system: FakeBuildSystem, niquests_mock: MockRouter,
                                    caplog: pytest.LogCaptureFixture) -> None:
    _with_marker(build_system)
    (build_system.settings.build.chroot / '.rescue-stage3').write_text(
        'stage3-amd64-nomultilib-systemd-1.tar.xz\n', encoding='utf-8')
    steps = await _rehearse(build_system.settings, niquests_mock, fresh=True)
    assert steps[0].startswith(f'Delete {build_system.settings.build.chroot} and ')
    assert steps[1].startswith('Download and verify ')
    assert 'Applying needs --fresh' not in caplog.text
    assert build_system.settings.build.chroot.exists()


async def test_rehearse_build_wrong_flavour(build_system: FakeBuildSystem,
                                            niquests_mock: MockRouter,
                                            caplog: pytest.LogCaptureFixture) -> None:
    _with_marker(build_system)
    (build_system.settings.build.chroot / '.rescue-stage3').write_text(
        'stage3-amd64-nomultilib-systemd-1.tar.xz\n', encoding='utf-8')
    await _rehearse(build_system.settings, niquests_mock)
    assert 'Applying needs --fresh' in caplog.text


async def test_build_refuses_frozen(build_system: FakeBuildSystem, niquests_mock: MockRouter,
                                    mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.build.is_frozen', return_value=True)
    with pytest.raises(BuildError, match='cannot build the rescue system'):
        await _build(build_system.settings, niquests_mock)
    assert not build_system.calls


async def test_build_without_site_packages(build_system: FakeBuildSystem,
                                           niquests_mock: MockRouter) -> None:
    build_system.site_packages = False
    with pytest.raises(BuildError, match='No site-packages'):
        await _build(build_system.settings, niquests_mock)


async def test_build_fresh(build_system: FakeBuildSystem, niquests_mock: MockRouter) -> None:
    _with_marker(build_system)
    (build_system.settings.build.chroot / 'leftover').write_text('x', encoding='utf-8')
    await _build(build_system.settings, niquests_mock, fresh=True)
    assert not (build_system.settings.build.chroot / 'leftover').exists()
    assert any(c[0] == 'tar' for c in build_system.calls)


async def test_build_fresh_refuses_with_mounts(build_system: FakeBuildSystem,
                                               niquests_mock: MockRouter) -> None:
    build_system.mounts = f'/\n{build_system.settings.build.chroot}/proc\n'
    with pytest.raises(BuildError, match='The chroot was not deleted'):
        await _build(build_system.settings, niquests_mock, fresh=True)


@pytest.mark.parametrize(
    ('change', 'message'), [('key_mismatch', 'does not match'),
                            ('subject', 'is not the recovery key'),
                            ('gpg_fails', 'Bad or missing Gentoo release signature'),
                            ('fingerprint', 'is not signed by'),
                            ('initrd_missing', 'The initrd lacks'),
                            ('initrd_forbidden', 'the zfs dracut module'),
                            ('forbidden', 'forbidden paths: /etc/init.d'),
                            ('dead', 'dangling symbolic links: /etc/dead -> /nowhere'),
                            ('too_large', 'the root partition has 1 MiB'),
                            ('sbverify', 'does not verify against')])
async def test_build_errors(build_system: FakeBuildSystem, niquests_mock: MockRouter, change: str,
                            message: str) -> None:
    settings = build_system.settings
    match change:
        case 'key_mismatch':
            build_system.key_matches = False
        case 'subject':
            build_system.subject = 'subject=CN=machine kernel signing key'
        case 'gpg_fails':
            build_system.gpg_fails = True
        case 'fingerprint':
            build_system.gpg_fingerprint = 'F' * 40
        case 'initrd_missing':
            build_system.initrd_paths = ()
        case 'initrd_forbidden':
            build_system.initrd_paths = (*build_system.initrd_paths,
                                         'usr/lib/systemd/system-generators/dracut-zfs-generator')
        case 'forbidden':
            build_system.listing += 'drwxr-xr-x 0/0 1 2026-12-15 00:00 //etc/init.d\n'
        case 'dead':
            build_system.listing += 'lrwxrwxrwx 0/0 1 2026-12-15 00:00 //etc/dead -> /nowhere\n'
        case 'too_large':
            settings = settings.updated('drives', root_size_mib=1)
            build_system.settings = settings
            build_system.root_size = 2 * 1024 ** 2
        case _:
            build_system.sbverify_fails = True
    with pytest.raises(BuildError, match=message):
        await _build(settings, niquests_mock)


async def test_build_missing_key(build_system: FakeBuildSystem, niquests_mock: MockRouter) -> None:
    build_system.settings.secure_boot.signing_key.unlink()
    with pytest.raises(BuildError, match=r'Missing `.*db\.key`'):
        await _build(build_system.settings, niquests_mock)


async def test_build_no_stage3_listed(build_system: FakeBuildSystem,
                                      niquests_mock: MockRouter) -> None:
    settings = build_system.settings.updated('build', stage3_flavour='arm64-openrc')
    with pytest.raises(BuildError, match='does not list a stage3 for arm64-openrc'):
        await _build(settings, niquests_mock)


async def test_build_wrong_flavour(build_system: FakeBuildSystem,
                                   niquests_mock: MockRouter) -> None:
    _with_marker(build_system)
    (build_system.settings.build.chroot / '.rescue-stage3').write_text(
        'stage3-amd64-nomultilib-systemd-1.tar.xz\n', encoding='utf-8')
    with pytest.raises(BuildError, match='Rebuild with --fresh'):
        await _build(build_system.settings, niquests_mock)


async def test_build_wrong_profile(build_system: FakeBuildSystem,
                                   niquests_mock: MockRouter) -> None:
    _with_marker(build_system)
    profile = build_system.settings.build.chroot / 'etc/portage/make.profile'
    profile.unlink()
    profile.symlink_to('../../var/db/repos/gentoo/profiles/default/linux/amd64/23.0')
    with pytest.raises(BuildError, match='The chroot profile is'):
        await _build(build_system.settings, niquests_mock)


@pytest.mark.parametrize(('remove', 'message'), [('modules', 'No kernel modules'),
                                                 ('image', 'No kernel image')])
async def test_build_kernel_missing(build_system: FakeBuildSystem, niquests_mock: MockRouter,
                                    remove: str, message: str) -> None:
    _with_marker(build_system)
    modules = build_system.settings.build.chroot / 'lib/modules'
    if remove == 'modules':
        (modules / '6.18.67-gentoo-dist/vmlinuz').unlink()
        (modules / '6.18.67-gentoo-dist').rmdir()
    else:
        (modules / '6.18.67-gentoo-dist/vmlinuz').unlink()
        (modules / '6.9.1').mkdir()
        (modules / 'README').write_text('not a kernel', encoding='utf-8')
    with pytest.raises(BuildError, match=message):
        await _build(build_system.settings, niquests_mock)


async def test_build_machine_id_set(build_system: FakeBuildSystem, niquests_mock: MockRouter,
                                    mocker: MockerFixture) -> None:
    _with_marker(build_system)
    original = build_system.run

    def run(*args: str, **kwargs: object) -> None:
        original(*args, **kwargs)
        if args[0] == 'chroot' and 'mksquashfs' in args[-1]:
            machine_id = build_system.settings.build.chroot / 'etc/machine-id'
            machine_id.chmod(0o644)
            machine_id.write_text('abc\n', encoding='utf-8')

    mocker.patch('tatsh_rescue.build.run', side_effect=run)
    with pytest.raises(BuildError, match='has a machine ID'):
        await _build(build_system.settings, niquests_mock)


def test_check_tools(mocker: MockerFixture) -> None:
    mocker.patch('tatsh_rescue.build.shutil.which', side_effect=lambda n: None if n == 'b' else n)
    check_tools(('a',))
    with pytest.raises(BuildError, match='Missing programs: b'):
        check_tools(('a', 'b'))


async def test_read_bash_scripts(settings: Settings, tmp_path: Path) -> None:
    (tmp_path / 'b.bash').write_text('b() { :; }\n', encoding='utf-8')
    (tmp_path / 'a.bash').write_text('a() { :; }', encoding='utf-8')
    paths = (tmp_path / 'b.bash', tmp_path / 'a.bash')
    settings = settings.updated('image', bash=BashSettings(files=paths))
    assert await read_bash_scripts(settings) == ['b() { :; }\n', 'a() { :; }']
    settings = settings.updated('image', bash=BashSettings(files=(tmp_path / 'missing.bash',)))
    with pytest.raises(BuildError, match=r'Cannot read bash script `.*missing\.bash`'):
        await read_bash_scripts(settings)


async def test_check_mei_archives_needs_7z(mocker: MockerFixture, settings: Settings,
                                           tmp_path: Path) -> None:
    mocker.patch('tatsh_rescue.build.shutil.which', return_value=None)
    settings = settings.model_copy(update={'mei': MEISettings(directory=tmp_path)})
    with pytest.raises(BuildError, match='Missing programs: 7z'):
        await check_mei_archives(settings)


async def test_check_mei_archives(settings: Settings, tmp_path: Path) -> None:
    await check_mei_archives(settings)
    archive = MEIArchive(description='Tools',
                         files=(),
                         name='tools.rar',
                         sha256=hashlib.sha256(b'rar').hexdigest(),
                         target='tools')
    settings = settings.model_copy(
        update={'mei': MEISettings(archives=(archive,), directory=tmp_path)})
    await check_mei_archives(settings.model_copy(update={'mei': MEISettings()}))
    with pytest.raises(BuildError, match='Missing'):
        await check_mei_archives(settings)
    (tmp_path / 'tools.rar').write_bytes(b'not the archive')
    with pytest.raises(BuildError, match='is not the pinned'):
        await check_mei_archives(settings)


async def test_read_manifest_missing(settings: Settings) -> None:
    with pytest.raises(BuildError, match='No build in'):
        await read_manifest(settings)


async def test_in_chroot(build_system: FakeBuildSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv('TERM', raising=False)
    assert not await in_chroot(build_system.settings, 'true')
    assert 'TERM=linux' in build_system.calls[-1]


async def test_chroot_mounts_tolerates_unmounted(build_system: FakeBuildSystem) -> None:
    build_system.umount_fails = True
    async with chroot_mounts(build_system.settings):
        pass
    assert sum(1 for c in build_system.calls if c[0] == 'umount') == 5


@pytest.mark.parametrize('length', [True, False])
async def test_download(niquests_mock: MockRouter, tmp_path: Path, mocker: MockerFixture, *,
                        length: bool) -> None:
    headers = {'content-length': '4000' if length else ''}
    niquests_mock.get('https://example.org/file').respond(200,
                                                          content=b'data' * 1000,
                                                          headers=headers)
    status = mocker.patch('tatsh_rescue.build.status')
    await download('https://example.org/file', tmp_path / 'file')
    assert (tmp_path / 'file').read_bytes() == b'data' * 1000
    assert ('of 0 MiB' in status.call_args.args[0]) is length
