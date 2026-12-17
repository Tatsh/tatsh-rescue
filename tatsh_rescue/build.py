"""Building the rescue system: stage3 chroot, packages, root image, verity, and signed ESP."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from importlib.metadata import requires
from pathlib import Path
from typing import TYPE_CHECKING
import hashlib
import logging
import operator
import os
import re
import shlex
import shutil

from pydantic import BaseModel, ConfigDict
import anyio
import anyio.to_thread
import niquests

from . import render
from .errors import CommandFailed, RescueError
from .image import dead_links, forbidden_paths, parse_listing, partition_uuids
from .progress import status, step
from .system import is_frozen, output, run

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Iterable

    from .config import Settings

__all__ = ('CHROOT_OUT', 'IMAGE_SETTINGS', 'REQUIRED_TOOLS', 'TOOL_PREFIX', 'BuildError',
           'Manifest', 'build', 'check_mei_archives', 'check_tools', 'chroot_mounts', 'download',
           'in_chroot', 'latest_stage3', 'read_bash_scripts', 'read_manifest', 'rehearse_build',
           'runtime_requirements', 'sha256', 'signer_subject', 'verify_release_signature')

log = logging.getLogger(__name__)

CHROOT_OUT = '/var/tmp/rescue-out'  # ruff: ignore[hardcoded-temp-file]
"""Build output as seen inside the chroot (a bind mount under the excluded ``var/tmp``).

:meta hide-value:
"""
IMAGE_SETTINGS = 'etc/tatsh-rescue/settings.json'
"""Settings installed into the image for the rescue commands (relative to the root).

:meta hide-value:
"""
REQUIRED_TOOLS = ('chroot', 'gpg', 'mount', 'openssl', 'sbsign', 'sbverify', 'tar', 'ukify',
                  'umount', 'veritysetup')
"""Host programs the build needs.

:meta hide-value:
"""
TOOL_PREFIX = '/opt/tatsh-rescue'
"""Virtual environment of this program inside the image.

:meta hide-value:
"""
_DIGIT_RUNS = re.compile(r'(\d+)')
_STAGE3_MARKER = '.rescue-stage3'
_VALIDSIG = re.compile(r'^\[GNUPG:\] VALIDSIG .* (?P<fpr>[0-9A-F]{40})$', re.MULTILINE)
_MIB = 1024 ** 2
_INITRD_REQUIRED = ('usr/lib/systemd/systemd-veritysetup',
                    'usr/lib/systemd/system-generators/systemd-veritysetup-generator')
_INITRD_FORBIDDEN = {
    'usr/bin/NetworkManager': 'NetworkManager',
    'usr/lib/systemd/system-generators/dracut-zfs-generator': 'the zfs dracut module',
    'usr/sbin/NetworkManager': 'NetworkManager'
}


class BuildError(RescueError):
    """Raised when a build step finds a problem."""


class Manifest(BaseModel):
    """Description of a finished build, written to ``manifest.json`` in the output directory."""

    model_config = ConfigDict(extra='forbid', frozen=True)
    built: str
    """UTC time of the build (ISO 8601)."""
    intel_me: tuple[str, ...] = ()
    """Intel ME tools included."""
    kernel: str
    """Kernel version."""
    root_hash: str
    """dm-verity root hash."""
    root_size: int
    """Size of ``root.squashfs`` in bytes."""
    root_uuid: str
    """Root partition UUID derived from the root hash."""
    signer: str
    """Subject of the signing certificate."""
    stage3: str
    """Stage3 the chroot was created from."""
    verity_uuid: str
    """Verity partition UUID derived from the root hash."""


async def read_manifest(settings: Settings) -> Manifest:
    """
    Read the manifest of the last build.

    Parameters
    ----------
    settings : Settings
        Settings with the build directory.

    Returns
    -------
    Manifest
        The manifest.

    Raises
    ------
    BuildError
        If there is no finished build.
    """
    path = anyio.Path(settings.build.out_dir) / 'manifest.json'
    if not await path.is_file():
        msg = f'No build in `{settings.build.out_dir}`. Run `tatsh-rescue build` first.'
        raise BuildError(msg)
    return Manifest.model_validate_json(await path.read_text(encoding='utf-8'))


def check_tools(names: Iterable[str]) -> None:
    """
    Check that programs are installed.

    Parameters
    ----------
    names : Iterable[str]
        Program names.

    Raises
    ------
    BuildError
        If any program is missing.
    """
    if missing := sorted(n for n in names if shutil.which(n) is None):
        msg = f'Missing programs: {", ".join(missing)}.'
        raise BuildError(msg)


def runtime_requirements() -> list[str]:
    """
    List this program's runtime requirements (without optional extras).

    Returns
    -------
    list[str]
        Requirement specifiers.
    """
    return [
        r.split(';', 1)[0].strip() for r in requires('tatsh-rescue') or () if 'extra ==' not in r
    ]


async def sha256(path: Path) -> str:
    """
    Hash a file.

    Parameters
    ----------
    path : Path
        The file.

    Returns
    -------
    str
        SHA-256 as hexadecimal digits.
    """
    def _digest() -> str:
        with path.open('rb') as f:
            return hashlib.file_digest(f, 'sha256').hexdigest()

    return await anyio.to_thread.run_sync(_digest)


async def signer_subject(settings: Settings) -> str:
    """
    Check the recovery signing key and return its certificate subject.

    Parameters
    ----------
    settings : Settings
        Settings with the key location and the required subject text.

    Returns
    -------
    str
        The certificate subject.

    Raises
    ------
    BuildError
        If the key or certificate is missing, they do not match, or the certificate is not the
        recovery key.
    """
    secure_boot = settings.secure_boot
    key, crt = secure_boot.signing_key, secure_boot.signing_certificate
    for path in (key, crt):
        if not await anyio.Path(path).is_file():
            msg = f'Missing `{path}` (create the recovery key with `tatsh-rescue secureboot keys`).'
            raise BuildError(msg)
    if await output('openssl', 'x509', '-in', str(crt), '-noout', '-pubkey') != await output(
            'openssl', 'pkey', '-in', str(key), '-pubout'):
        msg = f'`{key}` does not match `{crt}`.'
        raise BuildError(msg)
    subject = (await output('openssl', 'x509', '-in', str(crt), '-noout', '-subject')).strip()
    if secure_boot.signer_subject not in subject:
        msg = f'`{crt}` is not the recovery key ({subject}). Refusing to sign with it.'
        raise BuildError(msg)
    return subject


async def verify_release_signature(settings: Settings,
                                   gnupg_home: Path,
                                   signed: Path,
                                   data: Path | None = None) -> None:
    """
    Verify a clear-signed file, or a detached signature, made with the Gentoo release key.

    Parameters
    ----------
    settings : Settings
        Settings with the release key fingerprint.
    gnupg_home : Path
        Temporary GnuPG home with the release keyring imported.
    signed : Path
        Clear-signed file or detached signature.
    data : Path | None
        Signed data for a detached signature.

    Raises
    ------
    BuildError
        If the signature is bad, missing, or made with another key.
    """
    try:
        status = await output('gpg',
                              '--batch',
                              '--status-fd',
                              '1',
                              '--verify',
                              str(signed),
                              *(() if data is None else (str(data),)),
                              env={'GNUPGHOME': str(gnupg_home)},
                              quiet=True)
    except CommandFailed as e:
        msg = f'Bad or missing Gentoo release signature on `{signed}`.'
        raise BuildError(msg) from e
    fingerprint = settings.build.release_key_fingerprint
    if not any(m['fpr'] == fingerprint for m in _VALIDSIG.finditer(status)):
        msg = f'`{signed}` is not signed by `{fingerprint}`.'
        raise BuildError(msg)


async def latest_stage3(settings: Settings, session: niquests.AsyncSession, gnupg_home: Path,
                        tmp: Path) -> str:
    """
    Find the newest stage3 of the configured flavour (signature verified).

    Parameters
    ----------
    settings : Settings
        Settings with the mirror and flavour.
    session : niquests.AsyncSession
        HTTP session.
    gnupg_home : Path
        GnuPG home with the release key.
    tmp : Path
        Temporary directory.

    Returns
    -------
    str
        Path of the stage3 archive relative to the mirror.

    Raises
    ------
    BuildError
        If the list does not include a stage3 of the flavour.
    """
    flavour = settings.build.stage3_flavour
    name = f'latest-stage3-{flavour}.txt'
    response = await session.get(f'{settings.build.mirror}/{name}',
                                 timeout=settings.build.http_timeout)
    response.raise_for_status()
    listing = tmp / name
    await anyio.Path(listing).write_bytes(response.content or b'')
    await verify_release_signature(settings, gnupg_home, listing)
    prefix = f'stage3-{flavour}-'
    for line in (response.text or '').splitlines():
        if (fields := line.split()) and fields[0][:1].isdigit():
            path = fields[0]
            if path.rsplit('/', 1)[-1].startswith(prefix) and path.endswith('.tar.xz'):
                return path
    msg = f'`{name}` does not list a stage3 for {flavour}.'
    raise BuildError(msg)


async def download(url: str, dest: Path, *, idle_seconds: float = 60) -> None:
    """
    Download a file without caching it.

    Parameters
    ----------
    url : str
        URL.
    dest : Path
        Destination file.
    idle_seconds : float
        Seconds to wait for the server to connect or send more data.
    """
    log.info('Downloading `%s`.', url)
    async with niquests.AsyncSession() as session:
        response = await session.get(url, stream=True, timeout=idle_seconds)
        response.raise_for_status()
        total = int(response.headers.get('content-length') or 0)
        received = 0
        async with await anyio.open_file(dest, 'wb') as f:
            async for chunk in await response.iter_content(_MIB):
                await f.write(chunk)
                received += len(chunk)
                status(f'{dest.name}: {received // _MIB} of {total // _MIB} MiB'
                       if total else f'{dest.name}: {received // _MIB} MiB')


async def check_mei_archives(settings: Settings) -> None:
    """
    Check the Intel ME tools archives against their pinned SHA-256.

    Parameters
    ----------
    settings : Settings
        Settings with the archive directory and pins.

    Raises
    ------
    BuildError
        If an archive is missing or its hash differs.
    """
    if (directory := settings.mei.directory) is None:
        return
    check_tools(('7z',))
    for archive in settings.mei.archives:
        path = directory / archive.name
        if not await anyio.Path(path).is_file():
            msg = f'Missing `{path}`.'
            raise BuildError(msg)
        if (digest := await sha256(path)) != archive.sha256:
            msg = f'`{path}`: SHA-256 {digest} is not the pinned {archive.sha256}.'
            raise BuildError(msg)


async def read_bash_scripts(settings: Settings) -> list[str]:
    """
    Read the bash scripts appended to the interactive bash settings of the rescue system.

    Parameters
    ----------
    settings : Settings
        Settings with the list of scripts.

    Returns
    -------
    list[str]
        Contents of each script, in order.

    Raises
    ------
    BuildError
        If a script cannot be read.
    """
    scripts: list[str] = []
    for path in settings.image.bash.files:
        try:
            scripts.append(await anyio.Path(path).read_text(encoding='utf-8'))
        except OSError as e:
            msg = f'Cannot read bash script `{path}`: {e.strerror}.'
            raise BuildError(msg) from e
    return scripts


async def in_chroot(settings: Settings, script: str, *, capture: bool = False) -> str:
    """
    Run a shell script in the build chroot with a clean environment.

    Parameters
    ----------
    settings : Settings
        Settings with the chroot location.
    script : str
        Shell script.
    capture : bool
        Return standard output instead of showing it.

    Returns
    -------
    str
        Standard output when ``capture`` is set, otherwise an empty string.
    """
    args = ('chroot', str(settings.build.chroot), '/usr/bin/env', '-i', 'HOME=/root',
            f'TERM={os.environ.get("TERM", "linux")}', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
            '/bin/sh', '-c', script)
    if capture:
        return await output(*args)
    await run(*args)
    return ''


@asynccontextmanager
async def chroot_mounts(settings: Settings) -> AsyncGenerator[None]:
    """
    Mount ``/proc``, ``/sys``, ``/dev``, a ``/run`` tmpfs, and the output directory in the chroot.

    Everything is unmounted on exit, also after a failure.

    Parameters
    ----------
    settings : Settings
        Settings with the chroot and output locations.

    Yields
    ------
    None
        While mounted.
    """
    root = settings.build.chroot
    await anyio.Path(root / CHROOT_OUT[1:]).mkdir(mode=0o700, parents=True, exist_ok=True)
    targets = (root / 'proc', root / 'sys', root / 'dev', root / 'run', root / CHROOT_OUT[1:])
    try:
        await run('mount', '-t', 'proc', 'proc', str(targets[0]))
        for target, source in ((targets[1], '/sys'), (targets[2], '/dev')):
            await run('mount', '--rbind', source, str(target))
            await run('mount', '--make-rslave', str(target))
        await run('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', str(targets[3]))
        await run('mount', '--bind', str(settings.build.out_dir), str(targets[4]))
        yield
    finally:
        for target in reversed(targets):
            try:
                await run('umount', '-R', str(target))
            except CommandFailed:
                log.debug('`%s` was not mounted.', target)


async def _install(dest: Path, content: str | bytes, mode: int = 0o644) -> None:
    path = anyio.Path(dest)
    await path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    await path.write_bytes(content.encode() if isinstance(content, str) else content)
    await path.chmod(mode)


async def _install_optional(dest: Path, content: str | None, mode: int = 0o644) -> None:
    if content is None:
        await anyio.Path(dest).unlink(missing_ok=True)
    else:
        await _install(dest, content, mode)


async def _stage3(settings: Settings, stage3: str, gnupg_home: Path, *, fresh: bool) -> str:
    build_settings = settings.build
    root = anyio.Path(build_settings.chroot)
    if fresh:
        mounts = await output('findmnt', '--raw', '--noheadings', '--output', 'TARGET')
        if under := [
                m for m in mounts.splitlines() if Path(m).is_relative_to(build_settings.chroot)
        ]:
            msg = (f'Mounted under `{build_settings.chroot}`: {", ".join(under)}. '
                   'The chroot was not deleted.')
            raise BuildError(msg)
        log.info('Removing `%s` and `%s`.', build_settings.chroot, build_settings.out_dir)
        for path in (build_settings.chroot, build_settings.out_dir):
            await run('rm', '-rf', '--one-file-system', str(path))
    await anyio.Path(build_settings.work_dir).mkdir(mode=0o755, parents=True, exist_ok=True)
    await anyio.Path(build_settings.out_dir).mkdir(mode=0o700, parents=True, exist_ok=True)
    marker = root / _STAGE3_MARKER
    if await marker.is_file():
        have = (await marker.read_text(encoding='utf-8')).strip()
        if not have.startswith(f'stage3-{build_settings.stage3_flavour}-'):
            msg = (f'The chroot is from {have}, not {build_settings.stage3_flavour}. '
                   'Rebuild with --fresh.')
            raise BuildError(msg)
        log.info('Updating the existing chroot (%s).', have)
    else:
        name = stage3.rsplit('/', 1)[-1]
        archive = build_settings.work_dir / name
        signature = build_settings.work_dir / f'{name}.asc'
        for url, dest in ((stage3, archive), (f'{stage3}.asc', signature)):
            await download(f'{build_settings.mirror}/{url}',
                           dest,
                           idle_seconds=build_settings.http_timeout)
        await verify_release_signature(settings, gnupg_home, signature, archive)
        log.info('Extracting `%s`.', name)
        await run('rm', '-rf', str(build_settings.chroot))
        await root.mkdir(mode=0o755, parents=True)
        await run('tar', '-C', str(build_settings.chroot), '-xpf', str(archive),
                  '--xattrs-include=*.*', '--numeric-owner')
        await marker.write_text(f'{name}\n', encoding='utf-8')
        for path in (archive, signature):
            await anyio.Path(path).unlink()
        have = name
    profile = await (root / 'etc/portage/make.profile').readlink()
    if not str(profile).endswith(f'/profiles/{build_settings.profile}'):
        msg = f'The chroot profile is {profile}, not {build_settings.profile}.'
        raise BuildError(msg)
    return have


async def _configure_portage(settings: Settings) -> None:
    root = settings.build.chroot
    portage = settings.portage
    await _install(root / 'etc/portage/make.conf', render.make_conf(portage, os.cpu_count() or 1))
    for name, entries in (('package.accept_keywords', portage.package_accept_keywords),
                          ('package.license', portage.package_license), ('package.use',
                                                                         portage.package_use)):
        await _install(root / 'etc/portage' / name / 'tatsh-rescue', render.package_file(entries))
    await _install(root / 'etc/dracut.conf.d/tatsh-rescue.conf',
                   render.dracut_conf(settings.dracut))
    resolv = anyio.Path(root / 'etc/resolv.conf')
    if await resolv.is_symlink() or await resolv.exists():
        await resolv.unlink()
    # Portage fetches as the portage user. The copy must be world-readable.
    await _install(Path(resolv), await anyio.Path('/etc/resolv.conf').read_bytes())


async def _emerge(settings: Settings) -> None:
    portage = settings.portage
    await in_chroot(settings,
                    'emerge-webrsync --quiet && { ! command -v getuto >/dev/null || getuto; }')
    if portage.repositories:
        await in_chroot(settings, 'emerge --getbinpkg --noreplace --quiet-build=y dev-vcs/git')
        await _install(settings.build.chroot / 'etc/portage/repos.conf/tatsh-rescue.conf',
                       render.repos_conf(portage.repositories))
        names = ' '.join(shlex.quote(r.name) for r in portage.repositories)
        await in_chroot(settings, f'for r in {names}; do emaint sync --repo "$r" || exit 1; done')
    # Only the contents change. Portage expects root:portage ownership on this file.
    await anyio.Path(settings.build.chroot / 'var/lib/portage/world').write_text(''.join(
        f'{p}\n' for p in sorted(set(portage.packages))),
                                                                                 encoding='utf-8')
    await in_chroot(settings, 'emerge --getbinpkg --update --deep --newuse --quiet-build=y @world')
    await in_chroot(settings, 'emerge --depclean --with-bdeps=n --quiet')
    await in_chroot(settings, 'eselect news read all >/dev/null')
    await in_chroot(settings,
                    'rm -rf /var/tmp/portage/* /var/cache/distfiles/* /var/cache/binpkgs/*')


async def _install_tool(settings: Settings) -> None:
    requirements = ' '.join(shlex.quote(r) for r in runtime_requirements())
    await in_chroot(
        settings, f'python3 -m venv --clear {TOOL_PREFIX} && '
        f'{TOOL_PREFIX}/bin/pip install --quiet --disable-pip-version-check {requirements}')
    lib = anyio.Path(settings.build.chroot / TOOL_PREFIX[1:] / 'lib')
    sites = sorted([Path(p) async for p in lib.glob('python3*/site-packages')])
    if not sites:
        msg = f'No site-packages directory in `{lib}`.'
        raise BuildError(msg)
    site = sites[-1]
    source = Path(__file__).parent
    await anyio.to_thread.run_sync(
        lambda: shutil.copytree(source,
                                site / source.name,
                                dirs_exist_ok=True,
                                ignore=shutil.ignore_patterns('__pycache__')))
    await _install(settings.build.chroot / 'usr/local/bin/tatsh-rescue',
                   f'#!/bin/sh\nexec {TOOL_PREFIX}/bin/python -m tatsh_rescue "$@"\n', 0o755)
    await _install(settings.build.chroot / IMAGE_SETTINGS, settings.model_dump_json(indent=2))


async def _configure_rootfs(settings: Settings, bash_scripts: Iterable[str]) -> None:
    root = settings.build.chroot
    image = settings.image
    await _install(root / 'etc/hostname', f'{image.hostname}\n')
    await _install(root / 'etc/machine-id', b'', 0o444)
    await _install_optional(
        root / f'etc/systemd/system/getty@{image.autologin_tty}.service.d/autologin.conf',
        render.autologin_dropin(image))
    await _install_optional(root / 'etc/systemd/system/boot.mount.d/read-only.conf',
                            render.esp_read_only_dropin(image))
    await _install_optional(root / 'etc/systemd/system/rescue-ssh-keygen.service',
                            render.ssh_keygen_unit(image))
    await _install_optional(root / 'etc/ssh/ssh_config.d/50-tatsh-rescue.conf',
                            render.ssh_config(image.ssh_hosts))
    await _install_optional(root / 'etc/sysctl.d/50-tatsh-rescue.conf', render.sysctl_conf(image))
    await _install_optional(root / 'usr/local/bin/dig',
                            render.dig_wrapper() if image.dig_fallback else None, 0o755)
    await _install(root / 'etc/bash/bashrc.d/50-tatsh-rescue.bash',
                   render.bashrc(image.bash, bash_scripts))
    await _install(root / 'etc/profile.d/zz-tatsh-rescue.sh', render.LOGIN_HOOK)
    if await anyio.Path(settings.known_hosts.path).is_file():
        await _install(root / 'etc/ssh/ssh_known_hosts', await
                       anyio.Path(settings.known_hosts.path).read_bytes())
    else:
        log.warning(
            'No `%s`. The rescue system does not have preset SSH host keys (run tatsh-rescue '
            'known-hosts).', settings.known_hosts.path)
    enable = [*image.enable_services]
    if image.generate_ssh_host_keys:
        enable.append('rescue-ssh-keygen.service')
    await in_chroot(
        settings, f'systemctl enable {" ".join(map(shlex.quote, enable))} >/dev/null 2>&1; '
        f'systemctl disable {" ".join(map(shlex.quote, image.disable_services))} '
        '>/dev/null 2>&1 || :')
    resolv = anyio.Path(root / 'etc/resolv.conf')
    await resolv.unlink()
    await resolv.symlink_to('../run/systemd/resolve/stub-resolv.conf')


async def _install_mei(settings: Settings, tmp: Path) -> tuple[str, ...]:
    mei = settings.mei
    if mei.directory is None or not mei.archives:
        log.info('No Intel ME tools are configured.')
        return ()
    target = settings.build.chroot / 'opt/intel-me'
    await run('rm', '-rf', str(target))
    extracted = tmp / 'mei'
    for archive in mei.archives:
        await run('7z', 'x', '-y', '-bso0', '-bsp0', f'-o{extracted}',
                  str(mei.directory / archive.name))
        for item in archive.files:
            await _install(target / archive.target / item.target, await anyio.Path(
                extracted / item.source).read_bytes(), 0o755 if item.executable else 0o644)
    await _install(target / 'README', mei.readme)
    lines = [
        f'{await sha256(Path(path))}  ./{Path(path).relative_to(target)}\n'
        async for path in anyio.Path(target).rglob('*') if await path.is_file()
    ]
    await _install(target / 'SHA256SUMS', ''.join(
        sorted(lines, key=operator.itemgetter(slice(66, None)))))
    return tuple(a.description for a in mei.archives)


async def _kernel(settings: Settings) -> tuple[str, Path]:
    chroot = settings.build.chroot
    modules = anyio.Path(chroot / 'lib/modules')
    versions = sorted([p.name async for p in modules.iterdir() if await p.is_dir()],
                      key=lambda v: [int(x) if x.isdigit() else x for x in _DIGIT_RUNS.split(v)])
    if not versions:
        msg = 'No kernel modules in the chroot.'
        raise BuildError(msg)
    version = versions[-1]
    for candidate in (chroot / 'lib/modules' / version / 'vmlinuz',
                      chroot / 'boot' / f'vmlinuz-{version}',
                      chroot / 'usr/src' / f'linux-{version}' / 'arch/x86/boot/bzImage'):
        if await anyio.Path(candidate).is_file():
            return version, candidate
    msg = f'No kernel image for {version}.'
    raise BuildError(msg)


async def _initrd(settings: Settings, version: str) -> None:
    await in_chroot(settings,
                    f"dracut --force --quiet --kver '{version}' '{CHROOT_OUT}/initrd.img'")
    listing = await in_chroot(settings, f"lsinitrd '{CHROOT_OUT}/initrd.img'", capture=True)
    paths = {line.rsplit(' ', 1)[-1] for line in listing.splitlines()}
    if missing := [p for p in _INITRD_REQUIRED if p not in paths]:
        msg = f'The initrd lacks {", ".join(missing)} (systemd needs cryptsetup support).'
        raise BuildError(msg)
    if found := sorted({what for path, what in _INITRD_FORBIDDEN.items() if path in paths}):
        msg = f'The initrd includes {", ".join(found)} (dracut omit_modules).'
        raise BuildError(msg)


async def _root_image(settings: Settings, tmp: Path) -> tuple[str, int]:
    out = settings.build.out_dir
    image = settings.image
    for name in ('root.squashfs', 'verity.img'):
        await anyio.Path(out / name).unlink(missing_ok=True)
    await _install(out / 'squashfs-exclude', ''.join(f'{p}\n' for p in image.root_exclude))
    try:
        await in_chroot(
            settings,
            f"mksquashfs / '{CHROOT_OUT}/root.squashfs' -noappend -comp zstd -quiet -wildcards "
            f"-ef '{CHROOT_OUT}/squashfs-exclude'")
    finally:
        await anyio.Path(out / 'squashfs-exclude').unlink(missing_ok=True)
    entries = parse_listing((await in_chroot(settings,
                                             f"unsquashfs -lln -d / '{CHROOT_OUT}/root.squashfs'",
                                             capture=True)).splitlines())
    if bad := list(forbidden_paths(entries, image.root_forbidden)):
        msg = f'root.squashfs has forbidden paths: {", ".join(bad[:20])}.'
        raise BuildError(msg)
    if dead := list(dead_links(entries, set(image.deadlinks_allowed))):
        msg = f'root.squashfs has dangling symbolic links: {", ".join(dead[:20])}.'
        raise BuildError(msg)
    log.info('root.squashfs has %d paths, without forbidden paths or dangling links.', len(entries))
    if (await anyio.Path(settings.build.chroot / 'etc/machine-id').stat()).st_size:
        msg = 'The chroot has a machine ID; every copy of the image would share it.'
        raise BuildError(msg)
    size = (await anyio.Path(out / 'root.squashfs').stat()).st_size
    if size >= (limit := settings.drives.root_size_mib) * _MIB:
        msg = f'root.squashfs is {size} bytes; the root partition has {limit} MiB.'
        raise BuildError(msg)
    hash_file = tmp / 'roothash'
    await output('veritysetup', 'format', str(out / 'root.squashfs'), str(out / 'verity.img'),
                 f'--root-hash-file={hash_file}')
    return (await anyio.Path(hash_file).read_text(encoding='utf-8')).strip(), size


async def _esp(settings: Settings, version: str, kernel: Path, root_hash: str) -> None:
    out = settings.build.out_dir
    esp = out / 'esp'
    image = settings.image
    await run('rm', '-rf', str(esp))
    key = str(settings.secure_boot.signing_key)
    crt = str(settings.secure_boot.signing_certificate)
    for directory in ('EFI/BOOT', 'EFI/systemd', 'EFI/Linux', 'loader/entries'):
        await anyio.Path(esp / directory).mkdir(mode=0o755, parents=True)
    await run('ukify', 'build', '--config=/dev/null', f'--linux={kernel}',
              f'--initrd={out / "initrd.img"}', f'--uname={version}',
              f'--os-release=@{settings.build.chroot / "etc/os-release"}',
              f'--cmdline=roothash={root_hash} {image.kernel_cmdline}', '--signtool=sbsign',
              f'--secureboot-private-key={key}', f'--secureboot-certificate={crt}',
              f'--output={esp / "EFI/Linux" / image.uki_name}')
    boot = esp / 'EFI/BOOT/BOOTX64.EFI'
    await run('sbsign', '--key', key, '--cert', crt, '--output', str(boot),
              str(settings.secure_boot.systemd_boot))
    await _install(esp / 'EFI/systemd/systemd-bootx64.efi', await anyio.Path(boot).read_bytes())
    await _install(esp / 'loader/loader.conf', render.loader_conf(image))
    memtests = sorted([
        Path(p) async for p in anyio.Path(settings.build.chroot / 'boot').rglob('memtest*.efi*')
        if await p.is_file()
    ])
    if image.memtest:
        if memtests:
            memtest = esp / 'EFI/memtest86+/memtest.efi'
            await anyio.Path(memtest.parent).mkdir(mode=0o755)
            await run('sbsign', '--key', key, '--cert', crt, '--output', str(memtest),
                      str(memtests[0]))
            await _install(esp / 'loader/entries/memtest.conf', render.memtest_entry())
        else:
            log.warning('The chroot does not have a memtest86+ EFI image. '
                        'The drive does not get a memtest entry.')
    async for efi in anyio.Path(esp).rglob('*'):
        if efi.suffix.lower() == '.efi' and await efi.is_file():
            try:
                await output('sbverify', '--cert', crt, str(efi), quiet=True)
            except CommandFailed as e:
                msg = f'`{efi}` does not verify against `{crt}`.'
                raise BuildError(msg) from e


async def _sums(settings: Settings) -> None:
    out = anyio.Path(settings.build.out_dir)
    lines = [
        f'{await sha256(Path(out / name))}  {name}\n' for name in ('root.squashfs', 'verity.img')
    ]
    lines.extend([
        f'{await sha256(Path(path))}  {path.relative_to(out)}\n'
        async for path in (out / 'esp').rglob('*') if await path.is_file()
    ])
    await (out / 'SHA256SUMS').write_text(''.join(
        sorted(lines, key=operator.itemgetter(slice(66, None)))),
                                          encoding='utf-8')


async def _check_and_find_stage3(settings: Settings, session: niquests.AsyncSession, tmp: Path,
                                 gnupg_home: Path) -> tuple[str, list[str], str]:
    if is_frozen():
        msg = 'The single-file program cannot build the rescue system. Use an installed copy.'
        raise BuildError(msg)
    with step('Check the tools, the signing key, the bash scripts, and the Intel ME archives'):
        check_tools(REQUIRED_TOOLS)
        subject = await signer_subject(settings)
        log.info('Signing with %s.', subject)
        bash_scripts = await read_bash_scripts(settings)
        await check_mei_archives(settings)
    await anyio.Path(gnupg_home).mkdir(mode=0o700)
    with step('Find the latest stage3'):
        await output('gpg',
                     '--batch',
                     '--quiet',
                     '--import',
                     str(settings.build.release_keyring),
                     env={'GNUPGHOME': str(gnupg_home)},
                     quiet=True)
        stage3 = await latest_stage3(settings, session, gnupg_home, tmp)
        log.info('The latest stage3 is %s.', stage3)
    return subject, bash_scripts, stage3


async def rehearse_build(settings: Settings,
                         session: niquests.AsyncSession,
                         *,
                         fresh: bool = False) -> list[str]:
    """
    Run the checks of a build and describe its steps without changing anything.

    The tools, the signing key, the bash scripts, and the Intel ME archives are checked, and the
    latest stage3 is found and its signature verified. Must run as root.

    Parameters
    ----------
    settings : Settings
        Settings.
    session : niquests.AsyncSession
        HTTP session for the stage3 list (may cache).
    fresh : bool
        Describe a build that starts from a new stage3.

    Returns
    -------
    list[str]
        The steps a build would run.

    Raises
    ------
    BuildError
        If a tool, the signing key, a bash script, an Intel ME archive, or the stage3 list is
        missing or does not verify.
    """  # ruff: ignore[docstring-extraneous-exception]
    build_settings = settings.build
    async with anyio.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        subject, _, stage3 = await _check_and_find_stage3(settings, session, tmp, tmp / 'gnupg')
    marker = anyio.Path(build_settings.chroot) / _STAGE3_MARKER
    have = (None if fresh or not await marker.is_file() else
            (await marker.read_text(encoding='utf-8')).strip())
    if have is not None and not have.startswith(f'stage3-{build_settings.stage3_flavour}-'):
        log.warning('The chroot is from %s, not %s. Applying needs --fresh.', have,
                    build_settings.stage3_flavour)
    portage = settings.portage
    repositories = ', '.join(r.name for r in portage.repositories)
    synced = f', then sync {repositories}' if repositories else ''
    mei = f', with the Intel ME tools from {d}' if (d := settings.mei.directory) else ''
    delete = (
        f'Delete {build_settings.chroot} and {build_settings.out_dir} (refused while anything is '
        'mounted under the chroot).')
    chroot = (f'Update the existing chroot ({have}).' if have is not None else
              f'Download and verify {stage3}, then extract it to {build_settings.chroot}.')
    return [
        *((delete,) if fresh else ()), chroot,
        f'Configure Portage and dracut in the chroot, and run emerge-webrsync and getuto{synced}.',
        ('Emerge @world with --getbinpkg --update --deep --newuse: '
         f'{" ".join(sorted(set(portage.packages)))}.'),
        (f'Configure the rescue system (hostname {settings.image.hostname}, systemd services, '
         f'bash settings and scripts, SSH settings and known hosts, and this program){mei}.'),
        ('Build the initrd with dracut, the root image with mksquashfs and veritysetup, and '
         f'the unified kernel image with ukify, signed with {subject}.'),
        ('Write root.squashfs, verity.img, esp/, manifest.json, and SHA256SUMS to '
         f'{build_settings.out_dir}.')
    ]


async def build(settings: Settings,
                session: niquests.AsyncSession,
                *,
                fresh: bool = False) -> Manifest:
    """
    Build the rescue system into the output directory of the build settings.

    Must run as root.

    Parameters
    ----------
    settings : Settings
        Settings.
    session : niquests.AsyncSession
        HTTP session for the stage3 list (may cache).
    fresh : bool
        Delete the chroot and output first and start from a new stage3.

    Returns
    -------
    Manifest
        The manifest of the build.

    Raises
    ------
    BuildError
        If a tool, the signing key, a bash script, an Intel ME archive, the stage3, or a built file
        is missing or does not verify.
    """  # ruff: ignore[docstring-extraneous-exception]
    async with anyio.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        gnupg_home = tmp / 'gnupg'
        subject, bash_scripts, stage3 = await _check_and_find_stage3(settings, session, tmp,
                                                                     gnupg_home)
        with step('Prepare the chroot'):
            have = await _stage3(settings, stage3, gnupg_home, fresh=fresh)
            await _configure_portage(settings)
        async with chroot_mounts(settings):
            with step('Install and update packages'):
                await _emerge(settings)
            with step('Configure the rescue system'):
                await _install_tool(settings)
                await _configure_rootfs(settings, bash_scripts)
                intel_me = await _install_mei(settings, tmp)
            with step('Build the initrd'):
                version, kernel = await _kernel(settings)
                log.info('Kernel %s: `%s`.', version, kernel)
                await _initrd(settings, version)
            with step('Build and check the root image'):
                root_hash, size = await _root_image(settings, tmp)
        uuids = partition_uuids(root_hash)
        with step('Sign the boot files'):
            await _esp(settings, version, kernel, root_hash)
    manifest = Manifest(built=datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ'),
                        intel_me=intel_me,
                        kernel=version,
                        root_hash=root_hash,
                        root_size=size,
                        root_uuid=uuids.root,
                        signer=subject,
                        stage3=have,
                        verity_uuid=uuids.verity)
    await (anyio.Path(settings.build.out_dir) / 'manifest.json').write_text(
        manifest.model_dump_json(indent=2) + '\n', encoding='utf-8')
    await _sums(settings)
    return manifest
