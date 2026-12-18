"""Command line interface."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import timedelta
from functools import wraps
from pathlib import Path
from typing import TYPE_CHECKING, Any, ParamSpec
import json
import logging
import os
import shlex
import sys

from bascom import setup_logging
from niquests_cache import cached_session
from pydantic import ValidationError
import anyio
import click
import niquests

from .build import IMAGE_SETTINGS, build, read_manifest, rehearse_build
from .bundle import build_bundle
from .config import APP_NAME, CONFIG_PATH, ConfigError, Settings, load_settings
from .devices import Drive, block_devices, find_drive, has_rescue_layout, usb_drives
from .dig import DigUnsupported, parse_dig, short_answers
from .errors import RescueError
from .knownhosts import write_known_hosts
from .privilege import run_as_root
from .progress import DisplayHandler, ProgressDisplay, reporting, step
from .rescue import (
    close_vault,
    host_key_fingerprints,
    load_vault,
    offer_login,
    open_vault,
    selftest,
    sshd_running,
    start_login,
)
from .secureboot import append_kek, enrolled_fingerprints, find_private_keys, generate_keys, reset
from .signals import interruptible
from .sshkey import create_key
from .sync import sync_vault
from .system import completed, is_root
from .update import update
from .vault import mount_vault, store_passphrase, unmount_vault
from .vm import boot_and_test
from .write import attach_test_image, rehearse_write, write_drive

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine, Generator, Iterable

    from .typing import SettingsSection

__all__ = ('IMAGE_SETTINGS_PATH', 'main')

_P = ParamSpec('_P')

IMAGE_SETTINGS_PATH = Path('/') / IMAGE_SETTINGS
"""Settings installed in the rescue system, used when there is no configuration file.

:meta hide-value:
"""

_STDERR_FD = 2
_YES = frozenset({'Y', 'y', 'yes'})
_DIG_RESOLVE_FAILED_STATUS = 9
_DIG_USAGE_STATUS = 2


def _setup_logging(*, debug: bool) -> None:
    setup_logging(debug=debug, loggers={'niquests_cache': {}, 'tatsh_rescue': {}})


@contextmanager
def _progress(*, enabled: bool) -> Generator[None]:
    """
    Draw the step checklist on standard error while the command runs.

    Log messages go to the display instead of the console handler meanwhile.

    Parameters
    ----------
    enabled : bool
        Whether to draw it.

    Yields
    ------
    None
        While the command runs.
    """
    if not enabled:
        yield
        return
    root = logging.getLogger()
    handlers = root.handlers[:]
    with ProgressDisplay() as display, reporting(display):
        handler = DisplayHandler(display)
        handler.setFormatter(next((h.formatter for h in handlers), None))
        root.handlers = [handler]
        try:
            yield
        finally:
            root.handlers = handlers


def _async_command(
    *,
    progress: bool = False
) -> Callable[[Callable[_P, Coroutine[None, None, None]]], Callable[_P, None]]:
    """
    Run an async command and report expected failures without a traceback.

    Parameters
    ----------
    progress : bool
        Draw the step checklist when standard error is a terminal and debug logging is off.

    Returns
    -------
    Callable[[Callable[_P, Coroutine[None, None, None]]], Callable[_P, None]]
        Decorator that makes a synchronous function for Click.
    """
    def decorator(fn: Callable[_P, Coroutine[None, None, None]]) -> Callable[_P, None]:
        @wraps(fn)
        def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> None:
            ctx = click.get_current_context()
            enabled = progress and os.isatty(_STDERR_FD) and not ctx.find_root().params.get('debug')
            try:
                with _progress(enabled=enabled):
                    anyio.run(lambda: interruptible(fn(*args, **kwargs)))
            except (RescueError, niquests.HTTPError) as e:
                click.echo(f'Error: {e}', err=True)
                raise click.exceptions.Exit(1) from e

        return wrapper

    return decorator


def _load(config: Path | None, settings_json: Path | None) -> Settings:
    """
    Load settings for the command line.

    Parameters
    ----------
    config : Path | None
        Configuration file from ``--config``.
    settings_json : Path | None
        Resolved settings handed over by a non-root process.

    Returns
    -------
    Settings
        The settings.

    Raises
    ------
    click.exceptions.Exit
        With status 1 after printing the problem, if the settings are invalid.
    """
    try:
        if settings_json is None and config is None and not CONFIG_PATH.is_file():
            settings_json = IMAGE_SETTINGS_PATH if IMAGE_SETTINGS_PATH.is_file() else None
        if settings_json is not None:
            return Settings.model_validate_json(settings_json.read_text(encoding='utf-8'))
        return load_settings(config)
    except (ConfigError, OSError, ValidationError) as e:
        click.echo(f'Error: {e}', err=True)
        raise click.exceptions.Exit(1) from e


def _settings(ctx: click.Context, section: SettingsSection = '', **values: object) -> Settings:
    return ctx.ensure_object(Settings).updated(section, **values)


async def _as_root_if_needed(ctx: click.Context, settings: Settings) -> None:
    """
    Run this command again as root when the process is not root.

    Parameters
    ----------
    ctx : click.Context
        Context of the command.
    settings : Settings
        Settings to hand over.

    Raises
    ------
    click.exceptions.Exit
        With the exit status of the root process, when one was started.
    """
    if not is_root():
        raise click.exceptions.Exit(await run_as_root(settings,
                                                      sys.argv[1:],
                                                      debug=ctx.find_root().params['debug']))


def _require_root() -> None:
    if not is_root():
        msg = 'This command must run as root.'
        raise RescueError(msg)


def _enable_debug(
        ctx: click.Context,
        _: click.Parameter,
        value: bool  # ruff: ignore[boolean-annotated-positional-parameter]
) -> None:
    if value:
        ctx.find_root().params['debug'] = True
        _setup_logging(debug=True)


def _add_debug_option(command: click.Command) -> None:
    if not any(param.name == 'debug' for param in command.params):
        command.params.append(
            click.Option(('-d', '--debug'),
                         callback=_enable_debug,
                         expose_value=False,
                         help='Enable debug level logging.',
                         is_flag=True))


class _DebugCommand(click.Command):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        _add_debug_option(self)


class _DebugGroup(click.Group):
    command_class = _DebugCommand
    group_class = type

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        _add_debug_option(self)


@click.group(cls=_DebugGroup, context_settings={'help_option_names': ('-h', '--help')})
@click.option(
    '-c',
    '--config',
    help='Configuration file (defaults to config.toml in the user configuration directory).',
    type=click.Path(dir_okay=False, path_type=Path))
@click.option('-d', '--debug', help='Enable debug level logging.', is_flag=True)
@click.option('--settings-json',
              hidden=True,
              type=click.Path(dir_okay=False, exists=True, path_type=Path))
@click.pass_context
def main(ctx: click.Context,
         config: Path | None = None,
         settings_json: Path | None = None,
         *,
         debug: bool = False) -> None:
    """Build, write, maintain, and test a signed Gentoo rescue drive."""
    _setup_logging(debug=debug)
    ctx.obj = _load(config, settings_json)


@main.command('config')
@click.pass_context
def config_command(ctx: click.Context) -> None:
    """Show the settings in effect, as JSON."""
    click.echo(
        json.dumps(ctx.ensure_object(Settings).model_dump(mode='json'), indent=2, sort_keys=True))


@main.command('drives')
@click.pass_context
@_async_command()
async def drives_command(ctx: click.Context) -> None:
    """List USB drives. Drives with the rescue layout are marked with an asterisk."""
    settings = _settings(ctx)
    if not (drives := list(usb_drives(await block_devices()))):
        click.echo('No USB drives are plugged in.')
    for drive in drives:
        mark = '*' if has_rescue_layout(drive, settings.drives) else ' '
        labels = ', '.join(sorted(drive.partitions)) or 'no GPT partition names'
        click.echo(f'{mark} {drive.serial}  {drive.device}  {drive.size // 1024**3} GiB  {labels}')


def _echo_rehearsal(steps: Iterable[str], action: str) -> None:
    for line in steps:
        click.echo(f'[dry-run] {line}')
    click.echo(f'Rehearsal finished. Run with --apply to {action}.')


@main.command('build')
@click.option('--apply', is_flag=True, help='Build. Otherwise only check and list the steps.')
@click.option('--fresh',
              is_flag=True,
              help='Delete the chroot and output and start from a new stage3.')
@click.option('--no-cache', is_flag=True, help='Do not use the HTTP cache for the stage3 list.')
@click.option('--work-dir',
              help='Build directory (root/ is the chroot, out/ the result).',
              type=click.Path(file_okay=False, path_type=Path))
@click.pass_context
@_async_command(progress=True)
async def build_command(ctx: click.Context,
                        work_dir: Path | None = None,
                        *,
                        apply: bool = False,
                        fresh: bool = False,
                        no_cache: bool = False) -> None:
    """
    Build the rescue system and sign it with the recovery key.

    Without --apply, the checks run, the latest stage3 is found, and the steps are listed. Runs as
    root (through sudo when started as another user). A later build reuses the chroot.
    """
    settings = _settings(ctx, 'build', work_dir=work_dir)
    await _as_root_if_needed(ctx, settings)
    async with cached_session(aio=True,
                              app_name=APP_NAME,
                              expire_after=timedelta(minutes=10),
                              no_cache=no_cache) as session:
        if not apply:
            _echo_rehearsal(await rehearse_build(settings, session, fresh=fresh), 'build')
            return
        manifest = await build(settings, session, fresh=fresh)
    click.echo(f'Built {manifest.stage3} with kernel {manifest.kernel}.')
    click.echo(f'Root hash {manifest.root_hash} ({manifest.root_size} bytes).')
    click.echo(f'Output is in {settings.build.out_dir}.')


def _confirm_erase(drive: Drive) -> bool:
    click.echo(f'{drive.device} ({drive.serial}) does not have the rescue layout.', err=True)
    typed = click.prompt(f'Type the serial number {drive.serial} to erase it', default='')
    return bool(typed == drive.serial)


_DRIVE_ARGUMENT = click.argument('drive', required=False)


def _check_image_or_drive(drive: str | None, *, image: bool) -> None:
    if image and drive is not None:
        msg = 'Give DRIVE or --image, not both.'
        raise click.UsageError(msg)


@main.command('write')
@_DRIVE_ARGUMENT
@click.option('--apply', is_flag=True, help='Write. Otherwise only check and list the steps.')
@click.option('--image', is_flag=True, help='Write the test image instead of a drive.')
@click.pass_context
@_async_command(progress=True)
async def write_command(ctx: click.Context,
                        drive: str | None = None,
                        *,
                        apply: bool = False,
                        image: bool = False) -> None:
    """
    Write the last build to DRIVE (a serial number or a device) or to the test image.

    Without DRIVE, the USB drive with the rescue layout is used. A drive with the rescue layout is
    updated and its vault is not changed. Any other drive is erased after its serial number is
    typed, and a new vault passphrase is prompted for. Without --apply, the drive is checked and
    the steps are listed. Runs as root.
    """
    _check_image_or_drive(drive, image=image)
    settings = _settings(ctx)
    await _as_root_if_needed(ctx, settings)
    if not apply:
        if not image:
            steps = await rehearse_write(settings, await find_drive(settings.drives, drive))
        elif not await anyio.Path(settings.vm.test_image).exists():
            steps = await rehearse_write(settings, None, image=True)
        else:
            async with attach_test_image(settings, read_only=True) as found:
                steps = await rehearse_write(settings, found, image=True)
        _echo_rehearsal(steps, 'write')
        return
    if image:
        async with attach_test_image(settings) as found:
            manifest = await write_drive(settings, found, _confirm_erase, image=True)
    else:
        found = await find_drive(settings.drives, drive)
        manifest = await write_drive(settings, found, _confirm_erase)
    click.echo(
        f'{found.serial} has the build of {manifest.built} (root hash {manifest.root_hash}).')


@main.command('sync-vault')
@_DRIVE_ARGUMENT
@click.option('--apply',
              is_flag=True,
              help='Copy into the vault. Otherwise only list what would be copied.')
@click.option(
    '--host-files-dir',
    help='Directory saved under <host>/stuff (sync-vault.host-files-vault-dir) in the vault.',
    type=click.Path(file_okay=False, path_type=Path))
@click.option('--shared-dir',
              help='Directory merged into the vault root (shared keys).',
              type=click.Path(file_okay=False, path_type=Path))
@click.option('--image', is_flag=True, help='Save into the vault of the test image.')
@click.option('--wallet-user', help='Desktop user whose KWallet has the Wi-Fi passwords.')
@click.pass_context
@_async_command(progress=True)
async def sync_vault_command(ctx: click.Context,
                             drive: str | None = None,
                             host_files_dir: Path | None = None,
                             shared_dir: Path | None = None,
                             wallet_user: str | None = None,
                             *,
                             apply: bool = False,
                             image: bool = False) -> None:
    """
    Save the recovery material of this machine into the vault of DRIVE or of the test image.

    LUKS headers, partition tables, Secure Boot variables, the etckeeper history, SSH host keys,
    selected /etc files, and Wi-Fi profiles are copied. Files in the vault are never deleted.
    Without --apply, the vault is opened read-only and the changes are only listed. Runs as root.
    """
    settings = _settings(ctx,
                         'sync_vault',
                         host_files_dir=host_files_dir,
                         shared_dir=shared_dir,
                         wallet_user=wallet_user)
    _check_image_or_drive(drive, image=image)
    await _as_root_if_needed(ctx, settings)
    if image:
        async with attach_test_image(settings, read_only=not apply) as found:
            await sync_vault(settings, found, apply=apply)
    else:
        await sync_vault(settings, await find_drive(settings.drives, drive), apply=apply)


@main.command('known-hosts')
@click.option('--source',
              default=Path('~/.ssh/known_hosts').expanduser(),
              help='Known hosts file with trusted keys.',
              show_default='~/.ssh/known_hosts',
              type=click.Path(dir_okay=False, exists=True, path_type=Path))
@click.pass_context
@_async_command()
async def known_hosts_command(ctx: click.Context, source: Path) -> None:
    """Write the SSH known hosts file that the next build installs on the rescue system."""
    settings = _settings(ctx)
    count = await write_known_hosts(settings, source)
    click.echo(f'Wrote {count} keys to {settings.known_hosts.path}.')


@main.command('bundle')
@click.option('--force', is_flag=True, help='Build even when the program is current.')
@click.pass_context
@_async_command(progress=True)
async def bundle_command(ctx: click.Context, *, force: bool = False) -> None:
    """
    Build this program into one file that sync-vault copies into the vault.

    PyInstaller builds it with a uv-managed Python, and staticx links it statically, so it runs on
    other Linux systems without Python or a matching C library. A program built from the same
    source is kept. Runs as your user.
    """
    program, built = await build_bundle(_settings(ctx), force=force)
    click.echo(f'Built {program}.' if built else f'{program} is current.')


@main.command('ssh-key')
@click.argument('directory', required=False, type=click.Path(file_okay=False, path_type=Path))
@click.option('--apply', is_flag=True, help='Create the key and write the public key files.')
@click.pass_context
@_async_command()
async def ssh_key_command(ctx: click.Context,
                          directory: Path | None = None,
                          *,
                          apply: bool = False) -> None:
    """
    Create the SSH key of the rescue drive in DIRECTORY (defaults to the shared directory).

    The key gets its own passphrase and is copied into the vault by sync-vault. An existing key is
    not replaced, and its public half is exported again. Without --apply, only the changes are
    listed. Runs as root.
    """
    settings = _settings(ctx)
    await _as_root_if_needed(ctx, settings)
    key = await create_key(settings, directory, apply=apply)
    for line in key.steps:
        click.echo(f'[dry-run] {line}')
    if key.public_key is not None:
        click.echo(key.public_key)
        click.echo(key.fingerprint)
        click.echo('Add the public key to ~/.ssh/authorized_keys on each machine.')
    if not apply:
        click.echo('Rehearsal finished. Run with --apply to write.')


@main.command('update')
@_DRIVE_ARGUMENT
@click.option('--apply', is_flag=True, help='Build and write. Otherwise each step rehearses.')
@click.option('--fresh',
              is_flag=True,
              help='Delete the chroot and output and start from a new stage3.')
@click.option('--image', is_flag=True, help='Write the test image instead of a drive.')
@click.option('--skip-build', is_flag=True, help='Write the last build without building.')
@click.option('--sync-vault', 'sync_', is_flag=True, help='Also save this machine into the vault.')
@click.pass_context
@_async_command()
async def update_command(ctx: click.Context,
                         drive: str | None = None,
                         *,
                         apply: bool = False,
                         fresh: bool = False,
                         image: bool = False,
                         skip_build: bool = False,
                         sync_: bool = False) -> None:
    """
    Build, then write DRIVE (by default the USB drive with the rescue layout) or the test image.

    The test machine is powered off first. Steps that need root run through sudo. Without
    --apply, each step rehearses.
    """
    _check_image_or_drive(drive, image=image)
    serial = await update(_settings(ctx),
                          drive,
                          apply=apply,
                          debug=ctx.find_root().params['debug'],
                          fresh=fresh,
                          image=image,
                          skip_build=skip_build,
                          sync=sync_)
    click.echo(
        f'Updated {serial}.' if apply else f'Rehearsal of {serial} finished. Run with --apply.')


@main.group('vault')
def vault_group() -> None:
    """Open, mount, and close the vault of the rescue drive on this machine."""


@vault_group.command('mount')
@_DRIVE_ARGUMENT
@click.option('--keyring/--no-keyring',
              'use_keyring',
              default=None,
              help='Read the passphrase from the keyring when one is stored.')
@click.option('--mount-point',
              help='Where the vault is mounted.',
              type=click.Path(file_okay=False, path_type=Path))
@click.option('-r', '--read-only', help='Open and mount the vault read-only.', is_flag=True)
@click.pass_context
@_async_command()
async def vault_mount_command(ctx: click.Context,
                              drive: str | None = None,
                              mount_point: Path | None = None,
                              *,
                              read_only: bool = False,
                              use_keyring: bool | None = None) -> None:
    """Open and mount the vault of DRIVE (a serial number or a device)."""
    settings = _settings(ctx,
                         'drives',
                         passphrase_from_keyring=use_keyring,
                         vault_mount=mount_point)
    target = await mount_vault(settings,
                               await find_drive(settings.drives, drive),
                               read_only=read_only)
    click.echo(target)


@vault_group.command('unmount')
@_DRIVE_ARGUMENT
@click.option('--mount-point',
              help='Where the vault is mounted.',
              type=click.Path(file_okay=False, path_type=Path))
@click.pass_context
@_async_command()
async def vault_unmount_command(ctx: click.Context,
                                drive: str | None = None,
                                mount_point: Path | None = None) -> None:
    """
    Unmount and close the vault.

    The mapping mounted at the mount point is closed. Give DRIVE to close the vault of that drive
    when it is open but not mounted.
    """
    settings = _settings(ctx, 'drives', vault_mount=mount_point)
    found = None if drive is None else await find_drive(settings.drives, drive)
    await unmount_vault(settings, found)


@vault_group.command('store-passphrase')
@click.pass_context
@_async_command()
async def vault_store_passphrase_command(ctx: click.Context) -> None:
    """
    Store the vault passphrase in the keyring.

    The passphrase is prompted for twice and is not echoed. ``vault mount`` uses it with
    ``--keyring`` or when ``drives.passphrase-from-keyring`` is set.
    """
    settings = _settings(ctx)
    passphrase = click.prompt('Vault passphrase', confirmation_prompt=True, hide_input=True)
    await store_passphrase(settings, passphrase)
    drives = settings.drives
    click.echo(
        f'Stored in the keyring (service {drives.keyring_service}, user {drives.keyring_username}).'
    )


@main.group('secureboot')
def secureboot_group() -> None:
    """Create the shared Secure Boot keys and move a machine to them."""


@secureboot_group.command('keys')
@click.argument('directory', required=False, type=click.Path(file_okay=False, path_type=Path))
@click.option('--apply', is_flag=True, help='Create the keys in DIRECTORY.')
@click.pass_context
@_async_command()
async def secureboot_keys_command(ctx: click.Context,
                                  directory: Path | None = None,
                                  *,
                                  apply: bool = False) -> None:
    """
    Create the shared keys in DIRECTORY (defaults to the shared directory of the sync settings).

    Existing keys are not replaced. Without --apply, the keys are created in a temporary copy of
    DIRECTORY. Runs as root.
    """
    settings = _settings(ctx)
    await _as_root_if_needed(ctx, settings)
    for check in await generate_keys(settings,
                                     directory or settings.sync_vault.shared_dir,
                                     apply=apply):
        click.echo(f'{check.path}: {check.subject} ({check.fingerprint})')
    if not apply:
        click.echo('Rehearsal finished. Run with --apply to create the keys.')


@secureboot_group.command('reset')
@click.argument('vault', type=click.Path(file_okay=False, exists=True, path_type=Path))
@click.option('--apply', is_flag=True, help='Write the vault and the firmware variables.')
@click.option('--host', help='Directory name of this machine in the vault.')
@click.pass_context
@_async_command(progress=True)
async def secureboot_reset_command(ctx: click.Context,
                                   vault: Path,
                                   host: str | None = None,
                                   *,
                                   apply: bool = False) -> None:
    """
    Move this machine to the shared keys in VAULT. Run it again after each step.

    Without --apply, the steps are rehearsed in a temporary directory. Runs as root.
    """
    settings = _settings(ctx)
    await _as_root_if_needed(ctx, settings)
    with step('Apply the shared Secure Boot keys' if apply else 'Rehearse the key reset'):
        phase = await reset(settings, vault, apply=apply, host=host)
    match phase:
        case 'done':
            click.echo('Done. Reboot, type the LUKS passphrase once, then enrol the TPM again.')
        case 'dumped':
            click.echo('Saved the current keys. Continue in firmware setup, then run this again.')
        case _:
            click.echo('Rehearsal finished. Run with --apply to write.')


@secureboot_group.command('append-kek')
@click.argument('pk_key', type=click.Path(dir_okay=False, path_type=Path))
@click.option('--apply', is_flag=True, help='Write the signed update to the key exchange key.')
@click.option('--certificate',
              help='Name of the certificate in secure-boot.extra-kek (default is '
              'secure-boot.append-kek).')
@click.pass_context
@_async_command(progress=True)
async def secureboot_append_kek_command(ctx: click.Context,
                                        pk_key: Path,
                                        certificate: str | None = None,
                                        *,
                                        apply: bool = False) -> None:
    """
    Append a pinned certificate to the key exchange key, signed with PK_KEY.

    PK_KEY is the PEM private key of the platform key enrolled on this machine. The existing
    entries are not changed. Without --apply, the signed update is built and discarded. Runs as
    root.
    """
    settings = _settings(ctx)
    await _as_root_if_needed(ctx, settings)
    with step('Append to the key exchange key' if apply else 'Rehearse appending to the key '
              'exchange key'):
        result = await append_kek(settings, pk_key, certificate, apply=apply)
    match result.phase:
        case 'present':
            click.echo('The key exchange key already includes the certificate.')
        case 'rehearsed':
            click.echo('Rehearsal finished. Run with --apply to write.')
        case _:
            click.echo(f'KEK grew from {result.before} to {result.after} bytes. PCR 7 changed. '
                       'Reboot, type the LUKS passphrase once, then enrol the TPM again.')


@secureboot_group.command('find-keys')
@click.argument('roots', nargs=-1, type=click.Path(file_okay=False, path_type=Path))
@click.pass_context
@_async_command(progress=True)
async def secureboot_find_keys_command(ctx: click.Context, roots: tuple[Path, ...]) -> None:
    """
    Search ROOTS (defaults to /) for the private keys of the enrolled certificates.

    Only btrfs and vfat file systems are searched. Runs as root.
    """
    settings = _settings(ctx)
    await _as_root_if_needed(ctx, settings)
    enrolled = await enrolled_fingerprints(settings)
    click.echo('These are the enrolled certificates:')
    for fingerprint, label in enrolled:
        click.echo(f'{fingerprint}  {label}')
    with step('Search for private keys'):
        found = await find_private_keys(roots or (Path('/'),), enrolled)
    click.echo(f'{len(found)} PEM private key files.')
    for key in found:
        match key.fingerprint, key.enrolled:
            case None, _:
                click.echo(
                    f'ENCRYPTED OR UNREADABLE  {key.path}  (try `openssl pkey -in FILE -pubout '
                    '-outform DER | sha256sum`)')
            case fingerprint, (_, *_) as labels:
                click.echo(f'MATCH  {fingerprint}  {key.path}  <- {"; ".join(labels)}')
            case _:
                click.echo(f'       {key.fingerprint}  {key.path}')
    matched = sum(1 for key in found if key.enrolled)
    click.echo(
        f'{matched} files match an enrolled key. PK and KEK matter. db is the signing key of the '
        'UKI.')


@main.group('vm')
def vm_group() -> None:
    """Test the rescue drive or the test image in a QEMU or VirtualBox machine."""


@vm_group.command('test')
@_DRIVE_ARGUMENT
@click.option('--backend',
              type=click.Choice(('qemu', 'virtualbox')),
              help='Virtual machine program (vm.backend).')
@click.option('--cpus', type=click.IntRange(min=1), help='Processors of the test machine.')
@click.option('--hidden/--no-hidden',
              default=None,
              help='Run the machine without a window. --debug implies --no-hidden.')
@click.option('--keep-running',
              is_flag=True,
              help='Do not power off the machine after the self-test.')
@click.option('--memory', type=click.IntRange(min=256), help='Memory of the test machine in MiB.')
@click.option('--name', help='Name of the test machine.')
@click.pass_context
@_async_command(progress=True)
async def vm_test_command(ctx: click.Context,
                          drive: str | None = None,
                          backend: str | None = None,
                          cpus: int | None = None,
                          memory: int | None = None,
                          name: str | None = None,
                          *,
                          hidden: bool | None = None,
                          keep_running: bool = False) -> None:
    """
    Boot DRIVE (or the test image without DRIVE) with Secure Boot and run the self-test.

    The machine runs in QEMU or VirtualBox (vm.backend) and trusts the Secure Boot keys of this
    machine. Runs as the current user. The exit status is 1 when a check fails.
    """
    if hidden is None and ctx.find_root().params['debug']:
        hidden = False
    settings = _settings(ctx,
                         'vm',
                         backend=backend,
                         cpus=cpus,
                         hidden=hidden,
                         memory=memory,
                         name=name)
    found = None if drive is None else await find_drive(settings.drives, drive)
    result = await boot_and_test(settings, found, keep_running=keep_running)
    for check in result.failed:
        click.echo(f'FAIL {check}')
    click.echo(f'{len(result.passed)} passed, {len(result.failed)} failed.')
    if not result.ok:
        ctx.exit(1)


@main.command('manifest')
@click.pass_context
@_async_command()
async def manifest_command(ctx: click.Context) -> None:
    """Show the manifest of the last build, as JSON."""
    click.echo((await read_manifest(_settings(ctx))).model_dump_json(indent=2))


@main.group('rescue')
def rescue_group() -> None:
    """Commands for the running rescue system."""


@rescue_group.command('load')
@click.pass_context
@_async_command(progress=True)
async def rescue_load_command(ctx: click.Context) -> None:
    """Load Wi-Fi profiles, the SSH keys, and known hosts from the vault of the boot drive."""
    _require_root()
    with step('Load the vault into memory'):
        result = await load_vault(_settings(ctx))
    click.echo(f'Loaded {result.wifi_profiles} Wi-Fi profiles.')
    for name in result.skipped_profiles:
        click.echo(f'Skipped Wi-Fi profile {name} (no stored password).')
    if result.ssh_keys:
        click.echo(f'Loaded SSH keys: {", ".join(result.ssh_keys)}.')
    else:
        click.echo('The vault has none of the configured SSH keys.')
    if result.known_hosts:
        click.echo(f'Loaded known hosts for {", ".join(result.known_hosts)}.')


@rescue_group.command('login')
@click.pass_context
@_async_command()
async def rescue_login_command(ctx: click.Context) -> None:
    """
    Offer to load the vault once per boot and print shell code for the login shell.

    Prompts go to standard error. Use as ``eval "$(tatsh-rescue rescue login)"``.
    """
    if not is_root() or not await start_login():
        return
    settings = _settings(ctx)
    running = await sshd_running()
    click.echo(
        f'The SSH server is {"on" if running else "off"}. Compare these host key fingerprints '
        'when you connect:',
        err=True)
    for line in await host_key_fingerprints():
        click.echo(f'  {line}', err=True)
    if not running:
        click.echo(
            'To start it, set a root password with `passwd`, then run `systemctl start sshd`.',
            err=True)
    click.echo('Run `ip -brief address` to list the addresses.', err=True)
    click.echo('Run `drop-privs` for an unprivileged shell as a throwaway user, removed on exit.',
               err=True)
    click.echo(
        f'Save logs and files encrypted in {settings.image.vault_mount}/logs after '
        '`tatsh-rescue rescue vault open`, then run `tatsh-rescue rescue vault close`.',
        err=True)
    answer = click.prompt('Load Wi-Fi profiles and the SSH keys from the vault now? [y/N]',
                          default='',
                          err=True,
                          show_default=False)
    if not (accept := answer in _YES):
        click.echo(
            'Skipped. Later, run `tatsh-rescue rescue load`, `eval "$(ssh-agent -s)"`, and '
            '`ssh-add`.',
            err=True)
    click.echo(await offer_login(settings, accept=accept), nl=False)


@rescue_group.group('vault')
def rescue_vault_group() -> None:
    """Open the vault of the boot drive read-write."""


@rescue_vault_group.command('open')
@click.pass_context
@_async_command()
async def rescue_vault_open_command(ctx: click.Context) -> None:
    """Open the vault of the boot drive and mount it (at /vault by default)."""
    _require_root()
    click.echo(await open_vault(_settings(ctx)))


@rescue_vault_group.command('close')
@click.pass_context
@_async_command()
async def rescue_vault_close_command(ctx: click.Context) -> None:
    """Unmount and close the vault opened by ``rescue vault open``."""
    _require_root()
    await close_vault(_settings(ctx))


@rescue_group.command('dig',
                      context_settings={
                          'allow_extra_args': True,
                          'ignore_unknown_options': True
                      })
@click.argument('args', nargs=-1, type=click.UNPROCESSED)
@click.pass_context
@_async_command()
async def rescue_dig_command(ctx: click.Context, args: tuple[str, ...]) -> None:
    """
    Query DNS through systemd-resolved with the common ``dig`` arguments.

    Every name is queried. The exit status is 9 when a query fails to resolve, 2 for arguments
    ``resolvectl`` cannot express, and otherwise the first non-zero status of ``resolvectl``. With
    ``DIG_STANDIN_DRYRUN`` set, the ``resolvectl`` commands are only printed.
    """
    try:
        query = parse_dig(args)
    except DigUnsupported as e:
        click.echo(f'dig: {e}', err=True)
        ctx.exit(_DIG_USAGE_STATUS)
    for warning in query.warnings:
        click.echo(f'dig: {warning}', err=True)
    status = 0
    for name in query.names:
        command = ('resolvectl', 'query', *query.options, name)
        click.echo(
            f"dig: This is a stand-in, not BIND's dig. Next time, run `{shlex.join(command)}`.",
            err=True)
        if os.environ.get('DIG_STANDIN_DRYRUN'):
            click.echo(shlex.join(command))
            continue
        result = await completed(*command)
        if query.short:
            for answer in short_answers(result.stdout):
                click.echo(answer)
        else:
            click.echo(result.stdout, nl=False)
        click.echo(result.stderr, err=True, nl=False)
        if 'resolve call failed' in result.stdout + result.stderr:
            status = status or _DIG_RESOLVE_FAILED_STATUS
        status = status or result.returncode
    ctx.exit(status)


@rescue_group.command('selftest')
@click.pass_context
@_async_command()
async def rescue_selftest_command(ctx: click.Context) -> None:
    """Check the running rescue system. The exit status is 1 when a check fails."""
    results = await selftest(_settings(ctx))
    for result in results:
        click.echo(f'{"PASS" if result.passed else "FAIL"} {result.name}')
    if not all(r.passed for r in results):
        ctx.exit(1)
