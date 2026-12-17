"""The SSH key the rescue system logs in to other machines with."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple
import logging
import os

import anyio
import anyio.to_thread

from .build import check_tools
from .errors import RescueError
from .system import output, private_umask, run, succeeds

if TYPE_CHECKING:
    from .config import Settings

__all__ = ('RescueKey', 'SSHKeyError', 'create_key', 'key_path')

log = logging.getLogger(__name__)


class SSHKeyError(RescueError):
    """Raised when the key cannot be created or its public half is missing."""


class RescueKey(NamedTuple):
    """Result of :py:func:`create_key`."""

    fingerprint: str | None
    """``ssh-keygen -l`` line of the public key, or :py:data:`None` when there is no key yet."""
    public_key: str | None
    """The public key, or :py:data:`None` when there is no key yet."""
    steps: tuple[str, ...]
    """What applying would do (empty after applying)."""


def key_path(settings: Settings, directory: Path | None = None) -> Path:
    """
    Get the path of the private key in the shared directory.

    Parameters
    ----------
    settings : Settings
        Settings.
    directory : Path | None
        Shared directory (default is :py:attr:`~tatsh_rescue.config.SyncSettings.shared_dir`).

    Returns
    -------
    Path
        Private key file.
    """
    return ((directory or settings.sync_vault.shared_dir) / settings.image.vault_ssh_dir /
            settings.ssh_key.name)


async def create_key(settings: Settings,
                     directory: Path | None = None,
                     *,
                     apply: bool = False) -> RescueKey:
    """
    Create the SSH key of the rescue drive once, and export its public half.

    An existing key is not replaced. A new key is an Ed25519 key with its own passphrase
    (``ssh-keygen`` prompts for it). The private key goes to :py:func:`key_path` with mode 0400,
    which ``sync-vault`` copies into the vault. The public key goes next to it and to
    :py:attr:`~tatsh_rescue.config.SSHKeySettings.public_copy`. Must run as root.

    Parameters
    ----------
    settings : Settings
        Settings.
    directory : Path | None
        Shared directory (default is :py:attr:`~tatsh_rescue.config.SyncSettings.shared_dir`).
    apply : bool
        Create the key and write the public key files. Otherwise only list what would change.

    Returns
    -------
    RescueKey
        The public key and what applying would do.

    Raises
    ------
    SSHKeyError
        If the directory is missing, the public half of an existing key is missing, or the new
        key has no passphrase.
    """
    shared = directory or settings.sync_vault.shared_dir
    if not await anyio.Path(shared).is_dir():
        msg = f'`{shared}` is not a directory.'
        raise SSHKeyError(msg)
    check_tools(('ssh-keygen',))
    if settings.ssh_key.name not in settings.image.ssh_keys:
        log.warning('%s is not in image.ssh-keys. The rescue system does not load it.',
                    settings.ssh_key.name)
    with private_umask():
        return await _create_key(settings, key_path(settings, shared), apply=apply)


async def _create_key(settings: Settings, key: Path, *, apply: bool) -> RescueKey:
    comment = f'{settings.ssh_key.comment} {datetime.now(UTC).year}'
    public = anyio.Path(f'{key}.pub')
    if await _non_empty(key):
        log.info('`%s` exists. It is not replaced.', key)
        if not await _non_empty(Path(public)):
            msg = f'`{public}` is missing. Write it with `ssh-keygen -y -f {key} > {public}`.'
            raise SSHKeyError(msg)
        content = await public.read_text(encoding='utf-8')
    elif not apply:
        return RescueKey(
            fingerprint=None,
            public_key=None,
            steps=((f"Create an Ed25519 key with ssh-keygen -C '{comment}' (it prompts for a "
                    'passphrase).'),
                   f'Install {key} with mode 0400, {public}, and {settings.ssh_key.public_copy}.'))
    else:
        content = await _generate(key, comment)
    steps = [
        *await _install_public(Path(public), content, 0o444, owner=None, apply=apply),
        *((await _install_public(
            settings.ssh_key.public_copy, content, 0o644, owner=_sudo_owner(), apply=apply))
          if settings.ssh_key.public_copy else ())
    ]
    async with anyio.TemporaryDirectory() as tmp:
        await (pub := anyio.Path(tmp) / 'key.pub').write_text(content, encoding='utf-8')
        fingerprint = (await output('ssh-keygen', '-l', '-f', str(pub))).strip()
    return RescueKey(fingerprint=fingerprint, public_key=content.strip(), steps=tuple(steps))


async def _generate(key: Path, comment: str) -> str:
    async with anyio.TemporaryDirectory() as tmp:
        new = Path(tmp) / key.name
        log.info('Choose the passphrase of the new key (it is prompted for twice).')
        await run('ssh-keygen',
                  '-q',
                  '-t',
                  'ed25519',
                  '-C',
                  comment,
                  '-f',
                  str(new),
                  interactive=True)
        if await succeeds('ssh-keygen', '-y', '-P', '', '-f', str(new)):
            msg = 'The new key has no passphrase. Run this again and set one.'
            raise SSHKeyError(msg)
        await anyio.Path(key.parent).mkdir(mode=0o700, parents=True, exist_ok=True)
        await anyio.Path(key).write_bytes(await anyio.Path(new).read_bytes())
        await anyio.Path(key).chmod(0o400)
        log.info('Created `%s`.', key)
        return await anyio.Path(f'{new}.pub').read_text(encoding='utf-8')


async def _install_public(path: Path, content: str, mode: int, *, owner: tuple[int, int] | None,
                          apply: bool) -> list[str]:
    target = anyio.Path(path)
    if (await target.is_file() and await target.read_text(encoding='utf-8') == content
            and (await target.stat()).st_mode & 0o777 == mode):
        return []
    if not apply:
        return [f'Write {path} with mode {mode:04o}.']
    await target.parent.mkdir(parents=True, exist_ok=True)
    await target.write_text(content, encoding='utf-8')
    await target.chmod(mode)
    if owner is not None:
        await anyio.to_thread.run_sync(os.chown, path, *owner)
    log.info('Wrote `%s`.', path)
    return []


def _sudo_owner() -> tuple[int, int] | None:
    if (uid := os.environ.get('SUDO_UID')) and (gid := os.environ.get('SUDO_GID')):
        return int(uid), int(gid)
    return None


async def _non_empty(path: Path) -> bool:
    file = anyio.Path(path)
    return await file.is_file() and (await file.stat()).st_size > 0
