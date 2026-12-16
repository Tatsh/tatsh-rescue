"""Wi-Fi passwords from a desktop user's KWallet for NetworkManager profiles copied to a vault."""

from __future__ import annotations

from subprocess import PIPE
from typing import TYPE_CHECKING, NamedTuple
import json
import logging
import pwd

import anyio

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

__all__ = (
    'Profile',
    'fill_profile',
    'keyfile_escape',
    'keyfile_value',
    'parse_profile',
    'wallet_psk',
    'with_psk',
)

log = logging.getLogger(__name__)

_FOLDER = 'Network Management'
_SETTING = '802-11-wireless-security'
_SECTION = 'wifi-security'
_KEYFILE_ESCAPES = str.maketrans({'\\': '\\\\', '\n': '\\n', '\t': '\\t', '\r': '\\r'})


class Profile(NamedTuple):
    """The parts of a NetworkManager key file that decide whether a password is needed."""

    key_management: str | None
    """``key-mgmt`` of the ``wifi-security`` section."""
    name: str
    """Connection name (``id``)."""
    psk: str | None
    """Stored password, if any."""
    psk_flags: str
    """``psk-flags`` (``1`` means a desktop secret agent stores the password)."""
    uuid: str | None
    """Connection UUID."""

    @property
    def needs_wallet(self) -> bool:
        """Whether the password is stored by the desktop and missing from the file."""
        return self.key_management == 'wpa-psk' and self.psk is None and self.psk_flags == '1'


def keyfile_escape(value: str) -> str:
    """
    Escape a value as GKeyFile (the NetworkManager key file format) expects.

    Parameters
    ----------
    value : str
        Raw value.

    Returns
    -------
    str
        Escaped value.
    """
    out = value.translate(_KEYFILE_ESCAPES)
    return f'\\s{out[1:]}' if out.startswith(' ') else out


def keyfile_value(lines: Sequence[str], section: str, key: str) -> str | None:
    """
    Read a value from a key file.

    Parameters
    ----------
    lines : Sequence[str]
        Lines of the file.
    section : str
        Section name without brackets.
    key : str
        Key.

    Returns
    -------
    str | None
        The value, or :py:data:`None` when absent.
    """
    current = None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('[') and stripped.endswith(']'):
            current = stripped[1:-1]
        elif current == section and '=' in line and line.split('=', 1)[0].strip() == key:
            return line.split('=', 1)[1].rstrip('\n')
    return None


def parse_profile(lines: Sequence[str], fallback_name: str) -> Profile:
    """
    Read the password-related fields of a NetworkManager key file.

    Parameters
    ----------
    lines : Sequence[str]
        Lines of the file.
    fallback_name : str
        Name used when the file does not have an ``id``.

    Returns
    -------
    Profile
        The fields.
    """
    return Profile(
        key_management=keyfile_value(lines, _SECTION, 'key-mgmt'),
        name=keyfile_value(lines, 'connection', 'id') or fallback_name,
        psk=keyfile_value(lines, _SECTION, 'psk'),
        psk_flags=keyfile_value(lines, _SECTION, 'psk-flags') or '0',
        uuid=keyfile_value(lines, 'connection', 'uuid'),
    )


def with_psk(lines: Sequence[str], psk: str) -> list[str] | None:
    """
    Store a password in a key file in place of the agent flag.

    Parameters
    ----------
    lines : Sequence[str]
        Lines of the file.
    psk : str
        The password.

    Returns
    -------
    list[str] | None
        New lines with ``psk-flags=0`` and ``psk=…``, or :py:data:`None` if the
        ``wifi-security`` section of the file does not have ``psk-flags``.
    """
    out: list[str] = []
    current = None
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('[') and stripped.endswith(']'):
            current = stripped[1:-1]
        if current == _SECTION and line.split('=', 1)[0].strip() == 'psk-flags':
            out.extend(('psk-flags=0\n', f'psk={keyfile_escape(psk)}\n'))
            replaced = True
        else:
            out.append(line)
    return out if replaced else None


async def wallet_psk(user: str, uuid: str, *, limit: float = 180) -> str | None:
    """
    Read a Wi-Fi password from a user's KWallet as plasma-nm stores it.

    ``kwallet-query`` runs as the user on the user's session bus. An unlocked wallet is read
    without interaction; a locked one shows the unlock prompt on that user's desktop.

    Parameters
    ----------
    user : str
        Desktop user.
    uuid : str
        Connection UUID.
    limit : float
        Seconds to wait for the wallet (an unlock prompt can be pending on the desktop).

    Returns
    -------
    str | None
        The password, or :py:data:`None` when unavailable.
    """
    run_dir = f'/run/user/{pwd.getpwnam(user).pw_uid}'
    command = (
        'runuser',
        '-u',
        user,
        '--',
        'env',
        f'XDG_RUNTIME_DIR={run_dir}',
        f'DBUS_SESSION_BUS_ADDRESS=unix:path={run_dir}/bus',
        'kwallet-query',
        '-r',
        f'{{{uuid}}};{_SETTING}',
        '-f',
        _FOLDER,
        'kdewallet',
    )
    with anyio.move_on_after(limit):
        proc = await anyio.run_process(command, check=False, stderr=PIPE, stdout=PIPE)
        if proc.returncode != 0:
            return None
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return None
        match data:
            case {'psk': str() as psk}:
                return psk or None
            case _:
                return None
    log.warning('Timed out waiting for the KWallet of `%s`.', user)
    return None


async def fill_profile(user: str, path: Path) -> str | None:
    """
    Fill a staged profile's password from KWallet, or delete the profile when none is found.

    A profile with an unexpected layout is copied unchanged.

    Parameters
    ----------
    user : str
        Desktop user whose wallet is read.
    path : Path
        Staged copy of a NetworkManager key file (never the profile in use by the machine).

    Returns
    -------
    str | None
        A status line, or :py:data:`None` when the profile does not need a password from a wallet.
    """
    file = anyio.Path(path)
    lines = (await file.read_text(encoding='utf-8')).splitlines(keepends=True)
    profile = parse_profile(lines, path.name)
    if not profile.needs_wallet:
        return None
    if profile.uuid is None or (psk := await wallet_psk(user, profile.uuid)) is None:
        await file.unlink()
        return (
            f'Wi-Fi profile {profile.name} was not copied (no password in the KWallet of {user}).'
        )
    if (new := with_psk(lines, psk)) is None:
        return f'Wi-Fi profile {profile.name} has an unexpected layout and is copied unchanged.'
    await file.write_text(''.join(new), encoding='utf-8')
    return f'Wi-Fi profile {profile.name} has the password from the KWallet of {user}.'
