"""Secure Boot keys shared by every machine, and the reset of a machine to the shared keys."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple
import hashlib
import logging
import os
import shutil
import struct
import uuid

import anyio
import anyio.to_thread

from .data import read_data
from .errors import CommandFailed, RescueError
from .system import output, private_umask, run

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

    from .config import Settings
    from .typing import AppendPhase, FailurePhase, ResetPhase

__all__ = ('EFI_GLOBAL_VARIABLE', 'X509_SIGNATURE', 'KEKAppend', 'KeyCheck', 'PrivateKeyMatch',
           'SecureBootError', 'SignatureEntry', 'append_kek', 'certificate_der',
           'enrolled_fingerprints', 'find_private_keys', 'generate_keys', 'public_key_fingerprint',
           'read_variable', 'reset', 'setup_mode', 'signature_entries', 'signature_list')

log = logging.getLogger(__name__)

EFI_GLOBAL_VARIABLE = '8be4df61-93ca-11d2-aa0d-00e098032b8c'
"""
Vendor GUID of the global EFI variables (``PK``, ``KEK``, ``SetupMode``).

:meta hide-value:
"""
X509_SIGNATURE = 'a5c059a1-94e4-4aa7-87b5-ab155c2bf072'
"""
Signature type GUID of an X.509 certificate in an EFI signature list.

:meta hide-value:
"""
_GUID_SIZE = 16
_LIST_HEADER = struct.Struct('<16sIII')


class SecureBootError(RescueError):
    """Raised when keys are inconsistent or a firmware write fails."""


class SignatureEntry(NamedTuple):
    """One entry of an EFI signature list."""

    data: bytes
    """Signature data (a DER certificate for X.509 entries)."""
    owner: str
    """Signature owner GUID."""
    type_: str
    """Signature type GUID."""


class KeyCheck(NamedTuple):
    """A generated key pair."""

    fingerprint: str
    """SHA-256 fingerprint of the certificate."""
    path: Path
    """Certificate."""
    subject: str
    """Certificate subject."""


class PrivateKeyMatch(NamedTuple):
    """A private key file found by :py:func:`find_private_keys`."""

    enrolled: tuple[str, ...]
    """Variable and subject of each enrolled certificate with the same public key."""
    fingerprint: str | None
    """First 16 hexadecimal digits of the SHA-256 of the public key, or :py:data:`None` when
    the key is encrypted or unreadable."""
    path: Path
    """Key file."""


def signature_list(owner: str, der: bytes) -> bytes:
    """
    Build an EFI signature list with one X.509 certificate.

    Parameters
    ----------
    owner : str
        Signature owner GUID.
    der : bytes
        DER certificate.

    Returns
    -------
    bytes
        The signature list.
    """
    size = _GUID_SIZE + len(der)
    return (
        _LIST_HEADER.pack(uuid.UUID(X509_SIGNATURE).bytes_le, _LIST_HEADER.size + size, 0, size) +
        uuid.UUID(owner).bytes_le + der)


def signature_entries(data: bytes) -> Iterator[SignatureEntry]:
    """
    Parse concatenated EFI signature lists.

    Parameters
    ----------
    data : bytes
        Signature lists (variable data without the attribute bytes).

    Yields
    ------
    SignatureEntry
        Each signature.

    Raises
    ------
    SecureBootError
        If the data is truncated.
    """
    offset = 0
    while offset < len(data):
        if offset + _LIST_HEADER.size > len(data):
            msg = 'Truncated EFI signature list.'
            raise SecureBootError(msg)
        type_, list_size, header_size, size = _LIST_HEADER.unpack_from(data, offset)
        if list_size < _LIST_HEADER.size or size < _GUID_SIZE or offset + list_size > len(data):
            msg = 'Truncated EFI signature list.'
            raise SecureBootError(msg)
        start = offset + _LIST_HEADER.size + header_size
        for entry in range(start, offset + list_size, size):
            yield SignatureEntry(data=data[entry + _GUID_SIZE:entry + size],
                                 owner=str(uuid.UUID(bytes_le=data[entry:entry + _GUID_SIZE])),
                                 type_=str(uuid.UUID(bytes_le=type_)))
        offset += list_size


def _variable_path(settings: Settings, name: str) -> Path:
    secure_boot = settings.secure_boot
    return secure_boot.efivars_dir / secure_boot.efi_variables.get(name,
                                                                   f'{name}-{EFI_GLOBAL_VARIABLE}')


async def read_variable(settings: Settings, name: str) -> bytes:
    """
    Read an EFI variable without its attribute bytes.

    Parameters
    ----------
    settings : Settings
        Settings with the EFI variables directory.
    name : str
        ``PK``, ``KEK``, ``db``, ``dbx``, or a global variable name such as ``SetupMode``.

    Returns
    -------
    bytes
        Variable data, empty when the variable does not exist.
    """
    path = anyio.Path(_variable_path(settings, name))
    return (await path.read_bytes())[4:] if await path.is_file() else b''


async def setup_mode(settings: Settings) -> bool:
    """
    Check whether the firmware is in Setup Mode.

    Parameters
    ----------
    settings : Settings
        Settings with the EFI variables directory.

    Returns
    -------
    bool
        Whether ``SetupMode`` is 1.
    """
    return (await read_variable(settings, 'SetupMode'))[:1] == b'\1'


async def certificate_der(path: Path) -> bytes:
    """
    Convert a PEM certificate to DER.

    Parameters
    ----------
    path : Path
        PEM certificate.

    Returns
    -------
    bytes
        DER certificate.
    """
    async with anyio.TemporaryDirectory() as tmp:
        der = anyio.Path(tmp) / 'cert.der'
        await run('openssl', 'x509', '-in', str(path), '-outform', 'DER', '-out', str(der))
        return await der.read_bytes()


async def public_key_fingerprint(*openssl_args: str) -> str:
    """
    Fingerprint the public key that ``openssl`` writes in DER form.

    Parameters
    ----------
    *openssl_args : str
        Arguments of ``openssl`` that write a DER public key to the file given as the last
        argument (``-out`` is added).

    Returns
    -------
    str
        First 16 hexadecimal digits of the SHA-256 of the DER public key.
    """
    async with anyio.TemporaryDirectory() as tmp:
        der = anyio.Path(tmp) / 'pub.der'
        await output('openssl', *openssl_args, '-outform', 'DER', '-out', str(der), quiet=True)
        return hashlib.sha256(await der.read_bytes()).hexdigest()[:16]


async def _check_pair(key: Path, crt: Path) -> None:
    if await output('openssl', 'x509', '-in', str(crt), '-noout', '-pubkey') != await output(
            'openssl', 'pkey', '-in', str(key), '-pubout'):
        msg = f'`{key}` does not match `{crt}`.'
        raise SecureBootError(msg)


async def generate_keys(settings: Settings,
                        directory: Path,
                        *,
                        apply: bool = False) -> list[KeyCheck]:
    """
    Create the shared platform key, key exchange key, owner GUID, and recovery signing key.

    Existing keys are not replaced. Every pair is checked. Without ``apply`` the keys are created
    in a temporary copy of the directory, and the directory is not changed. Files are created with
    umask 077.

    Parameters
    ----------
    settings : Settings
        Settings with key names, size, and validity.
    directory : Path
        Private directory (``secureboot/`` and ``recovery-db/`` are created in it).
    apply : bool
        Create the keys in the directory.

    Returns
    -------
    list[KeyCheck]
        The certificates.

    Raises
    ------
    SecureBootError
        If the db name does not include the signer subject, the directory has keys of the
        per-machine layout, or a key does not match its certificate.
    """
    secure_boot = settings.secure_boot
    if secure_boot.signer_subject not in secure_boot.key_names.db:
        msg = f'The db key name must include `{secure_boot.signer_subject}`.'
        raise SecureBootError(msg)
    async for old in anyio.Path(directory).glob('*/secureboot/PK.key'):
        msg = (f'`{old}` is from the per-machine layout. If it was never enrolled (`efi-readvar -v '
               f'PK` does not show it on any machine), remove the per-machine key files first: '
               f'`rm -f {directory}/*/secureboot/PK.* {directory}/*/secureboot/KEK.* '
               f'{directory}/*/secureboot/GUID`.')
        raise SecureBootError(msg)
    with private_umask():
        if apply:
            return await _generate_keys(settings, directory)
        async with anyio.TemporaryDirectory() as tmp:
            rehearsal = Path(tmp) / 'vault'
            if await anyio.Path(directory).is_dir():
                await anyio.to_thread.run_sync(lambda: shutil.copytree(directory, rehearsal))
            log.info('Rehearsing in a temporary directory. `%s` is not changed.', directory)
            return await _generate_keys(settings, rehearsal)


async def _generate_keys(settings: Settings, directory: Path) -> list[KeyCheck]:
    secure_boot = settings.secure_boot
    names = secure_boot.key_names
    checks: list[KeyCheck] = []
    for sub, name, common_name in (('secureboot', 'PK', names.pk), ('secureboot', 'KEK', names.kek),
                                   ('recovery-db', 'db', names.db)):
        target = anyio.Path(directory / sub)
        await target.mkdir(mode=0o700, parents=True, exist_ok=True)
        key, crt = target / f'{name}.key', target / f'{name}.crt'
        if not await key.is_file() or not (await key.stat()).st_size:
            await output('openssl',
                         'req',
                         '-new',
                         '-x509',
                         '-newkey',
                         f'rsa:{secure_boot.key_bits}',
                         '-sha256',
                         '-nodes',
                         '-days',
                         str(secure_boot.key_days),
                         '-subj',
                         f'/CN={common_name} {datetime.now(UTC).year}',
                         '-keyout',
                         str(key),
                         '-out',
                         str(crt),
                         quiet=True)
            log.info('Created `%s`.', key)
        await key.chmod(0o400)
        await _check_pair(Path(key), Path(crt))
        fingerprint = await output('openssl', 'x509', '-in', str(crt), '-noout', '-fingerprint',
                                   '-sha256')
        subject = await output('openssl', 'x509', '-in', str(crt), '-noout', '-subject')
        checks.append(
            KeyCheck(fingerprint=fingerprint.strip().split('=', 1)[-1],
                     path=Path(crt),
                     subject=subject.strip().removeprefix('subject=')))
    if not await _non_empty(guid := directory / 'secureboot' / 'GUID'):
        await anyio.Path(guid).write_text(f'{uuid.uuid4()}\n', encoding='utf-8')
    return checks


@dataclass
class _Reset:
    settings: Settings
    vault: Path
    work: Path
    host: str
    apply: bool = field(kw_only=True)

    @property
    def keys(self) -> Path:
        return self.vault / 'secureboot'

    @property
    def recovery(self) -> Path:
        return self.vault / 'recovery-db' / 'db.crt'

    async def check_inputs(self) -> tuple[str, list[tuple[str, bytes, str]]]:
        for name in ('PK', 'KEK'):
            key, crt = self.keys / f'{name}.key', self.keys / f'{name}.crt'
            if not await _non_empty(key) or not await _non_empty(crt):
                msg = f'Missing `{key}` or `{crt}`. Run `tatsh-rescue secureboot keys` first.'
                raise SecureBootError(msg)
            await _check_pair(key, crt)
        extra: list[tuple[str, bytes, str]] = []
        for cert in self.settings.secure_boot.extra_kek:
            der = await read_data(self.settings, f'secureboot/{cert.file}')
            if hashlib.sha256(der).hexdigest() != cert.sha256:
                msg = f'`{cert.file}` does not match its pinned SHA-256.'
                raise SecureBootError(msg)
            extra.append((cert.owner, der, cert.name or Path(cert.file).stem))
        guid = self.keys / 'GUID'
        if not await _non_empty(guid):
            msg = f'Missing `{guid}`. Run `tatsh-rescue secureboot keys` first.'
            raise SecureBootError(msg)
        return (await anyio.Path(guid).read_text(encoding='utf-8')).strip(), extra

    async def sign(self, var: str, name: str, signer: str, data: bytes, *, append: bool,
                   fresh: bool) -> Path:
        esl, auth = anyio.Path(self.work / f'{name}.esl'), anyio.Path(self.work / f'{name}.auth')
        if (not fresh and await auth.is_file() and await esl.is_file()
                and await esl.read_bytes() == data):
            return Path(auth)
        await esl.write_bytes(data)
        # Firmware rejects a replacement whose timestamp is older than the variable. fwupd and
        # Windows write UTC.
        when = ('-a',) if append else ('-t', datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S'))
        await output('sign-efi-sig-list',
                     *when,
                     '-k',
                     str(self.keys / f'{signer}.key'),
                     '-c',
                     str(self.keys / f'{signer}.crt'),
                     var,
                     str(esl),
                     str(auth),
                     quiet=True)
        log.info('Signed `%s` with %s.', auth.name, signer)
        return Path(auth)

    async def esp_enrolment_dir(self) -> Path | None:
        try:
            esp = (await output('bootctl', '--print-esp-path', quiet=True)).strip()
        except CommandFailed:
            return None
        return Path(esp) / f'sb-enrol-{self.host}' if esp else None

    async def firmware_state(self) -> str:
        sizes = []
        for var in ('PK', 'KEK', 'db', 'dbx'):
            path = anyio.Path(_variable_path(self.settings, var))
            sizes.append(f'{var} is {(await path.stat()).st_size} bytes' if await path.exists(
            ) else f'{var} is absent')
        mode = 'on' if await setup_mode(self.settings) else 'off'
        return f'Setup Mode is {mode} now. {", ".join(sizes)}.'

    async def fail(self, var: str, phase: FailurePhase, detail: str) -> SecureBootError:
        firmware = self.work / 'firmware'
        if (esp_dir := await self.esp_enrolment_dir()) is not None:
            await anyio.to_thread.run_sync(
                lambda: shutil.copytree(firmware, esp_dir, dirs_exist_ok=True))
            firmware = esp_dir
        lines = [f'Writing {var} failed: {detail}', await self.firmware_state()]
        if phase == 'restore':
            lines.append(
                f'db and dbx are empty. In firmware setup, enrol {firmware}/db-current.esl as db '
                f'and {firmware}/dbx-current.esl as dbx, then PK and KEK as below.')
        if phase in {'keys', 'restore'}:
            lines.append(
                'Secure Boot is not enforced until a platform key is enrolled. In firmware setup, '
                f'enrol {firmware}/PK.der as PK and {firmware}/KEK-*.der as KEK in order (or '
                f'{firmware}/KEK.esl). Then boot and run this again.')
        else:
            lines.append('Only the recovery certificate is missing from db. Enrol '
                         f'{firmware}/db-append-1.der in firmware setup or run this again later.')
        return SecureBootError('\n'.join(lines))

    async def write(self,
                    var: str,
                    auth: Path,
                    phase: FailurePhase,
                    *,
                    append: bool = False) -> None:
        if not self.apply:
            log.info('Would write `%s` to %s.', auth.name, var)
            return
        target = _variable_path(self.settings, var)
        try:
            if await anyio.Path(target).exists():
                await output('chattr', '-i', str(target), quiet=True)
            await output('efi-updatevar',
                         *(('-a',) if append else ()),
                         '-f',
                         str(auth),
                         var,
                         quiet=True)
        except CommandFailed as e:
            raise await self.fail(var, phase, str(e)) from e
        log.info('Wrote %s.', var)

    async def verify(self, var: str, expected: bytes, phase: FailurePhase) -> None:
        if self.apply and await read_variable(self.settings, var) != expected:
            raise await self.fail(var, phase,
                                  f'{var} reads back differently from what was written.')


async def _prepare(state: _Reset) -> tuple[dict[str, bytes], dict[str, bytes]]:
    owner, extra = await state.check_inputs()
    for directory in ('current', 'firmware'):
        await anyio.Path(state.work / directory).mkdir(mode=0o700, parents=True, exist_ok=True)
    der = {name: await certificate_der(state.keys / f'{name}.crt') for name in ('PK', 'KEK')}
    lists = {
        'KEK':
            b''.join([
                *(signature_list(kek_owner, data) for kek_owner, data, _ in extra),
                signature_list(owner, der['KEK'])
            ]),
        'PK':
            signature_list(owner, der['PK'])
    }
    firmware = anyio.Path(state.work / 'firmware')
    await (firmware / 'PK.der').write_bytes(der['PK'])
    for index, (_, data, label) in enumerate([*extra, ('', der['KEK'], 'own')], start=1):
        await (firmware / f'KEK-{index}-{label}.der').write_bytes(data)
    pk_auth = await state.sign('PK', 'PK', 'PK', lists['PK'], append=False, fresh=False)
    kek_auth = await state.sign('KEK', 'KEK', 'PK', lists['KEK'], append=False, fresh=False)
    await (firmware / 'PK.esl').write_bytes(lists['PK'])
    await (firmware / 'KEK.esl').write_bytes(lists['KEK'])
    await (firmware / 'PK.auth').write_bytes(await anyio.Path(pk_auth).read_bytes())
    await (firmware / 'KEK.auth').write_bytes(await anyio.Path(kek_auth).read_bytes())
    for var in ('db', 'dbx'):
        if await _non_empty(saved := state.work / 'current' / f'{var}.esl'):
            await (firmware / f'{var}-current.esl').write_bytes(await
                                                                anyio.Path(saved).read_bytes())
    if await _non_empty(state.recovery):
        der['db'] = await certificate_der(state.recovery)
        lists['db-append'] = signature_list(owner, der['db'])
        await (firmware / 'db-append-1.der').write_bytes(der['db'])
        await state.sign('db', 'db-append', 'KEK', lists['db-append'], append=True, fresh=False)
    else:
        log.warning('db is not changed without `%s`.', state.recovery)
    return der, lists


async def _non_empty(path: Path) -> bool:
    file = anyio.Path(path)
    return await file.is_file() and (await file.stat()).st_size > 0


async def _dump(state: _Reset) -> None:
    current = anyio.Path(state.work / 'current')
    for var in ('PK', 'KEK', 'db', 'dbx'):
        if not await _non_empty(Path(dump := current / f'{var}.esl')):
            await dump.write_bytes(await read_variable(state.settings, var))
            log.info('Saved %s (%d bytes).', var, (await dump.stat()).st_size)
    if not await _non_empty(Path(text := current / 'efi-readvar.txt')):
        await text.write_text(await output('efi-readvar', quiet=True), encoding='utf-8')
    for var in ('db', 'dbx'):
        await anyio.Path(state.work / 'firmware' / f'{var}-current.esl').write_bytes(
            await (current / f'{var}.esl').read_bytes())


async def _setup_mode_writes(state: _Reset, lists: Mapping[str, bytes]) -> None:
    current = anyio.Path(state.work / 'current')
    for var in ('db', 'dbx'):
        if not await _non_empty(Path(current / f'{var}.esl')):
            msg = f'No saved {var}. Run this in User Mode before entering Setup Mode.'
            raise SecureBootError(msg)
    for var in ('db', 'dbx'):
        if await read_variable(state.settings, var):
            continue
        log.warning('%s is empty. Restoring the saved copy.', var)
        saved = await (current / f'{var}.esl').read_bytes()
        auth = await state.sign(var, f'{var}-restore', 'KEK', saved, append=False, fresh=True)
        await state.write(var, auth, 'restore')
        await state.verify(var, saved, 'restore')
    for var in ('KEK', 'PK'):
        auth = await state.sign(var, var, 'PK', lists[var], append=False, fresh=True)
        await state.write(var, auth, 'keys')
        await state.verify(var, lists[var], 'keys')
    if state.apply and await setup_mode(state.settings):
        raise await state.fail('PK', 'keys', 'The firmware is still in Setup Mode.')


async def _append_recovery(state: _Reset, der: Mapping[str, bytes], lists: Mapping[str,
                                                                                   bytes]) -> None:
    if 'db' not in der:
        return
    if der['db'] not in await read_variable(state.settings, 'db'):
        auth = await state.sign('db',
                                'db-append',
                                'KEK',
                                lists['db-append'],
                                append=True,
                                fresh=True)
        await state.write('db', auth, 'append', append=True)
        if state.apply and der['db'] not in await read_variable(state.settings, 'db'):
            raise await state.fail('db', 'append', 'db lacks the recovery certificate.')
    if not state.apply:
        return
    now = await read_variable(state.settings, 'db')
    saved = anyio.Path(state.work / 'current' / 'db.esl')
    if await saved.is_file():
        for entry in signature_entries(await saved.read_bytes()):
            if entry.data not in now:
                msg = f'db lost an entry of owner {entry.owner}.'
                raise SecureBootError(msg)
    if (esp_dir := await
            state.esp_enrolment_dir()) is not None and await anyio.Path(esp_dir).is_dir():
        await anyio.to_thread.run_sync(shutil.rmtree, esp_dir)
        log.info('Removed `%s`.', esp_dir)


async def reset(settings: Settings,
                vault: Path,
                *,
                apply: bool = False,
                host: str | None = None) -> ResetPhase:
    """
    Move this machine to the shared platform key and key exchange key.

    Run it again after each step until it returns ``done``. In User Mode with another platform
    key, it saves the variables and prepares signed files and files for firmware setup. In Setup
    Mode, it restores cleared db and dbx, then writes the key exchange key and the platform key.
    With the shared keys enrolled, it appends the recovery certificate to db. Without ``apply``
    the files go to a temporary directory and the firmware is not written.

    Parameters
    ----------
    settings : Settings
        Settings.
    vault : Path
        Directory with ``secureboot/`` and ``recovery-db/`` from :py:func:`generate_keys`.
    apply : bool
        Write files into the vault and variables into the firmware.
    host : str | None
        Directory name for this machine in the vault (default is the host name).

    Returns
    -------
    ResetPhase
        ``dumped`` after the first step, ``done`` when finished, and ``rehearsed`` without
        ``apply``.

    Raises
    ------
    SecureBootError
        If keys are missing, the key exchange key is incomplete, or a write fails.
    """  # ruff: ignore[docstring-extraneous-exception]
    host = host or os.uname().nodename
    with private_umask():
        return await _reset(settings, vault, host, apply=apply)


async def _reset(settings: Settings, vault: Path, host: str, *, apply: bool) -> ResetPhase:
    async with anyio.TemporaryDirectory() as tmp:
        work = vault / host / 'secureboot' if apply else Path(tmp)
        if not apply and await anyio.Path(vault / host / 'secureboot').is_dir():
            await anyio.to_thread.run_sync(
                lambda: shutil.copytree(vault / host / 'secureboot', work, dirs_exist_ok=True))
        state = _Reset(settings, vault, work, host, apply=apply)
        der, lists = await _prepare(state)
        in_setup_mode = await setup_mode(settings)
        pk_ours = der['PK'] in await read_variable(settings, 'PK')
        kek = await read_variable(settings, 'KEK')
        kek_ok = all(entry.data in kek for entry in signature_entries(lists['KEK']))
        log.info('Setup Mode is %s, the platform key is %s, and the key exchange key is %s.',
                 'on' if in_setup_mode else 'off', 'shared' if pk_ours else 'another',
                 'complete' if kek_ok else 'incomplete')
        if not in_setup_mode and not pk_ours:
            await _dump(state)
            async for file in anyio.Path(work / 'firmware').iterdir():
                log.info('Enrolment file `%s` (%d bytes).', file, (await file.stat()).st_size)
            log.info(
                'Next, either delete the platform key in firmware setup (Setup Mode), boot, and '
                'run this again, or enrol firmware/PK.der as PK and the firmware/KEK-*.der files '
                'as KEK in Key Management of firmware setup (set the first, append the others), '
                'boot, and run this again.')
            return 'dumped' if apply else 'rehearsed'
        if in_setup_mode:
            await _setup_mode_writes(state, lists)
            if not apply:
                return 'rehearsed'
        elif not kek_ok:
            msg = (
                'PK is the shared key but KEK is incomplete. Enrol the missing firmware/KEK-*.der.')
            raise SecureBootError(msg)
        await _append_recovery(state, der, lists)
        if not apply:
            return 'rehearsed'
        for var in ('PK', 'KEK', 'db'):
            await run('efi-readvar', '-v', var, interactive=True)
        return 'done'


class KEKAppend(NamedTuple):
    """Result of :py:func:`append_kek`."""

    after: int | None
    """Size of the ``KEK`` variable file after the write, or :py:data:`None` without a write."""
    before: int
    """Size of the ``KEK`` variable file before."""
    phase: AppendPhase
    """``present`` when the certificate was already enrolled, ``rehearsed`` without ``apply``, and
    ``done`` after the write."""


async def append_kek(settings: Settings,
                     pk_key: Path,
                     name: str | None = None,
                     *,
                     apply: bool = False) -> KEKAppend:
    """
    Append a pinned certificate to the key exchange key, signed with this machine's own PK.

    The existing entries of the key exchange key are not changed. The machine must be in User Mode,
    and ``pk_key`` must be the private key of the single certificate in PK. Changing the key
    exchange key changes PCR 7. Must run as root.

    Parameters
    ----------
    settings : Settings
        Settings with the certificates and the EFI variables directory.
    pk_key : Path
        PEM private key of the enrolled PK.
    name : str | None
        Name of the certificate in
        :py:attr:`~tatsh_rescue.config.SecureBootSettings.extra_kek` (default is
        :py:attr:`~tatsh_rescue.config.SecureBootSettings.append_kek`).
    apply : bool
        Write the signed update. Otherwise it is built and discarded.

    Returns
    -------
    KEKAppend
        The outcome and the sizes of the variable.

    Raises
    ------
    SecureBootError
        If the certificate is unknown or does not match its pin, the firmware is in Setup Mode,
        the key does not match PK, or the certificate is missing after the write.
    """  # ruff: ignore[docstring-extraneous-exception]
    with private_umask():
        return await _append_kek(settings,
                                 pk_key,
                                 name or settings.secure_boot.append_kek,
                                 apply=apply)


async def _append_kek(settings: Settings, pk_key: Path, name: str, *, apply: bool) -> KEKAppend:
    if (cert := next(
        (c for c in settings.secure_boot.extra_kek if (c.name or Path(c.file).stem) == name),
            None)) is None:
        msg = f'No certificate named {name} in secure-boot.extra-kek.'
        raise SecureBootError(msg)
    der = await read_data(settings, f'secureboot/{cert.file}')
    if hashlib.sha256(der).hexdigest() != cert.sha256:
        msg = f'`{cert.file}` does not match its pinned SHA-256.'
        raise SecureBootError(msg)
    kek = anyio.Path(_variable_path(settings, 'KEK'))
    if not await kek.is_file():
        msg = f'`{kek}` is missing. This machine was not booted in UEFI mode.'
        raise SecureBootError(msg)
    if await setup_mode(settings):
        msg = 'The firmware is in Setup Mode. Enrol a platform key first.'
        raise SecureBootError(msg)
    await run('efi-readvar', '-v', 'KEK')
    before = (await kek.stat()).st_size
    if der in await read_variable(settings, 'KEK'):
        log.info('KEK already includes %s.', name)
        return KEKAppend(after=None, before=before, phase='present')
    if len(pk := list(signature_entries(await read_variable(settings, 'PK')))) != 1:
        msg = 'PK does not have exactly one certificate.'
        raise SecureBootError(msg)
    async with anyio.TemporaryDirectory() as tmp:
        work = Path(tmp)
        await anyio.Path(work / 'pk.der').write_bytes(pk[0].data)
        crt = str(work / 'pk.crt')
        await output('openssl', 'x509', '-inform', 'DER', '-in', str(work / 'pk.der'), '-out', crt)
        log.info('PK is %s', (await output('openssl', 'x509', '-in', crt, '-noout', '-subject',
                                           '-fingerprint', '-sha256')).strip().replace('\n', ', '))
        try:
            key_public = await output('openssl', 'pkey', '-in', str(pk_key), '-pubout', quiet=True)
        except CommandFailed as e:
            msg = (f'`{pk_key}` is not a PEM private key. PK.auth and PK.esl are public, and the '
                   'private key of PK is needed.')
            raise SecureBootError(msg) from e
        if key_public != await output('openssl', 'x509', '-in', crt, '-noout', '-pubkey'):
            msg = f'`{pk_key}` is not the private key of the enrolled PK.'
            raise SecureBootError(msg)
        await anyio.Path(work / 'new.der').write_bytes(der)
        log.info('Appending %s', (await output('openssl', 'x509', '-inform', 'DER', '-in',
                                               str(work / 'new.der'), '-noout', '-subject',
                                               '-enddate')).strip().replace('\n', ', '))
        esl, auth = work / 'kek.esl', work / 'kek.auth'
        await anyio.Path(esl).write_bytes(signature_list(cert.owner, der))
        await output('sign-efi-sig-list',
                     '-a',
                     '-k',
                     str(pk_key),
                     '-c',
                     crt,
                     'KEK',
                     str(esl),
                     str(auth),
                     quiet=True)
        if not apply:
            log.info('Would run `chattr -i %s` and `efi-updatevar -a -f kek.auth KEK`.', kek)
            return KEKAppend(after=None, before=before, phase='rehearsed')
        # efivarfs marks the variable immutable. The kernel sets the flag again itself.
        await run('chattr', '-i', str(kek))
        await run('efi-updatevar', '-a', '-f', str(auth), 'KEK')
    if der not in await read_variable(settings, 'KEK'):
        msg = f'KEK does not include {name} after the write.'
        raise SecureBootError(msg)
    after = (await kek.stat()).st_size
    await run('efi-readvar', '-v', 'KEK')
    return KEKAppend(after=after, before=before, phase='done')


async def enrolled_fingerprints(settings: Settings) -> list[tuple[str, str]]:
    """
    Fingerprint the public keys of the certificates enrolled in PK, KEK, and db.

    Parameters
    ----------
    settings : Settings
        Settings with the EFI variables directory.

    Returns
    -------
    list[tuple[str, str]]
        Fingerprint (see :py:func:`public_key_fingerprint`) and ``VARIABLE: subject`` of every
        certificate, in the order of the variables.

    Raises
    ------
    SecureBootError
        If an enrolled signature list is truncated.
    """  # ruff: ignore[docstring-extraneous-exception]
    enrolled: list[tuple[str, str]] = []
    async with anyio.TemporaryDirectory() as tmp:
        cert = anyio.Path(tmp) / 'cert.der'
        for var in ('PK', 'KEK', 'db'):
            for entry in signature_entries(await read_variable(settings, var)):
                if entry.type_ != X509_SIGNATURE:
                    continue
                await cert.write_bytes(entry.data)
                fingerprint = await _cert_key_fingerprint(Path(cert))
                subject = await output('openssl', 'x509', '-inform', 'DER', '-in', str(cert),
                                       '-noout', '-subject', '-nameopt', 'oneline')
                enrolled.append((fingerprint, f'{var}: {subject.strip().removeprefix("subject=")}'))
    return enrolled


async def _cert_key_fingerprint(cert: Path) -> str:
    async with anyio.TemporaryDirectory() as tmp:
        pem = Path(tmp) / 'pub.pem'
        await anyio.Path(pem).write_text(await output('openssl', 'x509', '-inform', 'DER', '-in',
                                                      str(cert), '-noout', '-pubkey'),
                                         encoding='utf-8')
        return await public_key_fingerprint('pkey', '-pubin', '-in', str(pem))


async def find_private_keys(roots: Iterable[Path],
                            enrolled: Iterable[tuple[str, str]]) -> list[PrivateKeyMatch]:
    """
    Look for PEM private keys and match them against the enrolled certificates.

    Only btrfs and vfat file systems are searched. ``/mnt`` and ``/media`` are skipped, and only
    files under 64 KiB are read.

    Parameters
    ----------
    roots : Iterable[Path]
        Directories to search.
    enrolled : Iterable[tuple[str, str]]
        Enrolled certificates from :py:func:`enrolled_fingerprints`.

    Returns
    -------
    list[PrivateKeyMatch]
        Every key file found.
    """
    by_fingerprint: dict[str, list[str]] = {}
    for enrolled_fingerprint, label in enrolled:
        by_fingerprint.setdefault(enrolled_fingerprint, []).append(label)
    try:
        found = await output('find',
                             *map(str, roots),
                             '(',
                             '-path',
                             '/mnt',
                             '-o',
                             '-path',
                             '/media',
                             '-o',
                             '(',
                             '!',
                             '-fstype',
                             'btrfs',
                             '!',
                             '-fstype',
                             'vfat',
                             ')',
                             ')',
                             '-prune',
                             '-o',
                             '-type',
                             'f',
                             '-size',
                             '-64k',
                             '-exec',
                             'grep',
                             '-l',
                             '-e',
                             '-----BEGIN .*PRIVATE KEY-----',
                             '{}',
                             '+',
                             quiet=True)
    except CommandFailed as e:
        found = e.stdout
    matches: list[PrivateKeyMatch] = []
    for line in sorted(set(found.splitlines())):
        try:
            fingerprint: str | None = await public_key_fingerprint('pkey', '-in', line, '-passin',
                                                                   'pass:', '-pubout')
        except CommandFailed:
            fingerprint = None
        matches.append(
            PrivateKeyMatch(enrolled=tuple(by_fingerprint.get(fingerprint or '', ())),
                            fingerprint=fingerprint,
                            path=Path(line)))
    return matches
