from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING
import uuid

import pytest

from tatsh_rescue.secureboot import (
    EFI_GLOBAL_VARIABLE,
    X509_SIGNATURE,
    SecureBootError,
    find_private_keys,
    generate_keys,
    read_variable,
    reset,
    setup_mode,
    signature_entries,
    signature_list,
)

if TYPE_CHECKING:
    from pathlib import Path

    from tatsh_rescue.config import Settings
    from tests.fakes import FakeFirmware

OWNER = '11111111-2222-3333-4444-555555555555'
YEAR = datetime.now(UTC).year
PK_DER = f'DER:tatsh-rescue platform key {YEAR}'.encode()
OLD_DB_ENTRY = signature_list(OWNER, b'DER:machine signing key')


async def _vault(settings: Settings, tmp_path: Path) -> Path:
    vault = tmp_path / 'vault'
    await generate_keys(settings, vault)
    return vault


def _user_mode_with_vendor_keys(firmware: FakeFirmware) -> None:
    firmware.set('SetupMode', b'\0')
    firmware.set('PK', signature_list(OWNER, b'DER:vendor platform key'))
    firmware.set('KEK', signature_list(OWNER, b'DER:vendor kek'))
    firmware.set('db', OLD_DB_ENTRY)
    firmware.set('dbx', b'dbx-data')


def _enter_setup_mode(firmware: FakeFirmware, *, clear: bool = False) -> None:
    firmware.set('SetupMode', b'\1')
    firmware.set('PK', None)
    if clear:
        firmware.set('db', None)
        firmware.set('dbx', None)


def test_signature_list_round_trip() -> None:
    data = signature_list(OWNER, b'cert-one') + signature_list(OWNER, b'cert-two')
    entries = list(signature_entries(data))
    assert [e.data for e in entries] == [b'cert-one', b'cert-two']
    assert {e.owner for e in entries} == {OWNER}
    assert {e.type_ for e in entries} == {X509_SIGNATURE}


@pytest.mark.parametrize('data', [b'short', signature_list(OWNER, b'cert')[:-1]])
def test_signature_entries_truncated(data: bytes) -> None:
    with pytest.raises(SecureBootError, match='Truncated'):
        list(signature_entries(data))


async def test_read_variable(settings: Settings, firmware: FakeFirmware) -> None:
    assert not await read_variable(settings, 'PK')
    assert not await setup_mode(settings)
    firmware.set('SetupMode', b'\1')
    assert await setup_mode(settings)
    assert firmware.path('SetupMode').name == f'SetupMode-{EFI_GLOBAL_VARIABLE}'


async def test_generate_keys(settings: Settings, firmware: FakeFirmware, tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    checks = await generate_keys(settings, vault)
    assert [c.path.name for c in checks] == ['PK.crt', 'KEK.crt', 'db.crt']
    assert checks[2].subject == f'CN=tatsh-rescue recovery drive signing key {YEAR}'
    assert checks[0].fingerprint == 'AA:BB'
    assert sum(1 for c in firmware.calls if c[:2] == ('openssl', 'req')) == 3
    assert (vault / 'secureboot' / 'PK.key').stat().st_mode & 0o777 == 0o400
    assert uuid.UUID((vault / 'secureboot' / 'GUID').read_text().strip())


async def test_generate_keys_errors(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    named = settings.model_copy(
        update={
            'secure_boot': settings.secure_boot.model_copy(
                update={'key_names': settings.secure_boot.key_names.model_copy(update={'db': 'x'})}
            )
        }
    )
    with pytest.raises(SecureBootError, match='must include `recovery drive signing key`'):
        await generate_keys(named, tmp_path)
    vault = await _vault(settings, tmp_path)
    (vault / 'secureboot' / 'KEK.crt').write_text('CERT:other')
    with pytest.raises(SecureBootError, match='does not match'):
        await generate_keys(settings, vault)


async def test_reset_full_cycle(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    vault = await _vault(settings, tmp_path)
    esp = tmp_path / 'esp'
    firmware.esp = esp
    _user_mode_with_vendor_keys(firmware)
    assert await reset(settings, vault, apply=True, host='machine') == 'dumped'
    work = vault / 'machine' / 'secureboot'
    assert (work / 'current' / 'db.esl').read_bytes() == OLD_DB_ENTRY
    assert (work / 'firmware' / 'PK.der').read_bytes() == PK_DER
    assert (work / 'firmware' / 'KEK-3.der').exists()
    assert (work / 'firmware' / 'db-append.der').exists()
    assert not any(c[0] == 'efi-updatevar' for c in firmware.calls)
    _enter_setup_mode(firmware, clear=True)
    assert await reset(settings, vault, apply=True, host='machine') == 'done'
    assert PK_DER in firmware.read('PK')
    assert f'DER:tatsh-rescue recovery drive signing key {YEAR}'.encode() in firmware.read('db')
    assert OLD_DB_ENTRY in firmware.read('db')
    assert firmware.read('dbx') == b'dbx-data'
    assert 'db is empty. Restoring the saved copy.' in caplog.text
    (esp / 'sb-enrol-machine').mkdir(parents=True)
    firmware.calls.clear()
    assert await reset(settings, vault, apply=True, host='machine') == 'done'
    assert not any(c[0] == 'efi-updatevar' for c in firmware.calls)
    assert not (esp / 'sb-enrol-machine').exists()


async def test_reset_rehearsals(settings: Settings, firmware: FakeFirmware, tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    assert await reset(settings, vault, host='machine') == 'rehearsed'
    assert not (vault / 'machine').exists()
    assert await reset(settings, vault, apply=True, host='machine') == 'dumped'
    _enter_setup_mode(firmware)
    assert await reset(settings, vault, host='machine') == 'rehearsed'
    assert not firmware.read('PK')
    assert await reset(settings, vault, apply=True, host='machine') == 'done'
    assert await reset(settings, vault, host='machine') == 'rehearsed'


async def test_reset_dump_is_kept(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    firmware.set('db', b'changed later')
    assert await reset(settings, vault, apply=True, host='machine') == 'dumped'
    saved = vault / 'machine' / 'secureboot' / 'current' / 'db.esl'
    assert saved.read_bytes() == OLD_DB_ENTRY


async def test_reset_with_shared_keys_already_enrolled(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='first')
    _enter_setup_mode(firmware)
    await reset(settings, vault, apply=True, host='first')
    assert await reset(settings, vault, apply=True, host='second') == 'done'
    assert not (vault / 'second' / 'secureboot' / 'current' / 'db.esl').exists()


async def test_reset_without_recovery_certificate(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    vault = await _vault(settings, tmp_path)
    (vault / 'recovery-db' / 'db.crt').unlink()
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware)
    assert await reset(settings, vault, apply=True, host='machine') == 'done'
    assert firmware.read('db') == OLD_DB_ENTRY
    assert 'db is not changed without' in caplog.text


async def test_reset_missing_keys(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    with pytest.raises(SecureBootError, match='Run `tatsh-rescue secureboot keys` first'):
        await reset(settings, tmp_path, host='machine')


async def test_reset_pin_mismatch(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    vault = await _vault(settings, tmp_path)
    (settings.data_dir / 'secureboot').mkdir(parents=True)
    (settings.data_dir / 'secureboot' / 'ms-kek-ca-2011.der').write_bytes(b'tampered')
    with pytest.raises(SecureBootError, match='does not match its pinned SHA-256'):
        await reset(settings, vault, host='machine')


async def test_reset_incomplete_kek(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    vault = await _vault(settings, tmp_path)
    firmware.set('PK', signature_list(OWNER, PK_DER))
    firmware.set('KEK', b'')
    with pytest.raises(SecureBootError, match='KEK is incomplete'):
        await reset(settings, vault, apply=True, host='machine')


async def test_reset_setup_mode_without_dump(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    vault = await _vault(settings, tmp_path)
    _enter_setup_mode(firmware)
    with pytest.raises(SecureBootError, match='No saved db'):
        await reset(settings, vault, apply=True, host='machine')


@pytest.mark.parametrize(
    ('failure', 'message'),
    [
        ('write-KEK', 'Writing KEK failed'),
        ('chattr', 'Writing db failed'),
        ('ignore-KEK', 'KEK reads back differently'),
        ('stuck', 'still in Setup Mode'),
    ],
)
async def test_reset_write_failures(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path, failure: str, message: str
) -> None:
    vault = await _vault(settings, tmp_path)
    firmware.esp = tmp_path / 'esp'
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware, clear=failure == 'chattr')
    match failure:
        case 'write-KEK':
            firmware.fail_write = frozenset({'KEK'})
        case 'chattr':
            firmware.set('db', b'')
            firmware.fail_chattr = True
        case 'ignore-KEK':
            firmware.ignore_write = frozenset({'KEK'})
        case _:
            firmware.stuck_in_setup_mode = True
    with pytest.raises(SecureBootError, match=message) as info:
        await reset(settings, vault, apply=True, host='machine')
    assert 'Secure Boot is not enforced' in str(info.value)
    assert (tmp_path / 'esp' / 'sb-enrol-machine' / 'PK.der').exists()


async def test_reset_restore_failure_message(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware, clear=True)
    firmware.fail_write = frozenset({'db'})
    with pytest.raises(SecureBootError, match='db and dbx are empty') as info:
        await reset(settings, vault, apply=True, host='machine')
    assert f'{vault}/machine/secureboot/firmware/db-current.esl' in str(info.value)


@pytest.mark.parametrize(
    ('failure', 'message'),
    [('fail', 'Writing db failed'), ('ignore', 'db lacks the recovery certificate')],
)
async def test_reset_append_failures(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path, failure: str, message: str
) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware)
    if failure == 'fail':
        firmware.fail_write = frozenset({'db'})
    else:
        firmware.ignore_write = frozenset({'db'})
    with pytest.raises(SecureBootError, match=message) as info:
        await reset(settings, vault, apply=True, host='machine')
    assert 'Only the recovery certificate is missing' in str(info.value)


async def test_reset_detects_lost_db_entry(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path
) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware)
    await reset(settings, vault, apply=True, host='machine')
    firmware.set('db', signature_list(OWNER, b'DER:tatsh-rescue recovery drive signing key 2026'))
    with pytest.raises(SecureBootError, match=f'db lost an entry of owner {OWNER}'):
        await reset(settings, vault, apply=True, host='machine')


@pytest.mark.parametrize('find_fails', [False, True])
async def test_find_private_keys(
    settings: Settings, firmware: FakeFirmware, tmp_path: Path, *, find_fails: bool
) -> None:
    firmware.set(
        'PK',
        signature_list(OWNER, b'DER:pk.key')
        + signature_list(OWNER, b'x').replace(
            uuid.UUID(X509_SIGNATURE).bytes_le, uuid.UUID(int=1).bytes_le
        ),
    )
    firmware.set('KEK', signature_list(OWNER, b'DER:other'))
    firmware.found = ('/keys/pk.key', '/keys/encrypted.key', '/keys/unrelated.key')
    firmware.find_fails = find_fails
    matches = await find_private_keys(settings, (tmp_path,))
    by_name = {m.path.name: m for m in matches}
    assert by_name['pk.key'].enrolled == 'PK: CN=pk.key'
    assert by_name['encrypted.key'].fingerprint is None
    assert by_name['unrelated.key'].enrolled is None
    assert by_name['unrelated.key'].fingerprint is not None
