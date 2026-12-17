from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING
import uuid

import pytest

from tatsh_rescue.data import read_data
from tatsh_rescue.secureboot import (
    EFI_GLOBAL_VARIABLE,
    X509_SIGNATURE,
    SecureBootError,
    append_kek,
    enrolled_fingerprints,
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
    await generate_keys(settings, vault, apply=True)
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
    checks = await generate_keys(settings, vault, apply=True)
    assert [c.path.name for c in checks] == ['PK.crt', 'KEK.crt', 'db.crt']
    assert checks[2].subject == f'CN=tatsh-rescue recovery drive signing key {YEAR}'
    assert checks[0].fingerprint == 'AA:BB'
    assert sum(1 for c in firmware.calls if c[:2] == ('openssl', 'req')) == 3
    assert (vault / 'secureboot' / 'PK.key').stat().st_mode & 0o777 == 0o400
    assert uuid.UUID((vault / 'secureboot' / 'GUID').read_text().strip())


async def test_generate_keys_rehearsal(settings: Settings, firmware: FakeFirmware, tmp_path: Path,
                                       caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level('INFO')
    checks = await generate_keys(settings, tmp_path / 'new')
    assert len(checks) == 3
    assert not (tmp_path / 'new').exists()
    vault = await _vault(settings, tmp_path)
    (vault / 'secureboot' / 'GUID').write_text('')
    before = {p: p.read_bytes() for p in vault.rglob('*') if p.is_file()}
    await generate_keys(settings, vault)
    assert {p: p.read_bytes() for p in vault.rglob('*') if p.is_file()} == before
    assert 'Rehearsing in a temporary directory.' in caplog.text


async def test_generate_keys_replaces_empty_guid(settings: Settings, firmware: FakeFirmware,
                                                 tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    (vault / 'secureboot' / 'GUID').write_text('')
    await generate_keys(settings, vault, apply=True)
    assert uuid.UUID((vault / 'secureboot' / 'GUID').read_text().strip())


async def test_generate_keys_refuses_old_layout(settings: Settings, firmware: FakeFirmware,
                                                tmp_path: Path) -> None:
    (old := tmp_path / 'vault' / 'machine' / 'secureboot').mkdir(parents=True)
    (old / 'PK.key').write_text('KEY')
    with pytest.raises(SecureBootError, match='is from the per-machine layout'):
        await generate_keys(settings, tmp_path / 'vault', apply=True)


async def test_generate_keys_errors(settings: Settings, firmware: FakeFirmware,
                                    tmp_path: Path) -> None:
    named = settings.model_copy(
        update={
            'secure_boot':
                settings.secure_boot.model_copy(update={
                    'key_names': settings.secure_boot.key_names.model_copy(update={'db': 'x'})
                })
        })
    with pytest.raises(SecureBootError, match='must include `recovery drive signing key`'):
        await generate_keys(named, tmp_path)
    vault = await _vault(settings, tmp_path)
    (vault / 'secureboot' / 'KEK.crt').write_text('CERT:other')
    with pytest.raises(SecureBootError, match='does not match'):
        await generate_keys(settings, vault, apply=True)


async def test_reset_full_cycle(settings: Settings, firmware: FakeFirmware, tmp_path: Path,
                                caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level('INFO')
    vault = await _vault(settings, tmp_path)
    esp = tmp_path / 'esp'
    firmware.esp = esp
    _user_mode_with_vendor_keys(firmware)
    assert await reset(settings, vault, apply=True, host='machine') == 'dumped'
    work = vault / 'machine' / 'secureboot'
    assert (work / 'current' / 'db.esl').read_bytes() == OLD_DB_ENTRY
    assert (work / 'firmware' / 'PK.der').read_bytes() == PK_DER
    names = sorted(p.name for p in (work / 'firmware').iterdir())
    assert names == [
        'KEK-1-microsoft-2011.der', 'KEK-2-microsoft-2023.der', 'KEK-3-own.der', 'KEK.auth',
        'KEK.esl', 'PK.auth', 'PK.der', 'PK.esl', 'db-append-1.der', 'db-current.esl',
        'dbx-current.esl'
    ]
    assert (work / 'current' / 'efi-readvar.txt').exists()
    assert (work / 'current' / 'db.esl').stat().st_mode & 0o777 == 0o600
    assert 'Next, either delete the platform key' in caplog.text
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


async def test_reset_dump_is_kept(settings: Settings, firmware: FakeFirmware,
                                  tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    firmware.set('db', b'changed later')
    assert await reset(settings, vault, apply=True, host='machine') == 'dumped'
    saved = vault / 'machine' / 'secureboot' / 'current' / 'db.esl'
    assert saved.read_bytes() == OLD_DB_ENTRY


async def test_reset_with_shared_keys_already_enrolled(settings: Settings, firmware: FakeFirmware,
                                                       tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='first')
    _enter_setup_mode(firmware)
    await reset(settings, vault, apply=True, host='first')
    assert await reset(settings, vault, apply=True, host='second') == 'done'
    assert not (vault / 'second' / 'secureboot' / 'current' / 'db.esl').exists()


async def test_reset_without_recovery_certificate(settings: Settings, firmware: FakeFirmware,
                                                  tmp_path: Path,
                                                  caplog: pytest.LogCaptureFixture) -> None:
    vault = await _vault(settings, tmp_path)
    (vault / 'recovery-db' / 'db.crt').unlink()
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware)
    assert await reset(settings, vault, apply=True, host='machine') == 'done'
    assert firmware.read('db') == OLD_DB_ENTRY
    assert 'db is not changed without' in caplog.text


async def test_reset_missing_keys(settings: Settings, firmware: FakeFirmware,
                                  tmp_path: Path) -> None:
    with pytest.raises(SecureBootError, match='Run `tatsh-rescue secureboot keys` first'):
        await reset(settings, tmp_path, host='machine')


async def test_reset_pin_mismatch(settings: Settings, firmware: FakeFirmware,
                                  tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    (settings.data_dir / 'secureboot').mkdir(parents=True)
    (settings.data_dir / 'secureboot' / 'ms-kek-ca-2011.der').write_bytes(b'tampered')
    with pytest.raises(SecureBootError, match='does not match its pinned SHA-256'):
        await reset(settings, vault, host='machine')


async def test_reset_incomplete_kek(settings: Settings, firmware: FakeFirmware,
                                    tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    firmware.set('PK', signature_list(OWNER, PK_DER))
    firmware.set('KEK', b'')
    with pytest.raises(SecureBootError, match='KEK is incomplete'):
        await reset(settings, vault, apply=True, host='machine')


async def test_reset_setup_mode_without_dump(settings: Settings, firmware: FakeFirmware,
                                             tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    _enter_setup_mode(firmware)
    with pytest.raises(SecureBootError, match='No saved db'):
        await reset(settings, vault, apply=True, host='machine')


async def test_reset_empty_dumps(settings: Settings, firmware: FakeFirmware,
                                 tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    current = vault / 'machine' / 'secureboot' / 'current'
    current.mkdir(parents=True)
    (current / 'db.esl').write_bytes(b'')
    (current / 'efi-readvar.txt').write_text('')
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    assert (current / 'db.esl').read_bytes() == OLD_DB_ENTRY
    assert (current / 'efi-readvar.txt').read_text() == 'Variable PK, length 0\n'
    (current / 'dbx.esl').write_bytes(b'')
    _enter_setup_mode(firmware)
    with pytest.raises(SecureBootError, match='No saved dbx'):
        await reset(settings, vault, apply=True, host='machine')


async def test_reset_empty_guid(settings: Settings, firmware: FakeFirmware, tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    (vault / 'secureboot' / 'GUID').write_text('')
    with pytest.raises(SecureBootError, match=r'Missing `.*GUID`'):
        await reset(settings, vault, apply=True, host='machine')


@pytest.mark.parametrize(('failure', 'message'), [('write-KEK', 'Writing KEK failed'),
                                                  ('chattr', 'Writing db failed'),
                                                  ('ignore-KEK', 'KEK reads back differently'),
                                                  ('stuck', 'still in Setup Mode')])
async def test_reset_write_failures(settings: Settings, firmware: FakeFirmware, tmp_path: Path,
                                    failure: str, message: str) -> None:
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
    assert 'Setup Mode is ' in str(info.value)
    assert ' bytes' in str(info.value)
    assert (tmp_path / 'esp' / 'sb-enrol-machine' / 'PK.der').exists()


async def test_reset_restore_failure_message(settings: Settings, firmware: FakeFirmware,
                                             tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware, clear=True)
    firmware.fail_write = frozenset({'db'})
    with pytest.raises(SecureBootError, match='db and dbx are empty') as info:
        await reset(settings, vault, apply=True, host='machine')
    assert f'{vault}/machine/secureboot/firmware/db-current.esl' in str(info.value)


@pytest.mark.parametrize(('failure', 'message'), [('fail', 'Writing db failed'),
                                                  ('ignore', 'db lacks the recovery certificate')])
async def test_reset_append_failures(settings: Settings, firmware: FakeFirmware, tmp_path: Path,
                                     failure: str, message: str) -> None:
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


async def test_reset_detects_lost_db_entry(settings: Settings, firmware: FakeFirmware,
                                           tmp_path: Path) -> None:
    vault = await _vault(settings, tmp_path)
    _user_mode_with_vendor_keys(firmware)
    await reset(settings, vault, apply=True, host='machine')
    _enter_setup_mode(firmware)
    await reset(settings, vault, apply=True, host='machine')
    firmware.set('db', signature_list(OWNER, b'DER:tatsh-rescue recovery drive signing key 2026'))
    with pytest.raises(SecureBootError, match=f'db lost an entry of owner {OWNER}'):
        await reset(settings, vault, apply=True, host='machine')


@pytest.mark.parametrize('find_fails', [False, True])
async def test_find_private_keys(settings: Settings, firmware: FakeFirmware, tmp_path: Path, *,
                                 find_fails: bool) -> None:
    firmware.set(
        'PK',
        signature_list(OWNER, b'DER:pk.key') + signature_list(OWNER, b'x').replace(
            uuid.UUID(X509_SIGNATURE).bytes_le,
            uuid.UUID(int=1).bytes_le))
    firmware.set('KEK', signature_list(OWNER, b'DER:other') + signature_list(OWNER, b'DER:pk.key'))
    firmware.found = ('/keys/pk.key', '/keys/encrypted.key', '/keys/unrelated.key')
    firmware.find_fails = find_fails
    enrolled = await enrolled_fingerprints(settings)
    assert [label for _, label in enrolled] == ['PK: CN=pk.key', 'KEK: CN=other', 'KEK: CN=pk.key']
    matches = await find_private_keys((tmp_path,), enrolled)
    by_name = {m.path.name: m for m in matches}
    assert by_name['pk.key'].enrolled == ('PK: CN=pk.key', 'KEK: CN=pk.key')
    assert by_name['encrypted.key'].fingerprint is None
    assert by_name['encrypted.key'].enrolled == ()
    assert by_name['unrelated.key'].enrolled == ()
    assert by_name['unrelated.key'].fingerprint is not None


async def _ms_2023(settings: Settings) -> bytes:
    return await read_data(settings, 'secureboot/ms-kek-2k-ca-2023.der')


def _own_pk(firmware: FakeFirmware, tmp_path: Path, key_text: str = 'KEY:own pk') -> Path:
    firmware.set('SetupMode', b'\0')
    firmware.set('PK', signature_list(OWNER, b'DER:own pk'))
    firmware.set('KEK', signature_list(OWNER, b'DER:own kek'))
    key = tmp_path / 'PK.key'
    key.write_text(key_text, encoding='utf-8')
    return key


@pytest.mark.parametrize('apply', [True, False])
async def test_append_kek(settings: Settings, firmware: FakeFirmware, tmp_path: Path, *,
                          apply: bool) -> None:
    key = _own_pk(firmware, tmp_path)
    before = firmware.read('KEK')
    result = await append_kek(settings, key, apply=apply)
    ms_2023 = await _ms_2023(settings)
    assert result.phase == ('done' if apply else 'rehearsed')
    assert result.before == len(before) + 4
    assert firmware.read('KEK').startswith(before)
    assert (ms_2023 in firmware.read('KEK')) is apply
    assert (result.after == len(before) + 4 + len(signature_list('0' * 32, ms_2023))) is apply
    assert any(c[:3] == ('sign-efi-sig-list', '-a', '-k') for c in firmware.calls)
    assert any(c[0] == 'chattr' for c in firmware.calls) is apply


async def test_append_kek_already_present(settings: Settings, firmware: FakeFirmware,
                                          tmp_path: Path) -> None:
    key = _own_pk(firmware, tmp_path)
    firmware.set('KEK', firmware.read('KEK') + signature_list(OWNER, await _ms_2023(settings)))
    result = await append_kek(settings, key, 'microsoft-2023', apply=True)
    assert result.phase == 'present'
    assert not any(c[0] == 'sign-efi-sig-list' for c in firmware.calls)


@pytest.mark.parametrize(('change', 'message'), [
    ('unknown', 'No certificate named other'),
    ('pin', 'does not match its pinned SHA-256'),
    ('no-kek', 'not booted in UEFI mode'),
    ('setup', 'in Setup Mode'),
    ('two-pk', 'exactly one certificate'),
    ('not-pem', 'is not a PEM private key'),
    ('other-key', 'is not the private key of the enrolled PK'),
    ('not-written', 'does not include microsoft-2023 after the write'),
])
async def test_append_kek_errors(settings: Settings, firmware: FakeFirmware, tmp_path: Path,
                                 change: str, message: str) -> None:
    key = _own_pk(firmware, tmp_path)
    name = None
    match change:
        case 'unknown':
            name = 'other'
        case 'pin':
            pins = tuple(
                c.model_copy(update={'sha256': '0' * 64}) for c in settings.secure_boot.extra_kek)
            settings = settings.model_copy(
                update={'secure_boot': settings.secure_boot.model_copy(update={'extra_kek': pins})})
        case 'no-kek':
            firmware.set('KEK', None)
        case 'setup':
            firmware.set('SetupMode', b'\1')
        case 'two-pk':
            firmware.set('PK', firmware.read('PK') + signature_list(OWNER, b'DER:second'))
        case 'not-pem':
            key.write_text('PK.auth blob', encoding='utf-8')
        case 'other-key':
            key.write_text('KEY:someone else', encoding='utf-8')
        case _:
            firmware.ignore_write = frozenset({'KEK'})
    with pytest.raises(SecureBootError, match=message):
        await append_kek(settings, key, name, apply=True)
