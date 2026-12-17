from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
import json

import pytest

from tatsh_rescue.config import DriveSettings
from tatsh_rescue.devices import (
    Drive,
    DriveNotFound,
    block_devices,
    describe,
    find_drive,
    has_rescue_layout,
    usb_drives,
)

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.typing import LsblkDevice


async def test_block_devices(mocker: MockerFixture, lsblk_devices: list[LsblkDevice]) -> None:
    output = mocker.patch('tatsh_rescue.devices.output',
                          return_value=json.dumps({'blockdevices': lsblk_devices}))
    assert await block_devices() == lsblk_devices
    assert output.call_args.args[:2] == ('lsblk', '--json')


def test_usb_drives(lsblk_devices: list[LsblkDevice]) -> None:
    drives = list(usb_drives(lsblk_devices))
    assert [d.serial for d in drives] == ['SERIAL1', 'OTHER', 'SERIAL2']
    first = drives[0]
    assert first.device == Path('/dev/sdb')
    assert first.mounted == (Path('/dev/sdb2'),)
    assert first.partitions['rescue-vault'] == Path('/dev/sdb4')
    assert first.size == 32 * 1024 ** 3
    assert drives[2].partitions == {}


def test_has_rescue_layout(lsblk_devices: list[LsblkDevice]) -> None:
    drives = list(usb_drives(lsblk_devices))
    assert [has_rescue_layout(d, DriveSettings()) for d in drives] == [True, False, False]
    assert not has_rescue_layout(drives[0], DriveSettings(vault_label='other'))


async def test_describe(mocker: MockerFixture, lsblk_devices: list[LsblkDevice]) -> None:
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=lsblk_devices)
    drive = await describe(Path('/dev/sdb'), 'X')
    assert drive.serial == 'X'
    assert drive.busy == ()
    with pytest.raises(DriveNotFound, match='does not exist'):
        await describe(Path('/dev/nope'), 'X')


def test_busy_partition(lsblk_devices: list[LsblkDevice]) -> None:
    children = lsblk_devices[0].get('children', [])
    children[3]['children'] = [{
        'children': [{
            'mountpoints': [None],
            'name': '/dev/mapper/vg-lv',
            'partlabel': None,
            'serial': None,
            'size': 1,
            'tran': None,
            'type': 'lvm'
        }],
        'mountpoints': ['/mnt/x'],
        'name': '/dev/mapper/x',
        'partlabel': None,
        'serial': None,
        'size': 1,
        'tran': None,
        'type': 'crypt'
    }]
    drive = next(usb_drives(lsblk_devices))
    assert drive.busy == (Path('/dev/mapper/x'), Path('/dev/mapper/vg-lv'))
    assert Path('/dev/mapper/x') in drive.mounted


def test_mounted_whole_disk(lsblk_devices: list[LsblkDevice]) -> None:
    lsblk_devices[0]['mountpoints'] = ['/mnt/disk']
    assert next(usb_drives(lsblk_devices)).mounted[0] == Path('/dev/sdb')


def test_partition_missing() -> None:
    drive = Drive(device=Path('/dev/sdx'), serial='S', size=1)
    with pytest.raises(DriveNotFound, match='does not have a `rescue-vault` partition'):
        drive.partition('rescue-vault')


@pytest.mark.parametrize(('serial', 'selector', 'expected'), [(None, None, 'SERIAL1'),
                                                              ('SERIAL2', None, 'SERIAL2'),
                                                              (None, 'SERIAL2', 'SERIAL2'),
                                                              ('SERIAL1', 'OTHER', 'OTHER'),
                                                              (None, '/dev/sdc', 'OTHER')])
async def test_find_drive(mocker: MockerFixture, lsblk_devices: list[LsblkDevice],
                          serial: str | None, selector: str | None, expected: str) -> None:
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=lsblk_devices)
    assert (await find_drive(DriveSettings(serial=serial), selector)).serial == expected


@pytest.mark.parametrize(('serial', 'selector', 'message'),
                         [('MISSING', None, 'No USB drive `MISSING`'),
                          (None, 'NOPE', 'No USB drive `NOPE`'),
                          (None, '/dev/nvme0n1', 'No USB drive `/dev/nvme0n1`')])
async def test_find_drive_errors(mocker: MockerFixture, lsblk_devices: list[LsblkDevice],
                                 serial: str | None, selector: str | None, message: str) -> None:
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=lsblk_devices)
    with pytest.raises(DriveNotFound, match=message):
        await find_drive(DriveSettings(serial=serial), selector)


async def test_find_drive_without_layout(mocker: MockerFixture,
                                         lsblk_devices: list[LsblkDevice]) -> None:
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=lsblk_devices[1:])
    with pytest.raises(DriveNotFound, match='No USB drive with the rescue layout'):
        await find_drive(DriveSettings())


async def test_find_drive_two_with_layout(mocker: MockerFixture,
                                          lsblk_devices: list[LsblkDevice]) -> None:
    copy = {**lsblk_devices[0], 'name': '/dev/sdf', 'serial': 'COPY'}
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=[*lsblk_devices, copy])
    with pytest.raises(DriveNotFound, match='More than one USB drive'):
        await find_drive(DriveSettings())
