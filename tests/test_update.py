from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from tatsh_rescue.devices import DriveNotFound
from tatsh_rescue.update import StepFailed, update, update_steps
from tatsh_rescue.write import TEST_IMAGE_SERIAL

if TYPE_CHECKING:
    from pytest_mock import MockerFixture

    from tatsh_rescue.config import Settings
    from tatsh_rescue.typing import LsblkDevice


def test_update_steps() -> None:
    assert update_steps(('/dev/sdb',), fresh=True, skip_build=False, sync=True) == [
        ('build', '--fresh'),
        ('write', '/dev/sdb'),
        ('sync-vault', '/dev/sdb'),
    ]
    assert update_steps(('--image',), fresh=False, skip_build=True, sync=False) == [
        ('write', '--image')
    ]


@pytest.mark.usefixtures('not_root')
async def test_update_image(mocker: MockerFixture, settings: Settings) -> None:
    block_devices = mocker.patch('tatsh_rescue.devices.block_devices')
    mocker.patch('tatsh_rescue.update.power_off')
    run_as_root = mocker.patch('tatsh_rescue.update.run_as_root', return_value=0)
    assert await update(settings, image=True, sync=True) == TEST_IMAGE_SERIAL
    block_devices.assert_not_called()
    assert [c.args[1] for c in run_as_root.call_args_list] == [
        ('build',),
        ('write', '--image'),
        ('sync-vault', '--image'),
    ]


@pytest.mark.usefixtures('not_root')
async def test_update(
    mocker: MockerFixture, settings: Settings, lsblk_devices: list[LsblkDevice]
) -> None:
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=lsblk_devices)
    power_off = mocker.patch('tatsh_rescue.update.power_off')
    run_as_root = mocker.patch('tatsh_rescue.update.run_as_root', return_value=0)
    run = mocker.patch('tatsh_rescue.update.run')
    assert await update(settings, debug=True) == 'SERIAL1'
    power_off.assert_called_once()
    run.assert_called_once_with(
        'udisksctl', 'unmount', '--block-device', '/dev/sdb2', interactive=True
    )
    assert [c.args[1] for c in run_as_root.call_args_list] == [('build',), ('write', '/dev/sdb')]
    assert run_as_root.call_args.kwargs == {'debug': True}


async def test_update_as_root_skips_power_off(
    mocker: MockerFixture, settings: Settings, lsblk_devices: list[LsblkDevice]
) -> None:
    mocker.patch('tatsh_rescue.system.os.geteuid', return_value=0)
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=lsblk_devices)
    power_off = mocker.patch('tatsh_rescue.update.power_off')
    mocker.patch('tatsh_rescue.update.run_as_root', return_value=0)
    await update(settings, 'OTHER', skip_build=True)
    power_off.assert_not_called()


async def test_update_no_drive(mocker: MockerFixture, settings: Settings) -> None:
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=[])
    run_as_root = mocker.patch('tatsh_rescue.update.run_as_root')
    with pytest.raises(DriveNotFound):
        await update(settings)
    run_as_root.assert_not_called()


@pytest.mark.usefixtures('not_root')
async def test_update_step_fails(
    mocker: MockerFixture, settings: Settings, lsblk_devices: list[LsblkDevice]
) -> None:
    mocker.patch('tatsh_rescue.devices.block_devices', return_value=lsblk_devices)
    mocker.patch('tatsh_rescue.update.power_off')
    mocker.patch('tatsh_rescue.update.run_as_root', return_value=2)
    with pytest.raises(StepFailed, match='`tatsh-rescue build` exited with status 2'):
        await update(settings)
