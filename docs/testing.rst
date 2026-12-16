Testing in VirtualBox
=====================

.. code-block:: shell

   tatsh-rescue vm test /dev/sdX
   tatsh-rescue write --image && tatsh-rescue vm test

``vm test`` boots the drive, or the test image without a drive argument, in a VirtualBox machine
and runs ``tatsh-rescue rescue selftest`` inside the rescue system. It runs as your user because
VirtualBox machines belong to a user.

Test image
----------

The test image (``vm.test_image``) is a sparse file of ``vm.test_image_size`` bytes that stands in
for a USB drive. ``write``, ``sync``, and ``update`` take ``--image`` to attach it as a loop device
and use it in place of a drive. Test a full run before writing a USB drive:

.. code-block:: shell

   tatsh-rescue update --image --sync
   tatsh-rescue vm test

The first ``write`` to a new image prompts for the serial number ``test-image`` and a vault
passphrase.

Checks
------

The machine trusts exactly the Secure Boot keys of the machine that runs the test. PK, KEK, db,
and dbx are copied into the NVRAM of the test machine, and Secure Boot is turned on. A rescue
system that boots therefore has signatures this machine accepts.

The self-test checks:

* Secure Boot is on and dm-verity verifies the root file system.
* The root is an overlay and, with ``image.esp_read_only``, the EFI system partition is mounted
  read-only.
* No systemd unit failed and the host name is ``image.hostname``.
* The services in ``image.enable_services`` run and those in ``image.disable_services`` do not.
* SSH host keys exist (with ``image.generate_ssh_host_keys``).
* Every command in ``image.selftest_commands`` is installed.

The command lists failures and exits with status 1 when any check fails.

Procedure
---------

#. The machine (``vm.name``) is created when missing, and its first serial port writes to
   ``vm.serial_log``.
#. A drive must have the rescue layout, and nothing on it may be mounted or open. The test image
   must allow your user to read and write it.
#. The disk is a VMDK descriptor (mode 0600) that points at the drive (by its
   ``/dev/disk/by-id`` link) or at the test image. It is rewritten only when its target changes.
   Your user gets read and write access to a drive until it is unplugged. The machine has USB and
   boot devices other than the disk turned off.
#. The machine boots headless (with a window when ``vm.hidden`` is off, or with ``--no-hidden`` or
   ``--debug``). The command types ``n`` (declining the vault prompt of the login hook) and a probe
   on the console until the probe appears on the serial port, then types the self-test command
   with its output on the serial port.
#. The machine is powered off, unless ``--keep-running`` is given.

``--memory``, ``--cpus``, ``--hidden``, and ``--name`` change the machine for one run. ``vm.boot_timeout`` and
``vm.test_timeout`` limit the time the command waits, and every ``VBoxManage`` call has a time
limit.
