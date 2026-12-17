Testing in a virtual machine
============================

.. code-block:: shell

   tatsh-rescue vm test /dev/sdX
   tatsh-rescue write --image --apply && tatsh-rescue vm test
   tatsh-rescue vm test --backend virtualbox

``vm test`` boots the drive, or the test image without a drive argument, in a virtual machine and
runs ``tatsh-rescue rescue selftest`` inside the rescue system. It runs as your user.

Virtual machine programs
------------------------

``vm.backend`` (or ``--backend``) selects the program.

``qemu`` (the default)
   A q35 machine with SMM and OVMF with Secure Boot. The OVMF code and its empty variable store
   come from the QEMU firmware descriptors in ``vm.qemu.firmware-descriptors`` (the first raw
   x86-64 descriptor with ``secure-boot`` and ``requires-smm`` and without ``enrolled-keys``), or
   from ``vm.qemu.firmware-code`` and ``vm.qemu.firmware-vars``. A copy of the variable store in
   ``vm.qemu.machine-dir`` gets this machine's PK, KEK, db, and dbx (written with virt-firmware)
   and Secure Boot on. QEMU runs in the background. The command types on the console through the
   QMP socket in ``vm.qemu.machine-dir``. KVM is used when your user can read and write ``/dev/kvm``
   (add your user to the ``kvm`` group). Otherwise the machine is emulated and slow.
   ``vm.qemu.accelerator`` sets ``kvm`` or ``tcg``.

``virtualbox``
   A VirtualBox machine with EFI, this machine's Secure Boot variables in its NVRAM, and a VMDK
   descriptor that points at the disk.

Test image
----------

The test image (``vm.test-image``) is a sparse file of ``vm.test-image-size`` bytes that stands in
for a USB drive. ``write``, ``sync-vault``, and ``update`` take ``--image`` to attach it as a loop
device and use it in place of a drive. Test a full run before writing a USB drive:

.. code-block:: shell

   tatsh-rescue update --image --sync-vault --apply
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
* The root is an overlay and, with ``image.esp-read-only``, the EFI system partition is mounted
  read-only.
* No systemd unit failed and the host name is ``image.hostname``.
* The services in ``image.enable-services`` run and those in ``image.disable-services`` do not.
* SSH host keys exist (with ``image.generate-ssh-host-keys``).
* Every command in ``image.selftest-commands`` is installed.
* Every directory and file from ``image.add-dir`` and ``image.add-file`` is in ``/root``.

The command lists failures and exits with status 1 when any check fails.

Procedure
---------

#. A drive must have the rescue layout, and nothing on it may be mounted or open. The test image
   must allow your user to read and write it. Your user gets read and write access to a drive
   until it is unplugged.
#. The machine (``vm.name``) is prepared: created when missing (VirtualBox), given this machine's
   Secure Boot variables, and pointed at the drive (by its ``/dev/disk/by-id`` link) or the test
   image. A running machine is refused. Its first serial port writes to ``vm.serial-log``.
#. In VirtualBox, the disk is a VMDK descriptor (mode 0600), rewritten only when its target
   changes, and USB and boot devices other than the disk are turned off.
#. The machine boots without a window (with a window when ``vm.hidden`` is off, or with
   ``--no-hidden`` or ``--debug``). The command types ``n`` (declining the vault prompt of the login
   hook) and a probe on the console until the probe appears on the serial port, then types the
   self-test command with its output on the serial port.
#. The machine is powered off, unless ``--keep-running`` is given.

``--backend``, ``--memory``, ``--cpus``, ``--hidden``, and ``--name`` change the machine for one
run. ``vm.boot-timeout`` and ``vm.test-timeout`` limit the time the command waits. Every
``VBoxManage`` call, starting QEMU, and stopping QEMU have time limits.
