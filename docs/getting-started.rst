Getting started
===============

One machine, the *seeding machine*, builds the system and creates the shared keys. Every other
machine only saves its recovery material into the vault.

Requirements
------------

The seeding machine is a Linux system with these programs:

* ``gpg``, ``openssl``, ``tar``, ``veritysetup``, ``cryptsetup``, ``sfdisk``, ``mkfs.vfat``,
  ``mkfs.btrfs``, ``rsync``, ``losetup``, and ``udevadm``.
* ``ukify`` (systemd), ``sbsign`` and ``sbverify`` (sbsigntools), and the unsigned systemd-boot
  image (``secure-boot.systemd-boot``).
* The Gentoo release key at ``/usr/share/openpgp-keys/gentoo-release.asc``
  (``sec-keys/openpgp-keys-gentoo-release``).
* efitools (``sign-efi-sig-list``, ``efi-updatevar``) for ``secureboot reset``.
* ``7z`` when Intel ME tools are included (the archives go under ``~/.local/share/tatsh-rescue``).
* QEMU with OVMF (edk2), or VirtualBox, for the test machine.

Run every command as your user. Steps that need root run themselves again through ``sudo``.

Installation
------------

From PyPI:

.. code-block:: shell

   pip install tatsh-rescue

On Gentoo, from `tatsh-overlay <https://github.com/Tatsh/tatsh-overlay>`_:

.. code-block:: shell

   eselect repository enable tatsh-overlay
   emerge --sync tatsh-overlay
   emerge tatsh-rescue

Shared keys
-----------

Create the shared platform key, key exchange key, and the recovery signing key once:

.. code-block:: shell

   tatsh-rescue secureboot keys
   tatsh-rescue secureboot keys --apply

The keys go to ``sync-vault.shared-dir`` (``/var/lib/tatsh-rescue/keys`` by default). The recovery
key signs only the boot files of the rescue drive.
:doc:`secure-boot` describes how each machine is moved to these keys.

Create the SSH key the rescue system logs in to other machines with:

.. code-block:: shell

   tatsh-rescue ssh-key --apply

``ssh-keygen`` prompts for a passphrase for the key, and a key without one is refused. The key goes
to ``rescue-ssh/`` (``image.vault-ssh-dir``) in the shared directory with mode 0400, and
``sync-vault`` copies it into the vault. The public key is written next to it and to
``~/.config/tatsh-rescue/rescue-ssh.pub`` (``ssh-key.public-copy``). Add the public key to
``~/.ssh/authorized_keys`` on each machine. An existing key is not replaced. In the rescue system,
``rescue load`` adds the key to an ``ssh-agent``.

Configuration
-------------

Create ``~/.config/tatsh-rescue/config.toml``. Every setting has a default. A short file is enough
to start:

.. code-block:: toml

   [sync-vault]
   wifi-patterns = ["home", "office*"]

   [known-hosts.aliases]
   server = ["server", "server.example.com"]

``tatsh-rescue drives`` lists the USB drives that are plugged in with their serial numbers.
:doc:`configuration` describes every setting.

First build and first drive
---------------------------

.. code-block:: shell

   tatsh-rescue known-hosts
   tatsh-rescue build --apply
   tatsh-rescue write /dev/sdX
   tatsh-rescue write --apply /dev/sdX
   tatsh-rescue sync-vault --apply

Without ``--apply``, these commands run their checks and list what they would do. ``write`` erases
a drive without the rescue layout only after you type its serial number, then prompts for a new
vault passphrase. Afterwards, commands find the drive by its partition names, and the drive
argument can be omitted. ``sync-vault`` copies the recovery material of this machine into the
vault.

Check the result in a virtual machine before relying on it:

.. code-block:: shell

   tatsh-rescue vm test /dev/sdX

A second drive is a copy of the first. Use ``dd`` (or any disk copy tool) while neither drive is
mounted.
