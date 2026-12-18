tatsh-rescue
============

.. include:: badges.rst

``tatsh-rescue`` builds a small Gentoo rescue system, signs it for Secure Boot, and writes it to a
USB drive that also has an encrypted vault with the recovery material of your machines (LUKS
headers, partition tables, Secure Boot keys, SSH host keys, Wi-Fi profiles). The same command
updates the drive, saves each machine into the vault, mounts the vault on a running machine,
manages the shared Secure Boot keys, and boots the drive in QEMU or VirtualBox to run a self-test.

The generated rescue system supports systemd only.

Everything that differs between users (drive serial number, host names, packages, Portage and
dracut options, bash settings, SSH hosts, key names, and paths) comes from the configuration file.
Copies of the drive made with ``dd`` work the same way as the original.

.. toctree::
   :maxdepth: 2
   :caption: Guide

   getting-started
   configuration
   maintenance
   secure-boot
   rescue-system
   testing
   design

Commands
--------

.. click:: tatsh_rescue.main:main
   :prog: tatsh-rescue
   :nested: full

.. only:: html

   API reference
   -------------

   .. automodule:: tatsh_rescue.config
      :members:

   .. automodule:: tatsh_rescue.build
      :members:

   .. automodule:: tatsh_rescue.render
      :members:

   .. automodule:: tatsh_rescue.bundle
      :members:

   .. automodule:: tatsh_rescue.write
      :members:

   .. automodule:: tatsh_rescue.sync
      :members:

   .. automodule:: tatsh_rescue.vault
      :members:

   .. automodule:: tatsh_rescue.secureboot
      :members:

   .. automodule:: tatsh_rescue.rescue
      :members:

   .. automodule:: tatsh_rescue.dig
      :members:

   .. automodule:: tatsh_rescue.vm
      :members:

   .. automodule:: tatsh_rescue.vmbase
      :members:

   .. automodule:: tatsh_rescue.qemu
      :members:

   .. automodule:: tatsh_rescue.virtualbox
      :members:

   .. automodule:: tatsh_rescue.signals
      :members:

   .. automodule:: tatsh_rescue.sshkey
      :members:

   .. automodule:: tatsh_rescue.devices
      :members:

   .. automodule:: tatsh_rescue.image
      :members:

   .. automodule:: tatsh_rescue.knownhosts
      :members:

   .. automodule:: tatsh_rescue.kwallet
      :members:

   .. automodule:: tatsh_rescue.update
      :members:

   .. automodule:: tatsh_rescue.main
      :members: IMAGE_SETTINGS_PATH

   .. automodule:: tatsh_rescue.typing
      :members:

   .. automodule:: tatsh_rescue.privilege
      :members:

   .. automodule:: tatsh_rescue.progress
      :members:

   .. automodule:: tatsh_rescue.system
      :members:

   .. automodule:: tatsh_rescue.data
      :members:

   .. automodule:: tatsh_rescue.errors
      :members:

   Indices and tables
   ==================

   * :ref:`genindex`
   * :ref:`modindex`
