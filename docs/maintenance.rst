Maintenance
===========

Updating the drive
------------------

.. code-block:: shell

   tatsh-rescue update

``update`` powers off the test machine, builds, and writes the rescue drive. A drive with the
rescue layout is updated in place. The root and verity partitions are rewritten only when they do
not verify against the new build, and the EFI system partition is synchronised file by file. The
vault is not changed. Add ``--sync`` to also save this machine into the vault, and
``--skip-build`` to write the last build again.

Without a drive argument, commands use the drive with ``drives.serial`` when that is set, or else
the only USB drive with the rescue layout. With two copies plugged in, give a serial number or a
device.

Saving a machine into the vault
-------------------------------

.. code-block:: shell

   tatsh-rescue sync
   tatsh-rescue sync --dry-run

``sync`` copies LUKS headers, partition tables, Secure Boot variables, the etckeeper history, SSH
host keys, selected ``/etc`` files, Wi-Fi profiles, the shared keys, and the source of this
program with its settings. Files in the vault are never deleted. ``--dry-run`` opens the vault
read-only and lists what would be copied.

Run ``sync`` on each machine whose recovery material belongs in the vault. On a machine without
this program, the vault includes its source (``tatsh-rescue/`` in the vault, see the vault
README).

Wi-Fi passwords stored in KWallet are read from the wallet of the user who ran ``sudo`` (or
``sync.wallet_user``) and written into the vault copies only.

Mounting the vault on a running machine
---------------------------------------

.. code-block:: shell

   tatsh-rescue vault mount
   tatsh-rescue vault mount --read-only --keyring
   tatsh-rescue vault unmount

The vault is mounted at ``drives.vault_mount``. Its files belong to root.
``vault store-passphrase`` stores the passphrase in the keyring, and ``--keyring`` (or
``drives.passphrase_from_keyring``) reads it instead of prompting. A keyring that does not respond
within ``drives.keyring_timeout`` seconds is skipped.

SSH host keys for the rescue system
-----------------------------------

.. code-block:: shell

   tatsh-rescue known-hosts

``known-hosts`` collects the host keys of the machines in ``known_hosts.aliases`` from your
``~/.ssh/known_hosts`` and from the host keys of this machine. The next build installs the result
as ``/etc/ssh/ssh_known_hosts``.

Progress and time limits
------------------------

On a terminal, ``build``, ``write``, ``sync``, ``vm test``, and the Secure Boot commands display a
checklist of steps with a spinner and the latest output line. Commands that prompt (``sudo``,
``cryptsetup``) pause the display. With ``--debug`` or without a terminal, the steps are log
messages instead.

A failed command includes its last lines of output in the error. ``VBoxManage``, the keyring,
``udevadm settle``, ``nmcli``, and mirror downloads have time limits. A build step that takes
hours (Portage) does not have a limit but displays its elapsed time.
