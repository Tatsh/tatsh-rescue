Maintenance
===========

Updating the drive
------------------

.. code-block:: shell

   tatsh-rescue update
   tatsh-rescue update --apply

``build``, ``write``, ``sync-vault``, and ``update`` rehearse unless ``--apply`` is given. A
rehearsal runs the checks and lists the steps (lines starting with ``[dry-run]``) without changing
the drive, the test image, or the build directory. ``update`` passes ``--apply`` on to each step.

``update --apply`` powers off the test machine, builds, and writes the rescue drive. A drive with
the rescue layout is updated in place. The root and verity partitions are rewritten only when they
do not verify against the new build, and the EFI system partition is synchronised file by file.
The vault is not changed. Add ``--sync-vault`` to also save this machine into the vault, and
``--skip-build`` to write the last build again. Partitions of the drive that the desktop mounted
are unmounted with ``udisksctl`` before the drive is written.

Without a drive argument, commands use the drive with ``drives.serial`` when that is set, or else
the only USB drive with the rescue layout. With two copies plugged in, give a serial number or a
device.

Saving a machine into the vault
-------------------------------

.. code-block:: shell

   tatsh-rescue sync-vault
   tatsh-rescue sync-vault --apply

``sync-vault`` copies LUKS headers, partition tables, Secure Boot variables, the etckeeper history,
SSH host keys, selected ``/etc`` files, Wi-Fi profiles, the shared keys, and this program as a
single file with its settings. ``sync-vault.host-files-dir`` goes to ``<host>/stuff/``
(``sync-vault.host-files-vault-dir``) with its file modes. Files in ``/etc`` are saved under
``<host>/etc/`` with the names in ``sync-vault.etc-files`` (``kernel/cmdline`` as ``cmdline``,
``zfs/zpool.cache`` as ``zpool.cache``). Files in the vault are never deleted. The changes are
listed on the terminal. Without ``--apply``, the vault is opened read-only and the files that
would be copied are listed.

Run ``sync-vault`` on each machine whose recovery material belongs in the vault. On a machine
without this program, run ``tatsh-rescue/tatsh-rescue`` from the vault (see the vault README).

The single file
---------------

.. code-block:: shell

   tatsh-rescue bundle

``bundle`` builds this program into one file with PyInstaller, using the system ``python3``
(``bundle.python``), and links it statically with ``staticx`` (``bundle.static``). ``staticx``
refuses libraries with a run path (Gentoo sets one on ``libsqlite3``). ``bundle`` replaces them
with copies stripped by ``patchelf`` first. The result runs on x86-64 Linux systems without Python
or a matching C library, as long as the programs it calls are in ``PATH``. It goes to
``bundle.directory`` (``~/.local/state/tatsh-rescue/bundle`` by default) with a record of the
source it was built from. A rerun with the same source is skipped (``--force`` builds again).

To build with a Python managed by uv, set ``bundle.managed-python`` to ``true`` and
``bundle.python`` to a version such as ``3.14``. Install it with ``uv python install`` unless uv
downloads Python versions itself.

``sync-vault --apply`` refuses when the file is missing or was built from other source, and
``update --sync-vault --apply`` runs ``bundle`` first. Run from the single file, ``sync-vault``
copies the running program, and ``build`` is refused (it installs the source into the rescue
system).

Wi-Fi passwords stored in KWallet are read from the wallet of the user who ran ``sudo`` (or
``sync-vault.wallet-user``) and written into the vault copies only.

Mounting the vault on a running machine
---------------------------------------

.. code-block:: shell

   tatsh-rescue vault mount
   tatsh-rescue vault mount --read-only --keyring
   tatsh-rescue vault unmount

The vault is mounted at ``drives.vault-mount``. Its files belong to root. The device-mapper name
of the vault is ``drives.vault-map-name`` followed by the serial number of the drive. A mount
point with the vault of another drive is refused. ``vault unmount DRIVE`` closes the vault of
DRIVE when it is open but not mounted.
``vault store-passphrase`` stores the passphrase in the keyring, and ``--keyring`` (or
``drives.passphrase-from-keyring``) reads it instead of prompting. A keyring that does not respond
within ``drives.keyring-timeout`` seconds is skipped.

SSH host keys for the rescue system
-----------------------------------

.. code-block:: shell

   tatsh-rescue known-hosts

``known-hosts`` collects the host keys of the machines in ``known-hosts.aliases`` from your
``~/.ssh/known_hosts`` and from the host keys of this machine. The next build installs the result
as ``/etc/ssh/ssh_known_hosts``.

Progress and time limits
------------------------

On a terminal, ``build``, ``write``, ``sync-vault``, ``vm test``, and the Secure Boot commands
display a checklist of steps with a spinner and the latest output line. Commands that prompt
(``sudo``, ``cryptsetup``) pause the display. With ``--debug`` or without a terminal, the steps are
log messages instead.

A failed command includes its last lines of output in the error. ``VBoxManage``, the keyring,
``udevadm settle``, ``nmcli``, and mirror downloads have time limits. A build step that takes
hours (Portage) does not have a limit but displays its elapsed time.
