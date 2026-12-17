Design
======

One program on both sides
-------------------------

The build installs this program into the rescue system (a virtual environment in
``/opt/tatsh-rescue`` with its requirements and a ``tatsh-rescue`` command) together with the
resolved settings. The rescue side (loading the vault, the login offer, ``dig``, and the
self-test) is Python as well. Shell remains only where a shell must evaluate the result, such as
``eval "$(tatsh-rescue rescue login)"`` in the login profile.

Every file installed into the image is generated from settings by :py:mod:`tatsh_rescue.render`.
There are no fixed copies of ``make.conf``, ``dracut.conf``, unit files, or ``bashrc``. Optional
parts (automatic login, read-only ESP, ``dig``, SSH host blocks, console log level, memtest86+)
are installed only when enabled and removed from an existing chroot when disabled.

One drive
---------

The tool assumes a single rescue drive and finds it by its partition names. Copies made with
``dd`` have the same layout, vault, and passphrase. The keyring entry, the device-mapper name, and
the mount point do not depend on the serial number.

Privileges
----------

``build``, ``write``, ``sync-vault``, and the Secure Boot commands need root. Started as another
user, each one runs itself again through ``sudo`` with the resolved settings in a private temporary
file, and exits with the status of the root process. ``vault`` runs single steps through
``sudo``. ``vm`` runs as the user.

Errors
------

Expected failures (an invalid setting, a missing drive, a failed system program, a bad signature,
a time limit) end the command with ``Error:`` and a message, without a traceback. Other
exceptions show their traceback.

Trust
-----

* The stage3 list and archive are verified against the Gentoo release key fingerprint
  (``build.release_key_fingerprint``) in a temporary GnuPG home.
* The root file system is a SquashFS image protected by dm-verity. The root hash is on the
  kernel command line inside the signed unified kernel image, and the partition UUIDs are derived
  from it.
* systemd-boot, the unified kernel image, and memtest86+ are signed with the recovery key only.
* Before hashing, the image is checked for paths that must not be present
  (``image.root_forbidden``) and for dangling symbolic links.
* The Microsoft KEK certificates and the Intel ME archives must match pinned SHA-256 values.
