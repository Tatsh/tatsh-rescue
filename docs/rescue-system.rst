Rescue system
=============

The rescue system is Gentoo with systemd. Other init systems are not supported. Its root file
system is read-only (SquashFS with dm-verity), and changes go to memory.

Booting
-------

systemd-boot shows the rescue system and, when ``image.memtest`` is set and the image has it,
memtest86+. Secure Boot works on every machine whose db has the recovery certificate. PCR 7
differs from a normal boot and the TPM does not unseal volumes. Unlock volumes with their
passphrases.

With ``image.autologin`` set, ``image.autologin_user`` is logged in on ``image.autologin_tty``.

Loading the vault at login
--------------------------

The first interactive login of each boot runs ``tatsh-rescue rescue login``. It displays the SSH
host key fingerprints and offers to load the vault. Accepting prompts for the vault passphrase,
then:

* Wi-Fi profiles with a stored password go to NetworkManager in memory.
* The SSH keys listed in ``image.ssh_keys`` are copied from ``image.vault_ssh_dir`` in the vault to
  ``/root/.ssh`` and added to an ``ssh-agent`` in the login shell.
* A ``known_hosts`` file is built from the SSH host keys of every machine in the vault.

The vault is opened read-only and closed again. The vault of another drive that is plugged in is
never used. The command finds the drive that systemd-boot started from.

The same steps are available as commands:

.. code-block:: shell

   tatsh-rescue rescue load
   tatsh-rescue rescue vault open
   tatsh-rescue rescue vault close

``rescue vault open`` mounts the vault read-write at ``image.vault_mount`` (``/vault``) and
creates ``logs/`` in it for notes and logs that need to persist.

Shell
-----

Aliases, functions, exported variables, ``shopt`` and ``set -o`` options, readline variables, and
key bindings come from ``[image.bash]``. ``drop-privs`` (a shell as a throwaway unprivileged user),
``lll`` (list symbolic links), and ``man`` with colours are always defined. Each entry of
``image.bash.functions`` maps a function name to its body:

.. code-block:: toml

   [image.bash.functions]
   enter = 'mkdir -p "$1" && cd "$1"'

DNS
---

The rescue system uses systemd-resolved. With ``image.dig_fallback`` set, ``dig`` translates the
common arguments (``+short``, ``-t``, ``-x``, ``+search``) to ``resolvectl query`` and explains
the arguments it cannot translate (``@server``, ``+trace``, zone transfers).

Self-test
---------

.. code-block:: shell

   tatsh-rescue rescue selftest

The self-test prints ``PASS name`` or ``FAIL name`` for each check and exits with status 1 when a
check fails. :doc:`testing` runs it in VirtualBox.
