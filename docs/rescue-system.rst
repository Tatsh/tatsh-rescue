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

The first interactive root login of each boot runs ``tatsh-rescue rescue login``. It reports
whether the SSH server runs, displays the SSH host key fingerprints and short hints (starting
``sshd``, listing addresses, ``drop-privs``, and saving logs in the vault), and offers to load the
vault. Only ``y``, ``Y``, or ``yes`` accepts. The boot is marked before the prompt, so an
interrupted prompt does not return at the next login. Accepting prompts for the vault passphrase,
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

Aliases, exported variables, ``shopt`` and ``set -o`` options, readline variables, and key
bindings come from ``[image.bash]``. ``drop-privs`` (a shell as a throwaway unprivileged user),
``lll`` (list symbolic links), and ``man`` with colours are always defined. Functions and other
bash code go in script files listed in ``image.bash.files``. The build appends each file to the
bash settings of the rescue system, in order, and stops before it starts when a file cannot be
read:

.. code-block:: toml

   [image.bash]
   files = ["~/.config/tatsh-rescue/functions.bash"]

DNS
---

The rescue system uses systemd-resolved. With ``image.dig_fallback`` set, ``dig`` translates the
common arguments (``+short``, ``-t``, ``-x``, ``+search``) to ``resolvectl query`` and explains
the arguments it cannot translate (``@server``, ``+trace``, zone transfers) with exit status 2.
Every name is queried. A name that fails to resolve gives exit status 9. With
``DIG_STANDIN_DRYRUN`` set, ``dig`` only prints the ``resolvectl`` commands.

Self-test
---------

.. code-block:: shell

   tatsh-rescue rescue selftest

The self-test prints ``PASS name`` or ``FAIL name`` for each check and exits with status 1 when a
check fails. :doc:`testing` runs it in QEMU or VirtualBox.
