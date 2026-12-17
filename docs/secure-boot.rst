Secure Boot keys
================

Every machine trusts the same platform key (PK) and key exchange key (KEK), and its db has the
certificate of the recovery signing key next to its existing db entries. The rescue drive is signed
with the recovery key only. Each machine continues to sign its kernel with its db key.

Creating the keys
-----------------

.. code-block:: shell

   tatsh-rescue secureboot keys
   tatsh-rescue secureboot keys --apply

The command creates ``secureboot/PK.*``, ``secureboot/KEK.*``, ``secureboot/GUID``, and
``recovery-db/db.*`` in ``sync-vault.shared_dir``. Without ``--apply``, it rehearses in a
temporary copy of the directory. Existing keys are not replaced (an empty file counts as missing).
Names (followed by the year), key size, and validity come from ``secure_boot.key_names``, ``key_bits``, and
``key_days``. A directory with keys of the per-machine layout (``*/secureboot/PK.key``) is
refused. ``sync-vault`` merges the directory into the vault root.

Moving a machine to the shared keys
-----------------------------------

.. code-block:: shell

   tatsh-rescue secureboot reset /var/lib/tatsh-rescue/keys
   tatsh-rescue secureboot reset --apply /var/lib/tatsh-rescue/keys

Without ``--apply`` every step is rehearsed in a temporary directory. With ``--apply``, run the
command again after each step until it reports that it is done:

#. In User Mode with another platform key, the command saves PK, KEK, db, dbx, and the
   ``efi-readvar`` text under ``<host>/secureboot/current/`` (an empty file is saved again) and
   prepares signed ``.auth`` files and ``firmware/`` for firmware setup (``PK.der``, ``PK.esl``,
   ``PK.auth``, ``KEK-1-microsoft-2011.der``, ``KEK-2-microsoft-2023.der``, ``KEK-3-own.der``,
   ``KEK.esl``, ``KEK.auth``, ``db-append-1.der``, ``db-current.esl``, and ``dbx-current.esl``).
   Then enter firmware setup and either delete the platform key (Setup Mode) or enrol
   ``firmware/PK.der`` as PK and the ``firmware/KEK-*.der`` files as KEK (set the first, append
   the others).
#. In Setup Mode, the command requires the saved db and dbx, restores db and dbx when the firmware
   cleared them, then writes KEK and PK and reads each back.
#. With the shared keys enrolled, the command appends the recovery certificate to db, signed with
   the KEK, checks that every earlier db entry is still present, and prints PK, KEK, and db with
   ``efi-readvar -v``.

Files are created with umask 077. A failed write reports whether the firmware is in Setup Mode and
the size of each variable.

The KEK has the Microsoft KEK certificates from ``secure_boot.extra_kek`` (each with a pinned
SHA-256) and the shared KEK. dbx is not changed. After a reset, type the LUKS passphrase once and
enrol the TPM again (PCR 7 changes).

When the firmware refuses a write, the command copies ``firmware/`` to the EFI system partition
and lists the files to enrol in firmware setup.

Finding the private keys of enrolled certificates
-------------------------------------------------

.. code-block:: shell

   tatsh-rescue secureboot find-keys

The command reads PK, KEK, and db and searches btrfs and vfat file systems (``/mnt`` and
``/media`` excluded) for PEM private keys whose public key matches an enrolled certificate. It
lists the enrolled certificates first, then each key file with every enrolled certificate it
matches. Encrypted keys are listed for a manual check.
