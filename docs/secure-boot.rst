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
``recovery-db/db.*`` in ``sync-vault.shared-dir``. Without ``--apply``, it rehearses in a
temporary copy of the directory. Existing keys are not replaced (an empty file counts as missing).
Names (followed by the year), key size, and validity come from ``secure-boot.key-names``,
``key-bits``, and ``key-days``. A directory with keys of the per-machine layout
(``*/secureboot/PK.key``) is refused. ``sync-vault`` merges the directory into the vault root.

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

The KEK has the Microsoft KEK certificates from ``secure-boot.extra-kek`` (each with a pinned
SHA-256) and the shared KEK. dbx is not changed. After a reset, type the LUKS passphrase once and
enrol the TPM again (PCR 7 changes).

When the firmware refuses a write, the command copies ``firmware/`` to the EFI system partition
and lists the files to enrol in firmware setup.

Adding a certificate to the KEK of a machine with its own PK
------------------------------------------------------------

.. code-block:: shell

   tatsh-rescue secureboot append-kek /path/to/PK.key
   tatsh-rescue secureboot append-kek /path/to/PK.key --apply

The Microsoft KEK CA 2011 expired in June 2026, and Microsoft signs new db and dbx updates with the
Microsoft KEK 2K CA 2023. On a machine that keeps its own PK, this command appends the certificate
named by ``secure-boot.append-kek`` (``microsoft-2023``, or ``--certificate``) from
``secure-boot.extra-kek`` to KEK. The update is signed with the private key of the enrolled PK, and
the existing KEK entries are not changed. The machine must be in User Mode, PK must have exactly
one certificate, and the key must match it. Without ``--apply``, the signed update is built and
discarded. When KEK already includes the certificate, the command stops without a change. After a
write, type the LUKS passphrase once and enrol the TPM again (PCR 7 changes).

Finding the private keys of enrolled certificates
-------------------------------------------------

.. code-block:: shell

   tatsh-rescue secureboot find-keys

The command reads PK, KEK, and db and searches btrfs and vfat file systems (``/mnt`` and
``/media`` excluded) for PEM private keys whose public key matches an enrolled certificate. It
lists the enrolled certificates first, then each key file with every enrolled certificate it
matches. Encrypted keys are listed for a manual check.
