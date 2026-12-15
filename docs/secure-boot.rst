Secure Boot keys
================

Every machine trusts the same platform key (PK) and key exchange key (KEK), and its db has the
certificate of the recovery signing key next to its existing db entries. The rescue drive is signed
with the recovery key only. Each machine continues to sign its kernel with its db key.

Creating the keys
-----------------

.. code-block:: shell

   tatsh-rescue secureboot keys

The command creates ``secureboot/PK.*``, ``secureboot/KEK.*``, ``secureboot/GUID``, and
``recovery-db/db.*`` in ``sync.shared_dir``. Existing keys are not replaced. Names, key size, and
validity come from ``secure_boot.key_names``, ``key_bits``, and ``key_days``. ``sync`` merges the
directory into the vault root.

Moving a machine to the shared keys
-----------------------------------

.. code-block:: shell

   tatsh-rescue secureboot reset /var/lib/tatsh-rescue/keys
   tatsh-rescue secureboot reset --apply /var/lib/tatsh-rescue/keys

Without ``--apply`` every step is rehearsed in a temporary directory. With ``--apply``, run the
command again after each step until it reports that it is done:

#. In User Mode with another platform key, the command saves PK, KEK, db, and dbx under
   ``<host>/secureboot/current/`` and prepares signed ``.auth`` files and ``firmware/`` (DER files
   for firmware setup). Then enter firmware setup and either delete the platform key (Setup Mode)
   or enrol ``firmware/PK.der`` as PK and ``firmware/KEK-*.der`` as KEK, in order.
#. In Setup Mode, the command restores db and dbx when the firmware cleared them, then writes KEK
   and PK and reads each back.
#. With the shared keys enrolled, the command appends the recovery certificate to db, signed with
   the KEK, and checks that every earlier db entry is still present.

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
``/media`` excluded) for PEM private keys whose public key matches an enrolled certificate.
Encrypted keys are listed for a manual check.
