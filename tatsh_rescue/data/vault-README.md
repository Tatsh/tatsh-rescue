# Recovery vault

Written by `tatsh-rescue sync-vault`. Passphrases are not stored here. They are in the password manager.

## Layout

- `secureboot/` has the shared platform key and key exchange key (`PK.key`, `PK.crt`, `KEK.key`,
  `KEK.crt`, `GUID`) of every machine.
- `recovery-db/` has the signing key of the rescue drives (`db.key`, `db.crt`). Its certificate is
  in the db of every machine. It signs only the boot files of the rescue drives, never the UKI of a
  machine.
- `<host>/secureboot/` has the output of `tatsh-rescue secureboot reset` (variables before the
  reset in `current/`, signed `.auth` files, and `firmware/*.der` for enrolment in firmware setup).
- `<host>/luks/<uuid>.header`, `.dump`, and `.device` are LUKS header backups and dumps.
- `<host>/disks/` has one `sfdisk --dump` per disk and `lsblk.txt`.
- `<host>/efivars/` has PK, KEK, db, and dbx as of the last sync (EFI signature lists).
- `<host>/etc.bundle` is the etckeeper repository (`git clone etc.bundle etc`).
- `<host>/ssh/` has the SSH host keys.
- `<host>/etc/` has `crypttab`, `fstab`, the kernel command line (`cmdline`), `hostid` and
  `zpool.cache` (ZFS), `mdadm.conf`, `lvm/backup` and `lvm/archive` (LVM metadata), and the
  Secure Boot signing key of the machine (`portage/secureboot.pem` or `efikeys/`).
- `<host>/stuff/` is a copy of the configured host files directory (archives, old keys).
- `wifi/` has NetworkManager profiles with passwords.
- `rescue-ssh/` has the SSH key of the rescue drives (with a separate passphrase in the password
  manager). Its public half is in `~/.ssh/authorized_keys` of each machine.
- In the rescue system, `tatsh-rescue rescue load` (vault passphrase) puts the Wi-Fi profiles, the
  SSH key, and a `known_hosts` built from `<host>/ssh/*.pub` into memory.
- `tatsh-rescue/` has the source of `tatsh-rescue`, its requirements, and the settings of the last
  sync.

## Opening the vault

In the rescue system, `tatsh-rescue rescue vault open` mounts the vault of the boot drive at
`/vault`. On any Linux system:

```shell
cryptsetup open /dev/disk/by-partlabel/rescue-vault vault
mount /dev/mapper/vault /mnt
```

With two rescue drives plugged in, use the fourth partition of the drive (`/dev/sdX4`) in place of
`/dev/disk/by-partlabel/rescue-vault`. When done, run `umount /mnt` and `cryptsetup close vault`.

## Installing tatsh-rescue from the vault

```shell
python3 -m venv /tmp/tatsh-rescue
/tmp/tatsh-rescue/bin/pip install -r /mnt/tatsh-rescue/requirements.txt
PYTHONPATH=/mnt/tatsh-rescue/src /tmp/tatsh-rescue/bin/python -m tatsh_rescue --help
```

## Cases

### TPM unlock failure

After a firmware update or a Secure Boot change, type the LUKS passphrase at boot, then enrol the
TPM again for each volume in `<host>/etc/crypttab`:
`systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrs=7 DEVICE`.

### Damaged LUKS header

From the rescue system, run
`cryptsetup luksHeaderRestore DEVICE --header-backup-file <host>/luks/<uuid>.header`. The
`.device` file records the original device. Check `<host>/disks/lsblk.txt` first. Only the
passphrases and key slots as of the backup work afterwards.

### Lost partition table

Run `sfdisk DEVICE < <host>/disks/<disk>.sfdisk`, then check with `lsblk -f` before mounting.

### Secure Boot keys reset

After a reset or replacement of the keys (such as restoring the factory keys), boot with Secure
Boot off or in Setup Mode, then run `tatsh-rescue secureboot reset /vault`. If the firmware refuses
the writes, enrol `<host>/secureboot/firmware/*.der` in its key menu.

### ZFS pool

Open the member LUKS volumes with their passphrases (listed in `<host>/etc/crypttab`), then run
`zpool import -d /dev/mapper` to list pools and `zpool import -d /dev/mapper -f -R /mnt POOL`.

### LVM over LUKS

Open the member LUKS volumes (listed in `<host>/etc/crypttab`), then run `vgscan` and
`vgchange -ay` and mount the logical volumes. With damaged metadata, run
`vgcfgrestore -f <host>/etc/lvm/backup/VG VG` (older versions are in `<host>/etc/lvm/archive/`).

### Rebuilding /etc

Run `git clone <host>/etc.bundle /tmp/etc` and copy the files needed.

## Rescue system

- It boots with Secure Boot on only where the recovery certificate is in db.
- PCR 7 differs from a normal boot. The TPM does not unseal any key for it. Unlock volumes
  with their passphrases.
- The root is read-only (squashfs and dm-verity, with the root hash in the signed UKI). Changes
  go to memory.
