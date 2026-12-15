# Recovery vault

Written by `tatsh-rescue sync`. Passphrases are not stored here.

## Layout

- `secureboot/` has the shared platform key and key exchange key (`PK.key`, `PK.crt`, `KEK.key`,
  `KEK.crt`, `GUID`).
- `recovery-db/` has the signing key of the rescue drives (`db.key`, `db.crt`). Its certificate is
  appended to the db of every machine. It signs only the boot files of the rescue drives.
- `<host>/secureboot/` has the output of `tatsh-rescue secureboot reset` (variables before the
  reset in `current/`, signed `.auth` files, and `firmware/` for enrolment in firmware setup).
- `<host>/luks/<uuid>.header`, `.dump`, and `.device` are LUKS header backups.
- `<host>/disks/` has one `sfdisk --dump` per disk and `lsblk.txt`.
- `<host>/efivars/` has PK, KEK, db, and dbx as of the last sync (EFI signature lists).
- `<host>/etc.bundle` is the etckeeper repository (`git clone etc.bundle etc`).
- `<host>/ssh/` and `<host>/etc/` have the SSH host keys and selected configuration files.
- `<host>/files/` is a copy of the configured host files directory.
- `wifi/` has NetworkManager profiles with passwords.
- `rescue-ssh/` has the SSH keys of the rescue drives.
- `tatsh-rescue/` has the source of `tatsh-rescue`, its requirements, and the settings of the last
  sync.

## Opening the vault

In the rescue system, `tatsh-rescue rescue vault open` mounts the vault of the boot drive at
`/vault`. On any Linux system:

```shell
cryptsetup open /dev/disk/by-partlabel/rescue-vault vault
mount /dev/mapper/vault /mnt
```

## Installing tatsh-rescue from the vault

```shell
python3 -m venv /tmp/tatsh-rescue
/tmp/tatsh-rescue/bin/pip install -r /mnt/tatsh-rescue/requirements.txt
PYTHONPATH=/mnt/tatsh-rescue/src /tmp/tatsh-rescue/bin/python -m tatsh_rescue --help
```

## Cases

### TPM unlock failure

Type the LUKS passphrase at boot, then enrol the TPM again for each volume in
`<host>/etc/crypttab`:
`systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrs=7 DEVICE`.

### Damaged LUKS header

From the rescue system, run
`cryptsetup luksHeaderRestore DEVICE --header-backup-file <host>/luks/<uuid>.header`. The
`.device` file records the original device. Check `<host>/disks/lsblk.txt` first.

### Lost partition table

Run `sfdisk DEVICE < <host>/disks/<disk>.sfdisk`, then check with `lsblk -f` before mounting.

### Secure Boot keys reset

Boot with Secure Boot off or in Setup Mode, then run `tatsh-rescue secureboot reset /vault`. If the
firmware refuses the writes, enrol `<host>/secureboot/firmware/*.der` in its key menu.

### ZFS pool

Open the member LUKS volumes (listed in `<host>/etc/crypttab`), then run
`zpool import -d /dev/mapper` to list pools and `zpool import -d /dev/mapper -f -R /mnt POOL`.

### LVM over LUKS

Open the member LUKS volumes, then run `vgscan` and `vgchange -ay`. With damaged metadata, run
`vgcfgrestore -f <host>/etc/lvm/backup/VG VG`.

### Rebuilding /etc

Run `git clone <host>/etc.bundle /tmp/etc` and copy the files needed.
