"""Settings from defaults, the configuration file, and command line options."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Literal, cast
import tomllib

from platformdirs import user_config_path, user_data_path, user_state_path
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .errors import RescueError
from .typing import AbsolutePattern, ExpandedPath  # ruff: ignore[typing-only-first-party-import]

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .typing import SettingsSection

__all__ = ('APP_NAME', 'CONFIG_DIR', 'CONFIG_PATH', 'DATA_DIR', 'STATE_DIR', 'SYSTEM_STATE_DIR',
           'BashSettings', 'BuildSettings', 'BundleSettings', 'ConfigError', 'DracutSettings',
           'DriveSettings', 'ImageSettings', 'KEKCertificate', 'KeyNames', 'KnownHostsSettings',
           'MEIArchive', 'MEIFile', 'MEISettings', 'PortageSettings', 'QEMUSettings', 'Repository',
           'SSHHost', 'SSHKeySettings', 'SecureBootSettings', 'Settings', 'SyncSettings',
           'VMSettings', 'load_settings')

APP_NAME = 'tatsh-rescue'
"""Application name used for directories.

:meta hide-value:
"""
CONFIG_DIR = user_config_path(APP_NAME, appauthor=False)
"""User configuration directory.

:meta hide-value:
"""
CONFIG_PATH = CONFIG_DIR / 'config.toml'
"""Default configuration file.

:meta hide-value:
"""
DATA_DIR = user_data_path(APP_NAME, appauthor=False)
"""User data directory (default location of the Intel ME tools archives).

:meta hide-value:
"""
STATE_DIR = user_state_path(APP_NAME, appauthor=False)
"""User state directory (generated files, logs, the test image).

:meta hide-value:
"""
SYSTEM_STATE_DIR = Path('/var/lib') / APP_NAME
"""State directory for files that root creates (the build).

:meta hide-value:
"""


class ConfigError(RescueError):
    """Raised when the configuration file cannot be read or has invalid settings."""


def _hyphenate(name: str) -> str:
    return name.replace('_', '-')


class _Model(BaseModel):
    model_config = ConfigDict(alias_generator=_hyphenate,
                              extra='forbid',
                              frozen=True,
                              serialize_by_alias=True,
                              validate_by_alias=True,
                              validate_by_name=True)


class MEIFile(_Model):
    """A file copied from an extracted Intel ME tools archive."""

    executable: bool = False
    """Whether the copy is executable."""
    source: str
    """Path inside the extracted archive."""
    target: str
    """Path under the archive's target directory in ``/opt/intel-me``."""


class MEIArchive(_Model):
    """An Intel (CS)ME System Tools archive installed into the rescue system."""

    description: str
    """Text for the build manifest."""
    files: tuple[MEIFile, ...]
    """Files to install."""
    name: str
    """File name of the archive, searched for anywhere under :py:attr:`MEISettings.directory`."""
    sha256: str = Field(pattern=r'^[0-9a-f]{64}$')
    """Pinned SHA-256 of the archive."""
    target: str
    """Directory under ``/opt/intel-me``."""


class MEISettings(_Model):
    """Intel (CS)ME tools included in the rescue system."""

    archives: tuple[MEIArchive, ...] = ()
    """
    Archives to install.

    Each must match its pinned SHA-256. No tools are installed when empty.
    """
    directory: ExpandedPath = DATA_DIR
    """
    Directory searched recursively for the archives.

    The first copy of an archive (in path order) that matches its pinned SHA-256 is used.
    """
    readme: str = (
        'Intel (CS)ME firmware tools. Each directory is named after the tools release; check\n'
        'the firmware version against the target machine before flashing.\n')
    """Text of ``/opt/intel-me/README``."""


class Repository(_Model):
    """A Portage repository added to the build chroot."""

    name: str
    """Repository name."""
    sync_type: str = 'git'
    """``sync-type`` in ``repos.conf``."""
    sync_uri: str
    """``sync-uri`` in ``repos.conf``."""


class PortageSettings(_Model):
    """Portage configuration of the build chroot."""

    common_flags: str = '-O2 -pipe -march=x86-64 -mtune=generic'
    """``COMMON_FLAGS`` (also used for C, C++, and Fortran)."""
    emerge_default_opts: str = '--binpkg-respect-use=y --jobs=2'
    """``EMERGE_DEFAULT_OPTS``."""
    features: str = 'getbinpkg binpkg-request-signature'
    """``FEATURES``."""
    install_mask: tuple[str, ...] = ('/boot/amd-uc.img', '/boot/intel-uc.img', '/etc/conf.d',
                                     '/etc/cron.daily', '/etc/cron.monthly', '/etc/cron.weekly',
                                     '/etc/grub.d', '/etc/init.d', '/etc/runlevels',
                                     '/etc/user/init.d', '/usr/lib/rc')
    """``INSTALL_MASK`` entries."""
    make_conf: dict[str, str] = Field(default_factory=lambda: {'LC_MESSAGES': 'C.utf8'})
    """Other ``make.conf`` variables."""
    package_accept_keywords: dict[str, str] = Field(default_factory=dict)
    """Atom to keywords for ``package.accept_keywords``."""
    package_license: dict[str, str] = Field(
        default_factory=lambda:
        {'sys-kernel/linux-firmware': 'linux-fw-redistributable no-source-code'})
    """Atom to licences for ``package.license``."""
    package_use: dict[str, str] = Field(
        default_factory=lambda: {
            'dev-vcs/git': '-perl -rust -webdav',
            'net-fs/cifs-utils': '-acl -ads -python',
            'net-misc/networkmanager': '-concheck -introspection -modemmanager -ppp',
            'net-misc/openssh': 'livecd',
            'net-wireless/wpa_supplicant': 'dbus',
            'sys-apps/systemd': 'cryptsetup',
            'sys-fs/btrfs-progs': '-man',
            'sys-fs/lvm2': 'lvm',
            'sys-fs/squashfs-tools': 'zstd',
            'sys-fs/zfs': 'dist-kernel -initramfs',
            'sys-kernel/gentoo-kernel': '-initramfs'
        })
    """Atom to USE flags for ``package.use``."""
    packages: tuple[str,
                    ...] = ('app-admin/testdisk', 'app-arch/7zip', 'app-crypt/chntpw',
                            'app-crypt/efitools', 'app-crypt/sbsigntools', 'app-crypt/tpm2-tools',
                            'app-editors/nano', 'app-editors/vim', 'app-misc/jq', 'app-misc/tmux',
                            'app-shells/bash-completion', 'dev-debug/strace', 'dev-util/xxd',
                            'dev-vcs/git', 'net-analyzer/mtr', 'net-analyzer/nmap',
                            'net-analyzer/tcpdump', 'net-fs/cifs-utils', 'net-fs/sshfs',
                            'net-misc/networkmanager', 'net-misc/openssh', 'net-misc/rsync',
                            'sys-apps/arch-chroot', 'sys-apps/dmidecode', 'sys-apps/flashrom',
                            'sys-apps/gptfdisk', 'sys-apps/memtest86+', 'sys-apps/nvme-cli',
                            'sys-apps/pciutils', 'sys-apps/pv', 'sys-apps/smartmontools',
                            'sys-apps/usbutils', 'sys-block/parted', 'sys-boot/efibootmgr',
                            'sys-devel/bc', 'sys-fs/btrfs-progs', 'sys-fs/cryptsetup',
                            'sys-fs/ddrescue', 'sys-fs/dosfstools', 'sys-fs/e2fsprogs',
                            'sys-fs/exfatprogs', 'sys-fs/lvm2', 'sys-fs/mdadm', 'sys-fs/ntfs3g',
                            'sys-fs/squashfs-tools', 'sys-fs/xfsprogs', 'sys-fs/zfs',
                            'sys-kernel/dracut', 'sys-kernel/gentoo-kernel',
                            'sys-kernel/linux-firmware', 'sys-process/htop', 'sys-process/lsof')
    """World set of the rescue system. A package removed here is removed from the image."""
    repositories: tuple[Repository, ...] = ()
    """Repositories added to the chroot (synced with ``emaint`` after ``git`` is installed)."""
    use: str = (
        'bash-completion -X -bluetooth -cups -gtk -gui -pipewire -pulseaudio -qt5 -qt6 -wayland')
    """Global ``USE``."""


class DracutSettings(_Model):
    """dracut configuration for the rescue initrd."""

    add_drivers: tuple[str, ...] = ('dm-verity', 'overlay', 'squashfs')
    """``add_drivers``."""
    add_modules: tuple[str, ...] = ('dm', 'systemd', 'systemd-veritysetup')
    """``add_dracutmodules``."""
    compress: str = 'zstd'
    """``compress``."""
    extra: dict[str, str] = Field(default_factory=dict)
    """Other ``dracut.conf`` options (values are written as given, inside double quotes)."""
    hostonly: bool = False
    """``hostonly`` (a rescue initrd needs every storage driver)."""
    omit_drivers: tuple[str, ...] = ('amdgpu', 'i915', 'nouveau', 'radeon', 'xe')
    """``omit_drivers``."""
    omit_modules: tuple[str, ...] = ('network', 'network-manager', 'plymouth', 'zfs')
    """``omit_dracutmodules``. The zfs module replaces the verity root mount."""


class SSHHost(_Model):
    """A ``Host`` block of the SSH client configuration in the rescue system."""

    options: dict[str, str]
    """Option to value, such as ``{'User': 'admin', 'Port': '2222'}``."""
    patterns: tuple[str, ...]
    """Host patterns."""


class BashSettings(_Model):
    """Interactive bash settings of the rescue system."""

    aliases: dict[str, str] = Field(
        default_factory=lambda: {
            'grep': 'grep --color=auto',
            'l': 'ls -lh',
            'la': 'ls -lha',
            'll': 'ls -lh',
            'lt': 'ls -lh --sort=time',
            'ltr': 'ls -lh --sort=time -r'
        })
    """Alias name to command."""
    bindings: tuple[str, ...] = ()
    """Arguments of ``bind`` calls, such as ``-m vi-insert '"\\e[A": history-search-backward'``."""
    environment: dict[str, str] = Field(
        default_factory=lambda: {
            'EDITOR': 'vim',
            'HISTCONTROL': 'ignoreboth:erasedups',
            'HISTFILESIZE': '100000',
            'HISTSIZE': '10000',
            'HISTTIMEFORMAT': '%Y-%m-%d %H:%M:%S  '
        })
    """Exported variables. Values are quoted for the shell."""
    files: tuple[ExpandedPath, ...] = ()
    """
    Bash scripts appended in order after the other settings, for functions and completions.

    A leading ``~`` is expanded. ``drop-privs``, ``lll``, and ``man`` are always defined.
    """
    readline: dict[str, str] = Field(
        default_factory=lambda: {
            'completion-query-items': '200',
            'mark-symlinked-directories': 'on',
            'show-all-if-ambiguous': 'on'
        })
    """Readline variable to value (``bind 'set NAME VALUE'``)."""
    set_options: tuple[str, ...] = ()
    """Options for ``set -o``, such as ``vi``."""
    shopt: tuple[str, ...] = ('checkwinsize', 'cmdhist', 'histappend')
    """Options for ``shopt -s``."""


class ImageSettings(_Model):
    """Contents and behaviour of the rescue system."""

    add_dir: tuple[AbsolutePattern, ...] = ()
    """
    Absolute glob patterns of directories copied in full into ``/root`` of the rescue system.

    Each pattern must match at least one directory, and each match becomes ``/root/<name>``. The
    root image is not encrypted. Put secrets in the vault instead.
    """
    add_file: tuple[AbsolutePattern, ...] = ()
    """
    Absolute glob patterns of files copied into ``/root`` of the rescue system.

    Each pattern must match at least one file, and each match becomes ``/root/<name>``. The root
    image is not encrypted. Put secrets in the vault instead.
    """
    autologin: bool = True
    """Log in on the first console without a password."""
    autologin_tty: str = 'tty1'
    """Console with automatic login."""
    autologin_user: str = 'root'
    """User logged in automatically."""
    bash: BashSettings = Field(default_factory=BashSettings)
    """Interactive bash settings."""
    boot_menu_timeout: int = Field(default=5, ge=0)
    """systemd-boot menu timeout in seconds."""
    console_loglevel: int | None = Field(default=3, ge=0, le=8)
    """Kernel messages above this severity level go to the console (``kernel.printk``). When
    unset, the kernel default applies."""
    deadlinks_allowed: tuple[str, ...] = ('/usr/lib/environment.d/99-environment.conf',)
    """Symbolic links allowed to dangle in the root image."""
    dig_fallback: bool = True
    """Install a ``dig`` command that translates to ``resolvectl query``."""
    disable_services: tuple[str, ...] = ('sshd.service',)
    """systemd units disabled in the image."""
    enable_services: tuple[str, ...] = ('NetworkManager.service', 'systemd-resolved.service')
    """systemd units enabled in the image."""
    esp_read_only: bool = True
    """Mount the drive's EFI system partition read-only."""
    generate_ssh_host_keys: bool = True
    """Create SSH host keys at boot (``sshd`` is not started)."""
    hostname: str = 'rescue'
    """Host name of the rescue system."""
    kernel_cmdline: str = 'systemd.volatile=overlay'
    """Kernel command line after ``roothash=``."""
    memtest: bool = True
    """Add a memtest86+ boot entry when the image has one."""
    root_forbidden: tuple[str, ...] = (
        r'^/(proc|sys|dev|run|tmp|boot|root)/.', r'^/var/(tmp|cache|log)/.', r'^/var/db/repos/.',
        r'^/usr/src/.', r'^/etc/portage/gnupg(/|$)', r'^/etc/ssh/ssh_host_',
        r'^/var/lib/systemd/(random-seed|credential\.secret)$', r'^/var/lib/portage/home(/|$)',
        r'^/\.rescue-stage3$',
        r'^/etc/(conf\.d|init\.d|user/init\.d|runlevels|grub\.d|cron\.(daily|weekly|monthly))(/|$)',
        r'^/usr/lib/rc(/|$)',
        (r'^/usr/lib64/lib'
         r'(X11|xcb|wayland-(client|server)|gtk-[34]|gdk-[34]|Qt[56]|Qt6Gui|EGL|GL)\.so'),
        r'^/usr/lib64/libpango', r'^/usr/lib(64)?/go/')
    """Regular expressions of paths that must not be in the root image."""
    root_exclude: tuple[str,
                        ...] = ('.rescue-stage3', 'boot/*', 'dev/*', 'etc/conf.d', 'etc/cron.daily',
                                'etc/cron.monthly', 'etc/cron.weekly', 'etc/grub.d', 'etc/init.d',
                                'etc/portage/gnupg', 'etc/portage/make.profile', 'etc/runlevels',
                                'etc/ssh/ssh_host_*', 'etc/user/init.d', 'proc/*', 'root/*',
                                'root/.*', 'run/*', 'sys/*', 'tmp/*',
                                'usr/lib/modules/*/System.map', 'usr/lib/modules/*/build',
                                'usr/lib/modules/*/config', 'usr/lib/modules/*/source',
                                'usr/lib/modules/*/vmlinuz', 'usr/lib/rc', 'usr/src/*',
                                'var/cache/*', 'var/db/repos/*', 'var/lib/portage/home',
                                'var/lib/systemd/credential.secret', 'var/lib/systemd/random-seed',
                                'var/log/*', 'var/tmp/*')
    """``mksquashfs`` wildcard patterns excluded from the root image."""
    selftest_commands: tuple[str, ...] = ('arch-chroot', 'cryptsetup', 'efibootmgr', 'git', 'lvm',
                                          'mdadm', 'nvme', 'rsync', 'sbverify', 'smartctl',
                                          'tatsh-rescue', 'vim')
    """Commands the self-test expects in the image."""
    ssh_hosts: tuple[SSHHost, ...] = ()
    """SSH client ``Host`` blocks."""
    ssh_keys: tuple[str, ...] = ('id_ed25519',)
    """File names of the SSH keys in :py:attr:`vault_ssh_dir` loaded into ``/root/.ssh`` and the
    agent (each with its ``.pub`` file)."""
    uki_name: str = 'rescue.efi'
    """File name of the unified kernel image in ``EFI/Linux``."""
    vault_mount: Path = Path('/vault')
    """Where ``rescue vault open`` mounts the vault in the rescue system."""
    vault_ssh_dir: str = 'rescue-ssh'
    """Directory in the vault with the SSH keys of the rescue drive."""


class BuildSettings(_Model):
    """Where and from what the rescue system is built."""

    http_timeout: float = Field(default=60, gt=0)
    """Seconds to wait for a mirror to connect or send more data."""
    mirror: str = 'https://distfiles.gentoo.org/releases/amd64/autobuilds'
    """Gentoo release mirror directory with ``latest-stage3-*.txt``."""
    profile: str = 'default/linux/amd64/23.0/systemd'
    """Portage profile the stage3 must have."""
    release_key_fingerprint: str = Field(default='13EBBDBEDE7A12775DFDB1BABB572E0E2D182910',
                                         pattern=r'^[0-9A-F]{40}$')
    """Primary key fingerprint of Gentoo Release Engineering."""
    release_keyring: Path = Path('/usr/share/openpgp-keys/gentoo-release.asc')
    """Keyring with the Gentoo release key."""
    stage3_flavor: str = 'amd64-systemd'
    """Stage3 flavour (``latest-stage3-<flavour>.txt``)."""
    work_dir: Path = SYSTEM_STATE_DIR / 'build'
    """Build directory (``root/`` is the chroot and ``out/`` the result)."""
    @property
    def chroot(self) -> Path:
        """Build chroot."""
        return self.work_dir / 'root'

    @property
    def out_dir(self) -> Path:
        """Build output."""
        return self.work_dir / 'out'


class KEKCertificate(_Model):
    """A certificate added to the key exchange key next to the shared certificate."""

    file: str
    """File name under ``secureboot/`` in the data directory (DER)."""
    name: str | None = None
    """Label in the enrolment file name ``firmware/KEK-N-NAME.der`` (default is the file stem)."""
    owner: str = Field(default='77fa9abd-0359-4d32-bd60-28f4e78f784b',
                       pattern=r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
    """Signature owner GUID (the default is Microsoft)."""
    sha256: str = Field(pattern=r'^[0-9a-f]{64}$')
    """Pinned SHA-256 of the file."""


class KeyNames(_Model):
    """Common names of the certificates created by ``secureboot keys``, followed by the year."""

    db: str = 'tatsh-rescue recovery drive signing key'
    """Recovery signing key. Must include :py:attr:`SecureBootSettings.signer_subject`."""
    kek: str = 'tatsh-rescue key-exchange-key'
    """Key exchange key."""
    pk: str = 'tatsh-rescue platform key'
    """Platform key."""


class SecureBootSettings(_Model):
    """Signing of the boot chain and the Secure Boot variables of a machine."""

    append_kek: str = 'microsoft-2023'
    """Name in :py:attr:`extra_kek` of the certificate ``secureboot append-kek`` adds by default."""
    efi_variables: dict[str, str] = Field(
        default_factory=lambda: {
            'KEK': 'KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c',
            'PK': 'PK-8be4df61-93ca-11d2-aa0d-00e098032b8c',
            'db': 'db-d719b2cb-3d3a-4596-a3bc-dad00e67656f',
            'dbx': 'dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f'
        })
    """Variable name to ``efivarfs`` file name."""
    efivars_dir: Path = Path('/sys/firmware/efi/efivars')
    """Directory of this machine's EFI variables."""
    extra_kek: tuple[KEKCertificate, ...] = (
        KEKCertificate(file='ms-kek-ca-2011.der',
                       name='microsoft-2011',
                       sha256='a1117f516a32cefcba3f2d1ace10a87972fd6bbe8fe0d0b996e09e65d802a503'),
        KEKCertificate(file='ms-kek-2k-ca-2023.der',
                       name='microsoft-2023',
                       sha256='3cd3f0309edae228767a976dd40d9f4affc4fbd5218f2e8cc3c9dd97e8ac6f9d'))
    """Certificates enrolled in the key exchange key before the shared certificate, in order."""
    key_bits: int = Field(default=2048, ge=2048)
    """RSA key size of new keys (2048 is the size every firmware accepts)."""
    key_days: int = Field(default=36500, gt=0)
    """Validity of new certificates in days."""
    key_names: KeyNames = Field(default_factory=KeyNames)
    """Common names of new certificates."""
    signer_subject: str = 'recovery drive signing key'
    """Text the signing certificate subject must include."""
    signing_certificate: Path = SYSTEM_STATE_DIR / 'keys' / 'recovery-db' / 'db.crt'
    """Certificate of the recovery db key."""
    signing_key: Path = SYSTEM_STATE_DIR / 'keys' / 'recovery-db' / 'db.key'
    """Private recovery db key. Never the db key of a machine."""
    systemd_boot: Path = Path('/usr/lib/systemd/boot/efi/systemd-bootx64.efi')
    """Unsigned systemd-boot image signed for the drive."""


class DriveSettings(_Model):
    """Layout and identity of the rescue drive.

    A USB drive with every partition name of the layout is the rescue drive. Copies made with
    ``dd`` are recognised the same way.
    """

    esp_label: str = 'rescue-esp'
    """GPT partition name of the EFI system partition."""
    esp_size_mib: int = Field(default=1024, gt=0)
    """Size of the EFI system partition in MiB."""
    keyring_service: str = APP_NAME
    """Keyring service under which the vault passphrase is stored."""
    keyring_timeout: float = Field(default=60, gt=0)
    """Seconds to wait for the keyring (it may wait for an unlock dialogue)."""
    keyring_username: str = 'vault'
    """Keyring username under which the vault passphrase is stored."""
    max_size: int = Field(default=256 * 1024 ** 3, gt=0)
    """Largest drive accepted, in bytes."""
    min_size: int = Field(default=16 * 1024 ** 3, gt=0)
    """Smallest drive accepted, in bytes."""
    passphrase_from_keyring: bool = False
    """Read the vault passphrase from the keyring instead of prompting, when one is stored."""
    root_label: str = 'rescue-root'
    """GPT partition name of the root partition."""
    root_size_mib: int = Field(default=8192, gt=0)
    """Size of the root partition in MiB."""
    serial: str | None = None
    """Serial number of the drive, as ``lsblk`` reports it. When set, only this drive is used."""
    vault_label: str = 'rescue-vault'
    """GPT partition name and LUKS label of the vault."""
    vault_map_name: str = 'rescue-vault'
    """Prefix of the device-mapper name of the open vault (followed by the serial number)."""
    vault_mount: Path = Path('/run') / APP_NAME / 'vault'
    """Mount point of the vault."""
    verity_label: str = 'rescue-verity'
    """GPT partition name of the verity partition."""
    verity_size_mib: int = Field(default=512, gt=0)
    """Size of the verity partition in MiB."""
    @property
    def labels(self) -> tuple[str, str, str, str]:
        """Every GPT partition name of the layout, in partition order."""
        return (self.esp_label, self.root_label, self.verity_label, self.vault_label)


class SyncSettings(_Model):
    """What ``sync-vault`` saves from a machine into a vault."""

    etc_dir: Path = Path('/etc')
    """Configuration directory (an etckeeper repository is bundled from it)."""
    etc_dirs: tuple[str, ...] = ('efikeys', 'lvm/archive', 'lvm/backup')
    """Directories under :py:attr:`etc_dir` saved when present."""
    etc_files: dict[str, str] = Field(
        default_factory=lambda: {
            'crypttab': 'crypttab',
            'fstab': 'fstab',
            'hostid': 'hostid',
            'kernel/cmdline': 'cmdline',
            'mdadm.conf': 'mdadm.conf',
            'portage/secureboot.pem': 'portage/secureboot.pem',
            'zfs/zpool.cache': 'zpool.cache'
        })
    """Files under :py:attr:`etc_dir` saved when present, to their path under ``<host>/etc``."""
    host_files_dir: Path | None = None
    """Directory saved under ``<host>/<host-files-vault-dir>`` in the vault."""
    host_files_vault_dir: str = 'stuff'
    """Directory under ``<host>`` in the vault for :py:attr:`host_files_dir`."""
    networkmanager_dir: Path = Path('/etc/NetworkManager/system-connections')
    """Directory of this machine's NetworkManager profiles."""
    shared_dir: Path = SYSTEM_STATE_DIR / 'keys'
    """Directory merged into the vault root (shared keys, such as the recovery key)."""
    ssh_dir: Path = Path('/etc/ssh')
    """Directory with this machine's SSH host keys."""
    wallet_user: str | None = None
    """Desktop user whose KWallet has Wi-Fi passwords (default is the user who ran ``sudo``)."""
    wifi_patterns: tuple[str, ...] = ()
    """Case-insensitive shell patterns of Wi-Fi profile names copied to the vault."""


class KnownHostsSettings(_Model):
    """The SSH known hosts file preset on the rescue system."""

    aliases: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    """Host key alias to the names a machine is known by in ``~/.ssh/known_hosts``."""
    path: Path = STATE_DIR / 'ssh_known_hosts'
    """Generated file, installed as ``/etc/ssh/ssh_known_hosts``."""


class BundleSettings(_Model):
    """The single-file build of this program that ``sync-vault`` copies into the vault."""

    directory: Path = STATE_DIR / 'bundle'
    """Where ``bundle`` writes the program and its record."""
    managed_python: bool = False
    """Build with a Python managed by uv in place of one installed on the system."""
    patchelf: str = 'patchelf'
    """The patchelf program that removes run paths from libraries for ``staticx``."""
    python: str = 'python3'
    """Python the program is built with, as a uv ``--python`` request (a version or a program)."""
    requirements: tuple[str, ...] = ('pyinstaller', 'staticx')
    """Build tools installed next to the runtime requirements."""
    static: bool = True
    """Link the program statically with ``staticx`` (it then runs without the C library of the
    host)."""
    uv: str = 'uv'
    """The uv program."""


class SSHKeySettings(_Model):
    """The SSH key the rescue system logs in to other machines with (``ssh-key``)."""

    comment: str = 'tatsh-rescue rescue drive'
    """Key comment, followed by the year."""
    name: str = 'id_ed25519'
    """File name of the key in :py:attr:`ImageSettings.vault_ssh_dir` of the shared directory."""
    public_copy: ExpandedPath | None = CONFIG_DIR / 'rescue-ssh.pub'
    """Copy of the public key for ``authorized_keys``, owned by the user who ran ``sudo``."""


class QEMUSettings(_Model):
    """The QEMU test machine."""

    accelerator: Literal['auto', 'kvm', 'tcg'] = 'auto'
    """Accelerator (``auto`` uses KVM when ``/dev/kvm`` is readable and writable)."""
    binary: str = 'qemu-system-x86_64'
    """QEMU program."""
    firmware_code: Path | None = None
    """OVMF code with Secure Boot (raw). The default comes from :py:attr:`firmware_descriptors`."""
    firmware_descriptors: Path = Path('/usr/share/qemu/firmware')
    """Directory of QEMU firmware descriptors (JSON) searched for OVMF with Secure Boot."""
    firmware_vars: Path | None = None
    """Empty OVMF variable store matching :py:attr:`firmware_code` (raw)."""
    machine_dir: Path = STATE_DIR / 'qemu'
    """Directory of the variable store, QMP socket, and process ID file of each machine."""


class VMSettings(_Model):
    """The test machine."""

    backend: Literal['qemu', 'virtualbox'] = 'qemu'
    """Virtual machine program."""
    boot_timeout: int = Field(default=180, gt=0)
    """Seconds to wait until the machine has a shell prompt."""
    cpus: int = Field(default=2, gt=0)
    """Processors."""
    hidden: bool = True
    """Run the machine without a window (headless)."""
    memory: int = Field(default=4096, gt=0)
    """Memory in MiB."""
    name: str = 'rescue-test'
    """Machine name."""
    os_type: str = 'Gentoo_64'
    """VirtualBox guest OS type."""
    qemu: QEMUSettings = Field(default_factory=QEMUSettings)
    """QEMU settings."""
    serial_log: Path = STATE_DIR / 'vm-serial.log'
    """File that receives the machine's first serial port."""
    test_image: Path = STATE_DIR / 'test-image.img'
    """Disk image used when no drive is given."""
    test_image_size: int = Field(default=16 * 1024 ** 3, gt=0)
    """Size of a new test image in bytes."""
    test_timeout: int = Field(default=600, gt=0)
    """Seconds to wait for the self-test to finish."""


class Settings(_Model):
    """Every setting, grouped by topic."""

    build: BuildSettings = Field(default_factory=BuildSettings)
    """Build location and sources."""
    bundle: BundleSettings = Field(default_factory=BundleSettings)
    """Single-file build of this program for the vault."""
    data_dir: Path = Field(default_factory=lambda: CONFIG_DIR / 'files')
    """
    Directory whose files replace packaged data files at the same relative path
    (``~/.config/tatsh-rescue/files`` by default).
    """
    dracut: DracutSettings = Field(default_factory=DracutSettings)
    """Initrd configuration."""
    drives: DriveSettings = Field(default_factory=DriveSettings)
    """Drive layout and identity."""
    image: ImageSettings = Field(default_factory=ImageSettings)
    """Rescue system contents and behaviour."""
    known_hosts: KnownHostsSettings = Field(default_factory=KnownHostsSettings)
    """Preset SSH known hosts."""
    mei: MEISettings = Field(default_factory=MEISettings)
    """Intel ME tools."""
    portage: PortageSettings = Field(default_factory=PortageSettings)
    """Portage configuration of the chroot."""
    secure_boot: SecureBootSettings = Field(default_factory=SecureBootSettings)
    """Signing and Secure Boot variables."""
    ssh_key: SSHKeySettings = Field(default_factory=SSHKeySettings)
    """SSH key of the rescue drive."""
    sudo: tuple[str, ...] = ('sudo',)
    """Command prefix for steps that need root when not running as root."""
    sync_vault: SyncSettings = Field(default_factory=SyncSettings)
    """What a vault receives from each machine (``[sync-vault]`` in the configuration file)."""
    vm: VMSettings = Field(default_factory=VMSettings)
    """Test machine."""
    def updated(self, section: SettingsSection = '', **values: object) -> Settings:
        """
        Return a copy with values replaced, ignoring values that are :py:data:`None`.

        Parameters
        ----------
        section : SettingsSection
            Section to update, or empty for top-level settings.
        **values : object
            Setting name to new value.

        Returns
        -------
        Settings
            The updated settings.
        """
        changed = {k: v for k, v in values.items() if v is not None}
        if not changed:
            return self
        if not section:
            return self.model_copy(update=changed)
        return self.model_copy(update={section: getattr(self, section).model_copy(update=changed)})


def _merge(base: Mapping[str, object], override: Mapping[str, object]) -> dict[str, object]:
    merged = dict(base)
    for key, value in override.items():
        current = merged.get(key)
        merged[key] = (_merge(cast('Mapping[str, object]', current),
                              cast('Mapping[str, object]', value))
                       if isinstance(value, dict) and isinstance(current, dict) else value)
    return merged


def load_settings(path: Path | None = None,
                  overrides: Mapping[str, object] | None = None) -> Settings:
    """
    Load settings from a TOML file and apply overrides.

    Parameters
    ----------
    path : Path | None
        Configuration file. When :py:data:`None`, :py:data:`CONFIG_PATH` is used if it exists.
    overrides : Mapping[str, object] | None
        Nested values merged over the file (tables are merged key by key).

    Returns
    -------
    Settings
        The merged settings.

    Raises
    ------
    ConfigError
        If an explicitly given file is missing, the file is not valid TOML, or a value is invalid.
    """
    values: dict[str, object] = {}
    if path is not None and not path.is_file():
        msg = f'Configuration file `{path}` does not exist.'
        raise ConfigError(msg)
    if (source := path or CONFIG_PATH).is_file():
        try:
            values = tomllib.loads(source.read_text(encoding='utf-8'))
        except tomllib.TOMLDecodeError as e:
            msg = f'Configuration file `{source}` is not valid TOML: {e}'
            raise ConfigError(msg) from e
    values = _merge(values, overrides or {})
    try:
        return Settings.model_validate(values)
    except ValidationError as e:
        msg = f'Invalid settings: {e}'
        raise ConfigError(msg) from e
