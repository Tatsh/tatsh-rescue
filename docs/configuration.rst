Configuration
=============

Sources and precedence
----------------------

Settings come from these places. A later source replaces an earlier one:

#. Built-in defaults.
#. ``config.toml`` in the user configuration directory (``~/.config/tatsh-rescue/`` on Linux), or
   the file given with ``--config``.
#. Command line options of the command that uses the setting.

The file has one table per section (``[build]``, ``[image]``, and so on). Tables are merged key
by key with the defaults. A list replaces the default list. An unknown key or an invalid value
stops every command with a message. ``tatsh-rescue config`` displays the settings in effect as
JSON, and its output is a complete reference of the current values.

When a command runs itself again as root, it passes the resolved settings in a private temporary
file. The root process does not read your configuration file.

Inside the rescue system, the build installs the settings as ``/etc/tatsh-rescue/settings.json``.
Commands use that file when there is no configuration file.

Paths
-----

Generated files go to state directories, never next to the configuration:

* ``~/.local/state/tatsh-rescue/`` for files your user creates (the SSH known hosts file, the
  serial log and QEMU files of the test machine, and the test image).
* ``/var/lib/tatsh-rescue/`` for files root creates (``build/`` with the chroot and output, and
  ``keys/`` with the shared keys).

Sections
--------

``[build]``
   Mirror, stage3 flavour, Portage profile, release key, and the build directory.

``[portage]``
   ``make.conf`` values (``common_flags``, ``use``, ``features``, ``install_mask``, and any other
   variable in ``make_conf``), ``package.use``, ``package.license``, ``package.accept_keywords``,
   the world set (``packages``), and added repositories (``repositories``).

``[dracut]``
   Modules and drivers added and omitted, ``hostonly``, compression, and any other option in
   ``extra``.

``[image]``
   Everything about the running rescue system: host name, automatic login (``autologin``,
   ``autologin_user``, ``autologin_tty``), read-only ESP (``esp_read_only``), the ``dig`` stand-in
   (``dig_fallback``), console log level, enabled and disabled services, SSH host key generation,
   SSH client hosts (``ssh_hosts``), the SSH keys loaded from the vault (``ssh_keys``), bash
   settings (``[image.bash]``, including aliases and appended script files), the kernel command
   line, the boot menu timeout, memtest86+, and the self-test commands.

``[drives]``
   Partition names and sizes, the optional ``serial``, the vault mapping name and mount point, and
   the keyring entry of the vault passphrase.

``[secure_boot]``
   Signing key and certificate, the required certificate subject, new key names and sizes, the
   extra KEK certificates with their pinned SHA-256, the certificate ``secureboot append-kek``
   adds, and the EFI variable names.

``[bundle]``
   The single-file program from ``tatsh-rescue bundle``: output directory, Python (system or managed
   by uv), build tools, the patchelf program, static linking, and the uv program.

``[ssh_key]``
   The SSH key of the rescue drive created by ``tatsh-rescue ssh-key``: comment, file name, and
   the path of the public key copy.

``[sync-vault]``
   What ``sync-vault`` saves: ``/etc`` files and directories, Wi-Fi profile patterns, the shared
   directory merged into the vault root, and an optional directory of host files.

``[known_hosts]``
   Host key aliases for ``tatsh-rescue known-hosts`` and the output path.

``[mei]``
   Intel (CS)ME System Tools archives with pinned SHA-256 and the files installed from each.

``[vm]``
   The test machine: backend (``qemu`` or ``virtualbox``), name, memory, processors, window, time
   limits, the test image, the VirtualBox OS type, and ``[vm.qemu]`` (program, accelerator, OVMF
   files or firmware descriptors, and the machine directory).

Example
-------

.. code-block:: toml

   sudo = ["sudo"]

   [drives]
   serial = "0123456789ABCDEF"
   passphrase_from_keyring = true

   [image]
   hostname = "rescue"
   autologin = true
   esp_read_only = true
   dig_fallback = false
   ssh_keys = ["id_ed25519", "id_rsa"]

   [[image.ssh_hosts]]
   patterns = ["server"]
   options = { User = "admin", Port = "2222" }

   [image.bash]
   set_options = ["vi"]
   environment = { EDITOR = "nano" }
   files = ["~/.config/tatsh-rescue/functions.bash"]

   [portage]
   packages = ["app-editors/nano", "sys-fs/cryptsetup", "sys-kernel/gentoo-kernel"]

   [[portage.repositories]]
   name = "my-overlay"
   sync_uri = "https://example.com/my-overlay.git"

   [dracut]
   extra = { kernel_cmdline = "quiet" }

   [sync-vault]
   wifi_patterns = ["home", "office*"]
   host_files_dir = "/root/files"

   [known_hosts.aliases]
   server = ["server", "server.example.com"]

Every setting
-------------

.. autopydantic_model:: tatsh_rescue.config.Settings
   :noindex:
   :exclude-members: updated
   :model-show-json: False
   :model-show-config-summary: False

Data files
----------

The vault README and the Microsoft KEK certificates are package data. A file with the same
relative path in ``data_dir`` (default ``~/.config/tatsh-rescue/files/``) replaces the packaged
copy, for example ``files/vault-README.md``. A replaced certificate must also match the pinned
SHA-256 in ``secure_boot.extra_kek``.
