from __future__ import annotations

from pathlib import Path

from tatsh_rescue.config import (
    BashSettings,
    DracutSettings,
    ImageSettings,
    PortageSettings,
    Repository,
    SSHHost,
)
from tatsh_rescue.render import (
    autologin_dropin,
    bashrc,
    dig_wrapper,
    dracut_conf,
    esp_read_only_dropin,
    loader_conf,
    make_conf,
    memtest_entry,
    package_file,
    repos_conf,
    root_additions_tmpfiles,
    ssh_config,
    ssh_keygen_unit,
    sysctl_conf,
)


def test_make_conf() -> None:
    text = make_conf(PortageSettings(make_conf={'ACCEPT_LICENSE': '*'}), 8)
    assert 'MAKEOPTS="-j8 -l8"\n' in text
    assert 'CFLAGS="${COMMON_FLAGS}"\n' in text
    assert text.endswith('ACCEPT_LICENSE="*"\n')


def test_package_file() -> None:
    assert package_file({'b/b': 'x', 'a/a': '-y'}) == 'a/a -y\nb/b x\n'


def test_repos_conf() -> None:
    text = repos_conf((Repository(name='one', sync_uri='https://example.com/one.git'),
                       Repository(name='two', sync_type='rsync',
                                  sync_uri='rsync://example.com/two')))
    assert '[one]\nlocation = /var/db/repos/one\nsync-type = git\n' in text
    assert '\n\n[two]\n' in text


def test_dracut_conf() -> None:
    text = dracut_conf(
        DracutSettings(add_drivers=(),
                       extra={'kernel_cmdline': 'quiet'},
                       hostonly=True,
                       omit_drivers=()))
    assert text.startswith('hostonly="yes"\ncompress="zstd"\n')
    assert 'add_drivers' not in text
    assert 'omit_dracutmodules+=" network network-manager plymouth zfs "' in text
    assert text.endswith('kernel_cmdline="quiet"\n')


def test_optional_files() -> None:
    on = ImageSettings(autologin_user='admin', console_loglevel=4)
    off = ImageSettings(autologin=False, console_loglevel=None, esp_read_only=False)
    assert sysctl_conf(on) == 'kernel.printk = 4 4 1 3\n'
    assert sysctl_conf(off) is None
    assert '--autologin admin' in (autologin_dropin(on) or '')
    assert autologin_dropin(off) is None
    assert (esp_read_only_dropin(on) or '').startswith('[Mount]\nOptions=ro,')
    assert esp_read_only_dropin(off) is None


def test_ssh_config() -> None:
    assert ssh_config(()) is None
    text = ssh_config((SSHHost(options={
        'User': 'admin',
        'Port': '2222'
    }, patterns=('a', 'b')), SSHHost(options={}, patterns=('c',))))
    assert text == 'Host a b\n    User admin\n    Port 2222\n\nHost c\n'


def test_bashrc() -> None:
    text = bashrc(
        BashSettings(aliases={'ll': "ls -l 'x'"},
                     bindings=('-m vi-insert \'"\\e[A": history-search-backward\'',),
                     environment={'EDITOR': 'nano'},
                     readline={'bell-style': 'none'},
                     set_options=('vi',),
                     shopt=()))
    assert text.startswith('# shellcheck shell=bash\nlll() {')
    assert 'alias drop-privs=' in text
    assert "alias ll='ls -l '\"'\"'x'\"'\"''\n" in text
    assert 'set -o vi\n' in text
    assert 'export EDITOR=nano\n' in text
    assert 'shopt' not in text
    assert "bind 'set bell-style none'\n" in text
    assert text.endswith("history-search-backward'\n")
    assert 'shopt -s checkwinsize cmdhist histappend\n' in bashrc(BashSettings())


def test_bashrc_scripts() -> None:
    text = bashrc(BashSettings(bindings=('-x x',)), ['zz() {\n    echo z\n}\n', 'enter() { :; }'])
    assert text.endswith('bind -x x\nzz() {\n    echo z\n}\nenter() { :; }\n')


def test_bash_files_expand_home() -> None:
    assert BashSettings(files=(Path('~/functions.bash'),)).files == (Path.home() /
                                                                     'functions.bash',)


def test_ssh_keygen_unit() -> None:
    unit = ssh_keygen_unit(ImageSettings(autologin_tty='tty2'))
    assert unit is not None
    assert 'Before=getty@tty2.service getty.target sshd.service\n' in unit
    assert ssh_keygen_unit(ImageSettings(generate_ssh_host_keys=False)) is None


def test_root_additions_tmpfiles() -> None:
    assert root_additions_tmpfiles([]) is None
    assert root_additions_tmpfiles([
        'say "hi" 5%', 'b\\c'
    ]) == ('C "/root/say \\"hi\\" 5%%" - - - - /usr/share/tatsh-rescue/root/say "hi" 5%%\n'
           'C "/root/b\\\\c" - - - - /usr/share/tatsh-rescue/root/b\\c\n')


def test_static_files() -> None:
    assert dig_wrapper().endswith('exec tatsh-rescue rescue dig "$@"\n')
    assert loader_conf(ImageSettings(boot_menu_timeout=0)).startswith('timeout 0\n')
    assert 'memtest.efi' in memtest_entry()
