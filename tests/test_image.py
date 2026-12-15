from __future__ import annotations

import pytest

from tatsh_rescue.image import dead_links, forbidden_paths, parse_listing, partition_uuids

LISTING = """drwxr-x--- 0/0 37 2026-12-15 04:12 /
drwxr-x--- 0/0 86 2026-12-15 04:12 //etc
lrwxrwxrwx 0/0 1 2026-12-15 04:12 //etc/dirlink -> x
lrwxrwxrwx 0/0 12 2026-12-15 04:12 //etc/good -> ../usr/bin/a
lrwxrwxrwx 0/0 10 2026-12-15 04:12 //etc/rt -> ../run/foo
lrwxrwxrwx 0/0 10 2026-12-15 04:12 //etc/sp ace -> /usr/bin/a
lrwxrwxrwx 0/0 14 2026-12-15 04:12 //etc/via -> dirlink/../usr
lrwxrwxrwx 0/0 14 2026-12-15 04:12 //etc/viagood -> dirlink/../good
lrwxrwxrwx 0/0 14 2026-12-15 04:12 //etc/dots -> ./../etc/./good
lrwxrwxrwx 0/0 14 2026-12-15 04:12 //etc/up -> ../../../usr/bin/a
drwxr-x--- 0/0 27 2026-12-15 04:12 //etc/x
lrwxrwxrwx 0/0 16 2026-12-15 04:12 //etc/x/dead -> /etc/init.d/gone
lrwxrwxrwx 0/0 16 2026-12-15 04:12 //etc/x/allowed -> /etc/nothing
lrwxrwxrwx 0/0 16 2026-12-15 04:12 //etc/loop -> loop
drwxr-x--- 0/0 26 2026-12-15 04:12 //usr
drwxr-x--- 0/0 24 2026-12-15 04:12 //usr/bin
-rw-r----- 0/0 0 2026-12-15 04:12 //usr/bin/a
short line
"""


def test_parse_listing() -> None:
    entries = parse_listing(LISTING.splitlines())
    assert entries['/'] is None
    assert entries['/etc/sp ace'] == '/usr/bin/a'
    assert entries['/usr/bin/a'] is None
    assert 'short line' not in entries


def test_dead_links() -> None:
    entries = parse_listing(LISTING.splitlines())
    assert list(dead_links(entries, {'/etc/x/allowed'})) == [
        '/etc/loop -> loop',
        '/etc/via -> dirlink/../usr',
        '/etc/x/dead -> /etc/init.d/gone',
    ]


def test_forbidden_paths() -> None:
    paths = ['/etc/init.d', '/etc/init.d/sshd', '/etc/initramfs', '/usr/lib/rc/x']
    patterns = [r'^/etc/init\.d(/|$)', r'^/usr/lib/rc(/|$)']
    assert list(forbidden_paths(paths, patterns)) == [
        '/etc/init.d',
        '/etc/init.d/sshd',
        '/usr/lib/rc/x',
    ]


def test_partition_uuids() -> None:
    uuids = partition_uuids('00112233445566778899aabbccddeeff' + 'ffeeddccbbaa99887766554433221100')
    assert uuids.root == '00112233-4455-6677-8899-aabbccddeeff'
    assert uuids.verity == 'ffeeddcc-bbaa-9988-7766-554433221100'


@pytest.mark.parametrize('bad', ['', 'xyz', 'ABCDEF' * 11])
def test_partition_uuids_bad(bad: str) -> None:
    with pytest.raises(ValueError, match='Not a SHA-256 root hash'):
        partition_uuids(bad)
