from __future__ import annotations

import pytest

from tatsh_rescue.dig import DigQuery, DigUnsupported, parse_dig, short_answers


@pytest.mark.parametrize(
    ('args', 'expected'),
    [
        ((), DigQuery(names=('.',), options=('-t', 'NS'), short=False, warnings=())),
        (
            ('example.com', 'mx', '+short'),
            DigQuery(
                names=('example.com',),
                options=('-t', 'MX', '--legend=no'),
                short=True,
                warnings=(),
            ),
        ),
        (
            ('-t', 'aaaa', '-c', 'ch', '-4', '+nosearch', '+noall', '+answer', 'host'),
            DigQuery(
                names=('host',),
                options=('-4', '--search=no', '-t', 'AAAA', '-c', 'CH'),
                short=False,
                warnings=(),
            ),
        ),
        (
            ('-x', '192.0.2.1', '+search', '+dnssec', '+identify'),
            DigQuery(
                names=('192.0.2.1',),
                options=('--search=yes',),
                short=False,
                warnings=(
                    '+dnssec is ignored (resolved validates DNSSEC itself)',
                    '+identify is not supported by this stand-in and is ignored',
                ),
            ),
        ),
        (
            ('-q', 'a.example', 'in', 'b.example', 'A', 'txt'),
            DigQuery(
                names=('a.example', 'b.example', 'txt'),
                options=('-t', 'A'),
                short=False,
                warnings=(),
            ),
        ),
    ],
)
def test_parse_dig(args: tuple[str, ...], expected: DigQuery) -> None:
    assert parse_dig(args) == expected


@pytest.mark.parametrize(
    ('args', 'message'),
    [
        (('@192.0.2.53', 'x'), 'not supported because resolvectl uses the configured DNS servers'),
        (('+trace', 'x'), r'\+trace is not supported because resolved cannot trace'),
        (('-t',), '-t needs an argument'),
        (('-p', '53', 'x'), '-p is not possible'),
        (('-z', 'x'), '-z is an unknown or unsupported option'),
        (('x', 'AXFR'), r'Zone transfers \(AXFR\) are not possible'),
    ],
)
def test_parse_dig_unsupported(args: tuple[str, ...], message: str) -> None:
    with pytest.raises(DigUnsupported, match=message) as info:
        parse_dig(args)
    assert 'Run `resolvectl query [-t TYPE] NAME` directly' in str(info.value)


def test_short_answers() -> None:
    output = (
        'example.com IN MX 10 mail.example.com  -- link: eth0\n'
        'example.com: 192.0.2.1\n'
        '\n'
        '-- Information acquired via protocol DNS.\n'
    )
    assert list(short_answers(output)) == ['10 mail.example.com', '192.0.2.1']
