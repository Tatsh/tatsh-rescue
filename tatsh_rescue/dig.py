"""A ``dig`` stand-in that translates common arguments to ``resolvectl query``."""

from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple
import re

from .errors import RescueError

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

__all__ = ('DigQuery', 'DigUnsupported', 'parse_dig', 'short_answers')

_TYPES = frozenset({
    'A',
    'AAAA',
    'ANY',
    'CAA',
    'CNAME',
    'DNSKEY',
    'DS',
    'HINFO',
    'HTTPS',
    'LOC',
    'MX',
    'NAPTR',
    'NS',
    'NSEC',
    'NSEC3',
    'OPENPGPKEY',
    'PTR',
    'RRSIG',
    'SOA',
    'SPF',
    'SRV',
    'SSHFP',
    'SVCB',
    'TLSA',
    'TXT',
    'URI',
})
_CLASSES = frozenset({'ANY', 'CH', 'CHAOS', 'HESIOD', 'HS', 'IN'})
_IGNORED = re.compile(
    r'^\+(no)?(cmd|stats|comments|question|all|answer|authority|additional|multiline|ttlid'
    r'|ttlunits|class|rrcomments)$'
)
_UNSUPPORTED = {
    '+norec': 'resolved always queries recursively',
    '+norecurse': 'resolved always queries recursively',
    '+tcp': 'resolved chooses the transport',
    '+trace': 'resolved cannot trace a delegation from the root servers',
    '+vc': 'resolved chooses the transport',
}
_VALUE_OPTIONS = frozenset({'-b', '-c', '-f', '-k', '-p', '-q', '-t', '-x', '-y'})
_ANSWER = (re.compile(r'^\S+ IN \S+ (.*)$'), re.compile(r'^\S+: (.*)$'))


class DigUnsupported(RescueError):
    """Raised for ``dig`` arguments that ``resolvectl`` cannot express."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            f'{detail}. Use resolvectl directly: resolvectl query [-t TYPE] NAME '
            '(see resolvectl(1)).'
        )


class DigQuery(NamedTuple):
    """A translated ``dig`` invocation."""

    names: tuple[str, ...]
    """Names to query."""
    options: tuple[str, ...]
    """``resolvectl query`` options."""
    short: bool
    """Print only the record data (``+short``)."""
    warnings: tuple[str, ...]
    """Notes about ignored arguments."""


def parse_dig(args: Iterable[str]) -> DigQuery:  # ruff: ignore[complex-structure, too-many-branches]
    """
    Translate ``dig`` arguments.

    Parameters
    ----------
    args : Iterable[str]
        Arguments after ``dig``.

    Returns
    -------
    DigQuery
        The translation.

    Raises
    ------
    DigUnsupported
        For a server (``@SERVER``), a zone transfer, or an option ``resolvectl`` cannot express.
    """
    options: list[str] = []
    names: list[str] = []
    warnings: list[str] = []
    record_type: str | None = None
    record_class: str | None = None
    short = reverse = False
    it = iter(args)
    for arg in it:
        upper = arg.upper()
        match arg:
            case _ if arg.startswith('@'):
                msg = (
                    f'{arg} is not supported because resolvectl uses the configured DNS servers '
                    '(resolvectl dns)'
                )
                raise DigUnsupported(msg)
            case _ if arg in _UNSUPPORTED:
                msg = f'{arg} is not supported because {_UNSUPPORTED[arg]}'
                raise DigUnsupported(msg)
            case '+short':
                short = True
            case '+search' | '+nosearch':
                options.append(f'--search={"yes" if arg == "+search" else "no"}')
            case '+dnssec' | '+adflag' | '+cdflag' | '+nocdflag':
                warnings.append(f'{arg} is ignored (resolved validates DNSSEC itself)')
            case _ if _IGNORED.match(arg):
                pass
            case _ if arg.startswith('+'):
                warnings.append(f'{arg} is not supported by this stand-in and is ignored')
            case '-4' | '-6':
                options.append(arg)
            case _ if arg in _VALUE_OPTIONS:
                if (value := next(it, None)) is None:
                    msg = f'{arg} needs an argument'
                    raise DigUnsupported(msg)
                match arg:
                    case '-t':
                        record_type = value.upper()
                    case '-c':
                        record_class = value.upper()
                    case '-q':
                        names.append(value)
                    case '-x':
                        names.append(value)
                        reverse = True
                    case _:
                        msg = f'{arg} is not possible through resolvectl'
                        raise DigUnsupported(msg)
            case _ if arg.startswith('-'):
                msg = f'{arg} is an unknown or unsupported option'
                raise DigUnsupported(msg)
            case _ if upper in {'AXFR', 'IXFR'}:
                msg = f'Zone transfers ({arg}) are not possible through resolvectl'
                raise DigUnsupported(msg)
            case _ if upper in _TYPES and record_type is None:
                record_type = upper
            case _ if upper in _CLASSES and record_class is None:
                record_class = upper
            case _:
                names.append(arg)
    if not names:
        names = ['.']
        record_type = record_type or 'NS'
    if not reverse:
        options += ['-t', record_type or 'A']
    if record_class and record_class != 'IN':
        options += ['-c', record_class]
    if short:
        options.append('--legend=no')
    return DigQuery(
        names=tuple(names), options=tuple(options), short=short, warnings=tuple(warnings)
    )


def short_answers(output: str) -> Iterator[str]:
    """
    Extract record data from ``resolvectl query`` output (``+short``).

    Parameters
    ----------
    output : str
        Output of ``resolvectl query --legend=no``.

    Yields
    ------
    str
        Each record's data.
    """
    for line in output.splitlines():
        data = line.split(' -- ', 1)[0].rstrip()
        for pattern in _ANSWER:
            if match := pattern.match(data):
                yield match.group(1)
                break
