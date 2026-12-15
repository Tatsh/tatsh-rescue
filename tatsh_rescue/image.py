"""Checks on the root image listing and values derived from the root hash."""

from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple
import re
import uuid

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable, Iterator, Mapping

__all__ = (
    'RUNTIME_DIRECTORIES',
    'PartitionUUIDs',
    'dead_links',
    'forbidden_paths',
    'parse_listing',
    'partition_uuids',
)

RUNTIME_DIRECTORIES = frozenset({'dev', 'proc', 'run', 'sys', 'tmp'})
"""Top-level directories mounted at boot; symlink targets under them count as present.

:meta hide-value:
"""
_MAX_LINKS = 40
_ROOT_HASH = re.compile(r'^[0-9a-f]{64}$')
_LISTING_FIELDS = 6


class PartitionUUIDs(NamedTuple):
    """Partition UUIDs that ``systemd-veritysetup-generator`` derives from a root hash."""

    root: str
    """UUID of the root partition (first 128 bits of the hash)."""
    verity: str
    """UUID of the verity partition (last 128 bits of the hash)."""


def partition_uuids(root_hash: str) -> PartitionUUIDs:
    """
    Derive the root and verity partition UUIDs from a dm-verity root hash.

    Parameters
    ----------
    root_hash : str
        SHA-256 root hash as 64 lowercase hexadecimal digits.

    Returns
    -------
    PartitionUUIDs
        The two UUIDs.

    Raises
    ------
    ValueError
        If the root hash is not 64 lowercase hexadecimal digits.
    """
    if not _ROOT_HASH.match(root_hash):
        msg = f'Not a SHA-256 root hash: `{root_hash}`.'
        raise ValueError(msg)
    return PartitionUUIDs(
        root=str(uuid.UUID(hex=root_hash[:32])), verity=str(uuid.UUID(hex=root_hash[32:]))
    )


def parse_listing(lines: Iterable[str]) -> dict[str, str | None]:
    """
    Parse ``unsquashfs -lln -d /`` output.

    Parameters
    ----------
    lines : Iterable[str]
        Output lines, each with the mode, owner, size, date, time, path, and (for a symbolic
        link) ``-> target``.

    Returns
    -------
    dict[str, str | None]
        Absolute path to symbolic link target, or :py:data:`None` for other entries.
    """
    entries: dict[str, str | None] = {}
    for line in lines:
        if len(fields := line.rstrip('\n').split(None, _LISTING_FIELDS - 1)) < _LISTING_FIELDS:
            continue
        rest, target = fields[5], None
        if fields[0].startswith('l'):
            rest, _, target = rest.partition(' -> ')
        entries['/' + rest.lstrip('/').rstrip('/')] = target
    return entries


def _exists(entries: Mapping[str, str | None], path: str) -> bool:
    todo = [p for p in path.split('/') if p]
    done: list[str] = []
    links = 0
    while todo:
        match part := todo.pop(0):
            case '.':
                continue
            case '..':
                if done:
                    done.pop()
                continue
            case _ if not done and part in RUNTIME_DIRECTORIES:
                return True
        current = '/' + '/'.join((*done, part))
        if current not in entries:
            return False
        if (target := entries[current]) is None:
            done.append(part)
            continue
        if (links := links + 1) > _MAX_LINKS:
            return False
        if target.startswith('/'):
            done = []
        todo = [p for p in target.split('/') if p] + todo
    return True


def dead_links(entries: Mapping[str, str | None], allowed: Collection[str]) -> Iterator[str]:
    """
    Find symbolic links whose targets are not in the image.

    Targets are resolved component by component as the kernel does, inside the image. A target
    under one of :py:data:`RUNTIME_DIRECTORIES` counts as present.

    Parameters
    ----------
    entries : Mapping[str, str | None]
        Listing from :py:func:`parse_listing`.
    allowed : Collection[str]
        Link paths that may dangle.

    Yields
    ------
    str
        ``PATH -> TARGET`` for each dangling link, sorted by path.
    """
    for path, target in sorted(entries.items()):
        if target is not None and path not in allowed and not _exists(entries, path):
            yield f'{path} -> {target}'


def forbidden_paths(paths: Iterable[str], patterns: Iterable[str]) -> Iterator[str]:
    """
    Find paths that match any forbidden pattern.

    Parameters
    ----------
    paths : Iterable[str]
        Absolute paths in the image.
    patterns : Iterable[str]
        Regular expressions (searched, not anchored unless the pattern anchors itself).

    Yields
    ------
    str
        Each forbidden path.
    """
    compiled = [re.compile(p) for p in patterns]
    for path in paths:
        if any(p.search(path) for p in compiled):
            yield path
