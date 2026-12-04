"""The bytes of a content item served in a read, and their digests (§6.6).

An item's bytes are the WTF-8 encoding of the string the item carries after JSON parsing: its `text`, or its
`blob` without decoding the base64. WTF-8 is UTF-8 for a string that has a UTF-8 encoding and also encodes a
lone surrogate, so every string has bytes; a surrogate pair is encoded as the code point it forms.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping

from auditable_mcp.canonical import CONTEXT_HASH_PREFIX

_TEXT = 'text'
_BLOB = 'blob'


def wtf8(value: str) -> bytes:
    """Encode a string as WTF-8.

    Args:
        value: The string, which may hold lone surrogates and surrogate pairs as separate code points.

    Returns:
        The bytes, every pair joined into the code point it forms and every lone surrogate encoded as UTF-8
        would encode its code point.
    """
    joined = value.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')
    return joined.encode('utf-8', 'surrogatepass')
    # end def


def item_bytes(item: Mapping[str, object]) -> bytes:
    """The bytes of one `resources/read` content item (§6.6).

    Args:
        item: The item as the read's result carries it.

    Returns:
        The WTF-8 bytes of its `text`, or else of its `blob`.

    Raises:
        ValueError: The item carries neither a `text` nor a `blob` string.
    """
    for member in (_TEXT, _BLOB):
        value = item.get(member)
        if isinstance(value, str):
            return wtf8(value)
            # end if
        # end for
    raise ValueError('a content item carries neither a text nor a blob string (§6.6)')
    # end def


def content_entries(items: Iterable[Mapping[str, object]]) -> list[dict[str, object]]:
    """The `contents` entries of a retrieval outcome for the items served, in order (§6.6).

    Args:
        items: The content items of the read's result.

    Returns:
        Per item, `{'hash': 'sha256:<hex>', 'size': <bytes>}`.

    Raises:
        ValueError: An item carries neither a `text` nor a `blob` string.
    """
    entries: list[dict[str, object]] = []
    for item in items:
        data = item_bytes(item)
        entries.append({'hash': CONTEXT_HASH_PREFIX + hashlib.sha256(data).hexdigest(), 'size': len(data)})
        # end for
    return entries
    # end def
