"""Private working directories for subprocesses that parse command names/files."""

from __future__ import annotations

import tempfile
from collections.abc import Iterator
from contextlib import contextmanager


@contextmanager
def private_child_cwd() -> Iterator[str]:
    """Yield a fresh private cwd, removed as soon as the child has exited.

    Some command-line programs interpret files in their current directory as
    commands or configuration. Never start those programs in an untrusted
    manifest checkout.
    """
    with tempfile.TemporaryDirectory(prefix="keeper-manifest-child-") as path:
        yield path
