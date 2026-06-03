"""Minimal child process script used by `keeper-manifest run` CLI tests.

When executed, it prints all environment variables that start with
``KEEPER_MANIFEST_`` as a JSON object to stdout and exits 0.  Tests call this
script via the ``--dry-run`` flag so ``os.execvpe`` is never actually
invoked.
"""

from __future__ import annotations

import json
import os
import sys


def main() -> None:
    result = {k: v for k, v in os.environ.items() if k.startswith("KEEPER_MANIFEST_")}
    print(json.dumps(result))
    sys.exit(0)


if __name__ == "__main__":
    main()
