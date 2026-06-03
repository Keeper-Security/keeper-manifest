"""Module entry point so `python -m keeper_manifest` invokes the CLI.

Used as a fallback by the WebUI and other in-tree subprocess callers when the
`keeper-manifest` console script is not on PATH (e.g. in editable installs that
have not been re-resolved).
"""

from keeper_manifest.cli import main

if __name__ == "__main__":
    main()
