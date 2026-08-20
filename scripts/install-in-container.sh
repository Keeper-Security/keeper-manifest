#!/bin/bash
set -euo pipefail
[[ -f /tmp/sdk/pyproject.toml ]] || { echo "expected repo mounted at /tmp/sdk" >&2; exit 66; }
# Strip the file: local dep before installing - not valid in container context
python3 -c "
import re, pathlib
p = pathlib.Path('/tmp/sdk/pyproject.toml')
c = p.read_text()
c = re.sub(r'[^\n]*keeper-manifest-mcp-server @ file:[^\n]*\n?', '', c)
p.write_text(c)
"
uv pip install --quiet --force-reinstall '/tmp/sdk'
uv pip install --quiet fastapi uvicorn pydantic
