#!/usr/bin/env bash
# Keeper Manifest + Commander 18.2.2 lockstep installer
# Pins all transitive deps from deploy/requirements-pinned.txt
set -euo pipefail
PYTHON_BIN="${PYTHON_BIN:-python3.11}"
VENV_DIR="${VENV_DIR:-.venv-keeper-manifest}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# require 3.11+
"$PYTHON_BIN" -I -c 'import sys; assert sys.version_info >= (3,11), "Keeper Manifest needs Python 3.11+"'

if [[ ! -d "$VENV_DIR" ]]; then
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
source "$VENV_DIR/bin/activate"
pip install -U pip
pip install -r "$SCRIPT_DIR/requirements-pinned.txt"
pip install -e "$SCRIPT_DIR/.." # install keeper-manifest itself in editable mode

keeper-manifest --version || true
python -I -c "import keepercommander; print('commander', keepercommander.__version__)"
echo "Keeper Manifest + Commander 18.2.2 ready. activate via: source $VENV_DIR/bin/activate"
