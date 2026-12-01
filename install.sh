#!/usr/bin/env bash
# Creates a private Python environment for matrixc and installs its dependencies.
set -euo pipefail
DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
cd "$DIR"
python3 -m venv .venv
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt
chmod +x matrixc
mkdir -p "$HOME/.local/bin"
ln -sf "$DIR/matrixc" "$HOME/.local/bin/matrixc"
echo "Installed. Start it with: matrixc   (make sure ~/.local/bin is on your PATH)"
