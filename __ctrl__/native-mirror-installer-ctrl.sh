#!/usr/bin/env bash
# native-mirror-installer-ctrl: install, update, test. Python 3.11.4 or later, standard library only.
set -euo pipefail
exec python3 "$(cd "$(dirname "$0")" && pwd)/main.py" "$@"
