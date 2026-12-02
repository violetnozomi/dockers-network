#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
exec python3 "$root/tests/integration/lifecycle.py" --collector "$root/bin/sandbox-net" "$@"
