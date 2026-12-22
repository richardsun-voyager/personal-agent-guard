#!/usr/bin/env bash
# Install Personal AI Guardian as a fixed-location desktop app (Linux app menu / macOS ~/Applications).
set -euo pipefail
root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/_find_python.sh
source "$root_dir/scripts/_find_python.sh"
guardian_py="$(require_guardian_python "$root_dir")"
exec "$guardian_py" "$root_dir/scripts/install_desktop_app.py" "$@"
