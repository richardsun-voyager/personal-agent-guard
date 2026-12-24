#!/usr/bin/env bash
# Launch the Personal AI Guardian desktop companion app.
set -euo pipefail
root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd -- "$root_dir"
# shellcheck source=scripts/_find_python.sh
source "$root_dir/scripts/_find_python.sh"
guardian_py="$(require_guardian_python "$root_dir")"
exec "$guardian_py" -m guardian.desktop_app "$@"
