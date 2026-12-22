#!/usr/bin/env bash
# Simple control script for Personal AI Guardian (start, stop, status, token, open, logs, or interactive menu).
set -euo pipefail
root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/_find_python.sh
source "$root_dir/scripts/_find_python.sh"
guardian_py="$(require_guardian_python "$root_dir")"
exec "$guardian_py" "$root_dir/scripts/manage.py" "$@"
