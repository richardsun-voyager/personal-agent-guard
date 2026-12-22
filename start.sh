#!/usr/bin/env bash
# One-command shortcut to start Personal AI Guardian and open the dashboard.
set -euo pipefail
root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec bash "$root_dir/guardian.sh" start "$@"
