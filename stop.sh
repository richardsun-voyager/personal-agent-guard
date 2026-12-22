#!/usr/bin/env bash
# One-command shortcut to stop Personal AI Guardian.
set -euo pipefail
root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec bash "$root_dir/guardian.sh" stop "$@"
