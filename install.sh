#!/usr/bin/env bash
# Bootstrap with an installed Python; no sudo, pip downloads, or shell-profile edits.
set -euo pipefail
installer_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/_find_python.sh
source "$installer_root/scripts/_find_python.sh"
installer_python="$(require_guardian_python "$installer_root")"
exec "$installer_python" "$installer_root/scripts/install.py" "$@"
