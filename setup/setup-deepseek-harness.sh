#!/usr/bin/env bash
# Guided setup for DeepSeek Harness (DSH) + Personal AI Guardian.
set -euo pipefail
root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=../scripts/_find_python.sh
source "$root_dir/scripts/_find_python.sh"
guardian_py="$(require_guardian_python "$root_dir")"
exec "$guardian_py" "$root_dir/scripts/setup_agent.py" deepseek-harness "$@"
