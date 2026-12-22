#!/usr/bin/env bash
# Shared helper to locate a Python 3.11+ interpreter (sourced by launcher/setup scripts).

find_guardian_python() {
    local root_dir="$1"
    local candidates=(
        "$root_dir/.venv/bin/python"
        python3
        python3.14
        python3.13
        python3.12
        python3.11
        "$HOME/miniforge3/bin/python3"
        "$HOME/miniconda3/bin/python3"
        "$HOME/anaconda3/bin/python3"
        "/opt/homebrew/bin/python3"
        "/usr/local/bin/python3"
    )
    local candidate
    for candidate in "${candidates[@]}"; do
        if [[ "$candidate" == */* ]]; then
            [[ -x "$candidate" ]] || continue
        else
            command -v "$candidate" >/dev/null 2>&1 || continue
        fi
        if "$candidate" -c 'import sys, tomllib; raise SystemExit(sys.version_info < (3, 11))' 2>/dev/null; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

require_guardian_python() {
    local root_dir="$1"
    local found
    if found="$(find_guardian_python "$root_dir")"; then
        printf '%s\n' "$found"
        return 0
    fi
    echo "Python 3.11 or newer is required to run Personal AI Guardian." >&2
    echo "Install it, then run this script again:" >&2
    echo "  Ubuntu 24.04+: sudo apt install python3 python3-venv" >&2
    echo "  macOS (Homebrew): brew install python" >&2
    return 1
}
