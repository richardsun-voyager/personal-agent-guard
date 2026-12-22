#!/usr/bin/env bash
# Shared helper to locate a Python 3.9+ interpreter (prefers 3.11+ when installed,
# seamlessly falls back to system Python 3.9/3.10 so no manual upgrade is required).

_guardian_python_candidates() {
    local root_dir="$1"
    printf '%s\n' \
        "$root_dir/.venv/bin/python" \
        python3 \
        python3.14 \
        python3.13 \
        python3.12 \
        python3.11 \
        python3.10 \
        python3.9 \
        "$HOME/miniforge3/bin/python3" \
        "$HOME/miniconda3/bin/python3" \
        "$HOME/mambaforge/bin/python3" \
        "$HOME/anaconda3/bin/python3" \
        "$HOME/.pyenv/shims/python3" \
        "/opt/homebrew/bin/python3" \
        "/usr/local/bin/python3"
    local extra
    for extra in /Library/Frameworks/Python.framework/Versions/3.*/bin/python3 "$HOME"/.local/share/uv/python/*/bin/python3; do
        [[ -x "$extra" ]] && printf '%s\n' "$extra"
    done
}

_guardian_try_python() {
    local candidate="$1"
    local min_minor="$2"
    if [[ "$candidate" == */* ]]; then
        [[ -x "$candidate" ]] || return 1
    else
        command -v "$candidate" >/dev/null 2>&1 || return 1
    fi
    "$candidate" -c "import sys; raise SystemExit(sys.version_info < (3, ${min_minor}))" 2>/dev/null
}

find_guardian_python() {
    local root_dir="$1"
    local candidate
    # First pass: prefer Python 3.11+ if available.
    while IFS= read -r candidate; do
        [[ -n "$candidate" ]] || continue
        if _guardian_try_python "$candidate" 11; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done < <(_guardian_python_candidates "$root_dir")

    # Second pass: seamlessly fall back to stock Python 3.9 / 3.10.
    while IFS= read -r candidate; do
        [[ -n "$candidate" ]] || continue
        if _guardian_try_python "$candidate" 9; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done < <(_guardian_python_candidates "$root_dir")
    return 1
}

require_guardian_python() {
    local root_dir="$1"
    local found
    if found="$(find_guardian_python "$root_dir")"; then
        printf '%s\n' "$found"
        return 0
    fi
    echo "Python 3.9 or newer is required to run Personal AI Guardian." >&2
    echo "Install Python 3, then run this script again:" >&2
    echo "  Ubuntu/Debian: sudo apt install python3" >&2
    echo "  macOS:         xcode-select --install   (or: brew install python)" >&2
    return 1
}
