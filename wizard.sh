#!/usr/bin/env bash
# Start the Tokyo Night dashboard, or pass any headless command through to Python.
set -euo pipefail
root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
entry="$root/wizard/wizard.py"
args=("$@")
interactive=true
# Only an invocation with no command (optionally --home PATH) needs Textual.
for ((i=0; i<${#args[@]}; i++)); do
  case "${args[i]}" in
    --home) i=$((i + 1)) ;;
    --home=*) ;;
    *) interactive=false; break ;;
  esac
done
if [[ $interactive == false ]]; then
  exec python3 "$entry" "$@"
fi
if command -v uv >/dev/null 2>&1; then
  exec uv run --locked "$entry" "$@"
fi
# Support an already activated virtual environment when uv is unavailable.
exec python3 "$entry" "$@"
