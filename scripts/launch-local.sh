#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
python_bin=${GEORAG_PYTHON:-"$HOME/geo-rag-venv/bin/python"}

case "${1:-}" in
  backend)
    deps_dir=${GEORAG_DEPS_DIR:-"$HOME/.local/share/georag-cti/deps"}
    if [[ ! -f "$deps_dir/uvicorn/__init__.py" ]]; then
      echo "Install the WSL launch dependencies as described in docs/local-launch.md." >&2
      exit 1
    fi
    cd -- "$repo_dir/backend"
    export PYTHONPATH="$deps_dir"
    export OMP_NUM_THREADS=${OMP_NUM_THREADS:-1}
    export OPENBLAS_NUM_THREADS=${OPENBLAS_NUM_THREADS:-1}
    export HF_HUB_OFFLINE=${HF_HUB_OFFLINE:-1}
    export TRANSFORMERS_OFFLINE=${TRANSFORMERS_OFFLINE:-1}
    exec "$python_bin" -m uvicorn app.main:app --host 127.0.0.1 --port "${GEORAG_BACKEND_PORT:-8000}" --workers 1
    ;;
  frontend)
    export GEORAG_API_URL=${GEORAG_API_URL:-http://127.0.0.1:${GEORAG_BACKEND_PORT:-8000}}
    exec "$python_bin" "$repo_dir/frontend/serve.py"
    ;;
  *)
    echo "Usage: bash scripts/launch-local.sh {backend|frontend}" >&2
    exit 2
    ;;
esac
