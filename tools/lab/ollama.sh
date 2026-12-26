#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]] || exit 2
mkdir -p "$RUNNER_TEMP/ollama"
export PATH="$RUNNER_TEMP/bin:$RUNNER_TEMP/ollama/bin:$PATH"
export OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_CONTEXT_LENGTH=24576
curl -fLsS --retry 3 --max-time 360 https://ollama.com/download/ollama-linux-amd64.tar.zst -o "$RUNNER_TEMP/ollama.tar.zst"
tar --zstd -xf "$RUNNER_TEMP/ollama.tar.zst" -C "$RUNNER_TEMP/ollama"
ollama serve >"$RUNNER_TEMP/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:11434/api/version
export LAB_MODEL=qwen3:4b
if ! ollama pull "$LAB_MODEL" >"$RUNNER_TEMP/pull.log" 2>&1; then
  tail -c 450 "$RUNNER_TEMP/pull.log"
  exit 1
fi
ollama list
python -u tools/lab/sessions.py
