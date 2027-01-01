#!/usr/bin/env bash
# No shared model service, saved client profile or repository credentials.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 2
mkdir -p "$RUNNER_TEMP/ollama"
export PATH="$RUNNER_TEMP/bin:$RUNNER_TEMP/ollama/bin:$PATH"
export OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_CONTEXT_LENGTH=24576
if [[ "$1" == install ]]; then
  df -h "$RUNNER_TEMP"
  curl -fLsS --retry 2 --retry-max-time 300 --max-time 300 https://github.com/ollama/ollama/releases/download/v0.40.26/ollama-linux-amd64.tar.zst -o "$RUNNER_TEMP/ollama.tar.zst"
  echo "af4d3fd9162092b20626fcf1c28903d45fffe4b32a58a10343121467122a802d  $RUNNER_TEMP/ollama.tar.zst" | sha256sum --check
  tar --zstd -xf "$RUNNER_TEMP/ollama.tar.zst" -C "$RUNNER_TEMP/ollama" --exclude='*cuda*' --exclude='*rocm*'
  rm "$RUNNER_TEMP/ollama.tar.zst"
  ollama --version
  exit
fi
ollama serve >"$RUNNER_TEMP/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:11434/api/version
echo
if [[ "$1" == model ]]; then
  if ! timeout 360 ollama pull "$LAB_MODEL" >"$RUNNER_TEMP/pull.log" 2>&1; then
    tail -c 400 "$RUNNER_TEMP/pull.log" | sed -E 's/https?:[^ ]+/[URL]/g'
    exit 1
  fi
  ollama list
  exit
fi
[[ "$1" == run ]]
if [[ "$2" == sessions.py && "${LAB_CLIENT:-}" == codex &&
      ( "${LAB_TASK:-}" == review || "${LAB_TASK:-}" == readonly ) ]]; then
  # Reduce sampling noise when copying a fresh challenge path on resume.
  # Keep the downloaded weights, client, random challenge and receipt checks.
  printf 'FROM %s\nPARAMETER temperature 0\n' "$LAB_MODEL" > "$RUNNER_TEMP/Modelfile"
  export LAB_MODEL=qwen3:fencectl-probe
  timeout 90 ollama create "$LAB_MODEL" -f "$RUNNER_TEMP/Modelfile"
  ollama show "$LAB_MODEL" --modelfile | grep -Ei '^PARAMETER[[:space:]]+temperature[[:space:]]+0(\.0+)?[[:space:]]*$'
fi
ollama list
status=0
if [[ "$2" == vscode-local ]]; then
  bash tools/lab/editor.sh vscode-local || status=$?
  grep -E '\[GIN\].* 200 .*POST.*"/(api/chat|v1/chat/completions)"' "$RUNNER_TEMP/server.log" >/dev/null || status=1
elif [[ "$2" == claude_approval.mjs ]]; then
  env -i PATH="$PATH" RUNNER_TEMP="$RUNNER_TEMP" RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" \
    GITHUB_ACTIONS="$GITHUB_ACTIONS" LAB_MODEL="$LAB_MODEL" LAB_CLAUDE="$(command -v claude)" \
    timeout 1450 node "$RUNNER_TEMP/permission-sdk/claude_approval.mjs" || status=$?
  grep -E '\[GIN\].* 200 .*POST.*"/v1/messages' "$RUNNER_TEMP/server.log" >/dev/null || status=1
else
  python -u "tools/lab/$2" || status=$?
fi
echo "Local model request status"
grep -Ei 'level=(ERROR|WARN)|msg="(truncating|.*timeout)' "$RUNNER_TEMP/server.log" | tail -n 8 | cut -c1-220 || true
grep -E '\[GIN\].*POST.*(api/chat|/v1/|generate)' "$RUNNER_TEMP/server.log" | tail -n 25 || true
exit "$status"
