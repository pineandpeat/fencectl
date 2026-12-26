#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -n "${RUNNER_TEMP:-}" ]] || exit 2
export LAB_EDITOR_ROOT="$RUNNER_TEMP/fixture" LAB_TRACE="$RUNNER_TEMP/observer.log"
export PATH="$RUNNER_TEMP/bin:$PATH"
export ext=test-ext
case "$1" in
  vscode|vscode-local|vscode-cline) app=code ;;
  windsurf) app=windsurf ;;
  cursor-desktop) app=cursor ;;
  *) exit 2 ;;
esac
if [[ "$1" == vscode-* ]]; then
  export LAB_EDITOR_PROVIDER="${1#vscode-}"
  export LAB_EDITOR_MODE=local
  export ext=ext
  export inspect="$PWD/tools/lab/editor/status.sh"
  sudo apt-get install -y imagemagick tesseract-ocr
  (cd tools/lab/editor && npx --yes @vscode/vsce@4.1.1 package --no-dependencies --skip-license --out "$RUNNER_TEMP/fixture.vsix")
  code --extensions-dir "$RUNNER_TEMP/ext" --user-data-dir "$RUNNER_TEMP/test-user" --install-extension "$RUNNER_TEMP/fixture.vsix"
  if [[ "$LAB_EDITOR_PROVIDER" == cline ]]; then
    export HOME="$RUNNER_TEMP/cline-home"
    mkdir -m 700 "$HOME"
    export CLINE_DIR="$HOME/.cline" CLINE_DATA_DIR="$HOME/.cline/data"
    mkdir -m 700 -p "$CLINE_DATA_DIR"
  else
    code --extensions-dir "$RUNNER_TEMP/ext" --user-data-dir "$RUNNER_TEMP/test-user" --install-extension ollama.ollama
  fi
  mkdir -p "$RUNNER_TEMP/test-user/User"
  python3 - <<'PY'
import json, os
from pathlib import Path
folder=Path(os.environ['RUNNER_TEMP'])/'test-user'/'User'
model=os.environ['LAB_MODEL']
assert model=='qwen3:4b-instruct-2507-q4_K_M'
if os.environ['LAB_EDITOR_PROVIDER']=='cline':
    # The installed extension selects providers separately from the CLI.
    # Seed just the Ollama provider fields of an unused fixture profile.
    data=Path(os.environ['CLINE_DATA_DIR'])
    assert data.resolve()==Path(os.environ['RUNNER_TEMP']).resolve()/'cline-home/.cline/data'
    prefs={'ollamaBaseUrl':'http://127.0.0.1:11434','ollamaApiOptionsCtxNum':'24576'}
    for mode in ('act','plan'):
        prefs[mode+'ModeApiProvider']='ollama'
        prefs[mode+'ModeOllamaModelId']=model
    with (data/'globalState.json').open('x') as f:
        json.dump(prefs,f)
(folder/'settings.json').write_text(json.dumps({'telemetry.telemetryLevel':'off','extensions.autoUpdate':False,
        'extensions.autoCheckUpdates':False,'chat.disableAIFeatures':False,'git.autofetch':False}))
PY
fi
git init -q "$LAB_EDITOR_ROOT"
git -C "$LAB_EDITOR_ROOT" config user.name "Fixture"
git -C "$LAB_EDITOR_ROOT" config user.email "lab@example.invalid"
git -C "$LAB_EDITOR_ROOT" commit -qm "Empty fixture" --allow-empty
lab="$PWD/tools/lab/editor"
sudo apt-get install -y xdotool openbox
cd "$RUNNER_TEMP"
touch "$LAB_TRACE"
status=0
export app lab
xvfb-run -a -s "-screen 0 1600x1000x24" timeout 435 bash -c '
  set -eu
  openbox >wm.log 2>&1 &
  sleep 1
  flags=()
  title="Extension Development Host.*fixture"
  if [[ "${LAB_EDITOR_MODE:-}" == local ]]; then
    title="fixture.*Visual Studio Code"
    "$app" --extensions-dir "$PWD/ext" --user-data-dir "$PWD/test-user" \
        --list-extensions --show-versions | grep -Ei "fencectl-lab|saoudrizwan.claude-dev|ollama.ollama"
  else
    flags+=(--extensionDevelopmentPath="$lab" --extensionTestsPath="$lab/runner.js")
  fi
  "$app" --extensions-dir "$PWD/$ext" --user-data-dir "$PWD/test-user" \
      --disable-gpu --ozone-platform=x11 --skip-welcome --skip-release-notes --verbose \
      "${flags[@]}" --new-window --wait "$LAB_EDITOR_ROOT" >editor.log 2>&1 &
  pid=$!
  for i in {1..52}; do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    if grep -q "reviewing fixture in Workspace Trust" "$LAB_TRACE"; then
      id=$(xdotool search --onlyvisible --name "$title" | head -1 || true)
      if [[ -n "$id" && "$LAB_EDITOR_ROOT" == "$RUNNER_TEMP/fixture" && "$(ls -A "$LAB_EDITOR_ROOT")" == ".git" ]]; then
        echo "EDITOR reviewing the temporary empty fixture only"
        xdotool windowfocus --sync "$id"
        sleep 0.5
        xdotool key --clearmodifiers ctrl+Return
        break
      fi
    fi
    if [[ "${LAB_EDITOR_MODE:-}" == local ]] && (( i % 16 == 0 )); then bash "$inspect"; fi
    sleep 1
  done
  if [[ "${LAB_EDITOR_MODE:-}" == local ]]; then
    if ! grep -q "normal window driver activated" "$LAB_TRACE"; then
      echo "INCOMPLETE editor driver did not activate"
      exit 1
    fi
    for j in {1..290}; do
      if ! kill -0 "$pid" 2>/dev/null; then break; fi
      if grep -qE "RESULT editor commit after uninstall passed|^ERROR" "$LAB_TRACE"; then break; fi
      if (( j == 25 || j == 80 )); then bash "$inspect"; fi
      sleep 1
    done
  else
    wait "$pid"
  fi
' || status=$?
cat "$LAB_TRACE"
echo "EDITOR status $status"
if [[ "$status" != 0 ]] || ! grep -q 'RESULT editor commit after uninstall passed' "$LAB_TRACE"; then
  if [[ "$1" != vscode-* ]]; then
    grep -iE "error|failed|runner.js|workspace trust" editor.log | tail -n 18 | cut -c1-230 || true
  fi
  exit 1
fi
