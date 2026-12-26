#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -n "${RUNNER_TEMP:-}" ]] || exit 2
export LAB_EDITOR_ROOT="$RUNNER_TEMP/fixture" LAB_TRACE="$RUNNER_TEMP/observer.log"
export PATH="$RUNNER_TEMP/bin:$PATH"
export ext=test-ext
case "$1" in
  vscode|vscode-local) app=code ;;
  windsurf) app=windsurf ;;
  cursor-desktop) app=cursor ;;
  *) exit 2 ;;
esac
if [[ "$1" == vscode-local ]]; then
  export LAB_EDITOR_MODE=trust
  export ext=ext
  export inspect="$PWD/tools/lab/editor/status.sh"
  sudo apt-get install -y imagemagick tesseract-ocr
  (cd tools/lab/editor && npx --yes @vscode/vsce@4.1.1 package --no-dependencies --skip-license --out "$RUNNER_TEMP/fixture.vsix")
  code --extensions-dir "$RUNNER_TEMP/ext" --user-data-dir "$RUNNER_TEMP/test-user" --install-extension "$RUNNER_TEMP/fixture.vsix"
  mkdir -p "$RUNNER_TEMP/test-user/User"
  python3 - <<'PY'
import json, os
from pathlib import Path
folder=Path(os.environ['RUNNER_TEMP'])/'test-user'/'User'
model=os.environ['LAB_MODEL']
assert model=='qwen3:4b-instruct-2507-q4_K_M'
endpoint={'vendor':'customendpoint','name':'Fixture','apiKey':'ollama','apiType':'chat-completions',
          'models':[{'id':model,'name':'Fixture Qwen','url':'http://127.0.0.1:11434/v1/chat/completions',
                     'toolCalling':True,'vision':False,'maxInputTokens':16384,'maxOutputTokens':512}]}
(folder/'chatLanguageModels.json').write_text(json.dumps([endpoint]))
(folder/'settings.json').write_text(json.dumps({'telemetry.telemetryLevel':'off','extensions.autoUpdate':False,
        'chat.agentHost.byokModels.enabled':True,'chat.disableAIFeatures':False,'git.autofetch':False}))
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
  "$app" --extensions-dir "$PWD/$ext" --user-data-dir "$PWD/test-user" \
      --disable-gpu --ozone-platform=x11 --skip-welcome --skip-release-notes --verbose \
      --extensionDevelopmentPath="$lab" --extensionTestsPath="$lab/runner.js" \
      --new-window --wait "$LAB_EDITOR_ROOT" >editor.log 2>&1 &
  pid=$!
  for i in {1..45}; do
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    if grep -q "reviewing fixture in Workspace Trust" "$LAB_TRACE"; then
      id=$(xdotool search --onlyvisible --name "Extension Development Host.*fixture" | head -1 || true)
      if [[ -n "$id" && "$(ls -A "$LAB_EDITOR_ROOT")" == ".git" ]]; then
        echo "EDITOR $(xdotool getwindowname "$id")"
        xdotool windowfocus --sync "$id"
        sleep 0.5
        xdotool key --clearmodifiers ctrl+Return
        break
      fi
      if (( i % 10 == 0 )); then xwininfo -root -tree | grep -iE "Workspace Trust|fixture" || true; fi
    fi
    sleep 1
  done
  wait "$pid"
  if [[ "${LAB_EDITOR_MODE:-}" == trust ]]; then
    grep -q "workspace trust verified before" "$LAB_TRACE"
    echo "RESULT trust window closed"
    export LAB_EDITOR_MODE=local
    "$app" --extensions-dir "$PWD/ext" --user-data-dir "$PWD/test-user" \
        --list-extensions --show-versions | grep -Ei "fencectl-lab|saoudrizwan.claude-dev"
    "$app" --extensions-dir "$PWD/ext" --user-data-dir "$PWD/test-user" \
        --disable-gpu --ozone-platform=x11 --skip-welcome --skip-release-notes --verbose \
        --new-window --wait "$LAB_EDITOR_ROOT" >ordinary.log 2>&1 &
    pid=$!
    for j in {1..70}; do
      if ! kill -0 "$pid" 2>/dev/null; then break; fi
      if grep -q "normal window driver activated" "$LAB_TRACE"; then break; fi
      if (( j % 15 == 0 )); then
        echo "OBSERVED wait for editor extension $j"
        bash "$inspect"
      fi
      sleep 1
    done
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
  fi
' || status=$?
cat "$LAB_TRACE"
echo "EDITOR status $status"
if [[ "$status" != 0 ]] || ! grep -q 'RESULT editor commit after uninstall passed' "$LAB_TRACE"; then
  if [[ "$1" != vscode-local ]]; then
    grep -iE "error|failed|runner.js|workspace trust" editor.log | tail -n 18 | cut -c1-230 || true
  fi
  exit 1
fi
