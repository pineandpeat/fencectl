#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -n "${RUNNER_TEMP:-}" ]] || exit 2
export LAB_EDITOR_ROOT="$RUNNER_TEMP/fixture" LAB_TRACE="$RUNNER_TEMP/observer.log"
export PATH="$RUNNER_TEMP/bin:$PATH"
export ext=test-ext
case "$1" in
  vscode|vscode-local|vscode-mcp) app=code ;;
  windsurf) app=windsurf ;;
  cursor-desktop) app=cursor ;;
  *) exit 2 ;;
esac
export LAB_DONE="RESULT editor commit after uninstall passed"
if [[ "$1" == vscode-* ]]; then
  export LAB_EDITOR_MODE="${1#vscode-}"
  if [[ "$LAB_EDITOR_MODE" == mcp ]]; then
    export LAB_DONE="RESULT editor MCP four phases passed"
    export ext=server-ext
    export LAB_FIXTURE_SERVER="$PWD/tools/lab/marker_server.py" LAB_FIXTURE_PY="$(command -v python3)"
  fi
  if [[ "$LAB_EDITOR_MODE" == local ]]; then export ext=ext; fi
  export inspect="$PWD/tools/lab/editor/status.sh"
  sudo apt-get install -y imagemagick tesseract-ocr
  (cd tools/lab/editor && npx --yes @vscode/vsce@4.1.1 package --no-dependencies --skip-license --out "$RUNNER_TEMP/fixture.vsix")
  code --extensions-dir "$RUNNER_TEMP/$ext" --user-data-dir "$RUNNER_TEMP/test-user" --install-extension "$RUNNER_TEMP/fixture.vsix"
  if [[ "$LAB_EDITOR_MODE" == local ]]; then
    code --extensions-dir "$RUNNER_TEMP/$ext" --user-data-dir "$RUNNER_TEMP/test-user" --install-extension ollama.ollama
  fi
  mkdir -p "$RUNNER_TEMP/test-user/User"
  python3 - <<'PY'
import json, os
from pathlib import Path
folder=Path(os.environ['RUNNER_TEMP'])/'test-user'/'User'
settings={'telemetry.telemetryLevel':'off','extensions.autoUpdate':False,
          'extensions.autoCheckUpdates':False,'chat.disableAIFeatures':False,'git.autofetch':False}
if os.environ['LAB_EDITOR_MODE']=='mcp':
    # A temporary compatibility test of the editor-managed MCP connection.
    # The Copilot harness has its own runtime and account requirements.
    settings.update({'chat.editor.localAgent.enabled':True,'chat.defaultToCopilotHarness':False,
                     'chat.editor.preferCopilotHarness':False})
(folder/'settings.json').write_text(json.dumps(settings))
PY
fi
git init -q "$LAB_EDITOR_ROOT"
git -C "$LAB_EDITOR_ROOT" config user.name "Fixture"
git -C "$LAB_EDITOR_ROOT" config user.email "lab@example.invalid"
git -C "$LAB_EDITOR_ROOT" commit -qm "Empty fixture" --allow-empty
lab="$PWD/tools/lab/editor"
sudo apt-get install -y xdotool openbox
desktop=()
if [[ "${LAB_EDITOR_MODE:-}" == mcp ]]; then
  sudo apt-get install -y dbus-x11 gnome-keyring
  desktop=(dbus-run-session --)
fi
cd "$RUNNER_TEMP"
touch "$LAB_TRACE"
status=0
export app lab
xvfb-run -a -s "-screen 0 1600x1000x24" timeout 435 "${desktop[@]}" bash -c '
  set -eu
  if [[ "${LAB_EDITOR_MODE:-}" == mcp ]]; then
    export XDG_RUNTIME_DIR="$PWD/xdg"
    mkdir -m 700 "$XDG_RUNTIME_DIR"
    gnome-keyring-daemon --start --components=secrets >"$PWD/desktop-services.log" 2>&1
  fi
  openbox >wm.log 2>&1 &
  sleep 1
  flags=()
  title="Extension Development Host.*fixture"
  if [[ -n "${LAB_EDITOR_MODE:-}" ]]; then
    title="fixture.*Visual Studio Code"
    "$app" --extensions-dir "$PWD/$ext" --user-data-dir "$PWD/test-user" \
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
    if [[ -n "${LAB_EDITOR_MODE:-}" ]] && (( i % 16 == 0 )); then bash "$inspect"; fi
    sleep 1
  done
  if [[ -n "${LAB_EDITOR_MODE:-}" ]]; then
    if ! grep -q "normal window driver activated" "$LAB_TRACE"; then
      echo "INCOMPLETE editor driver did not activate"
      exit 1
    fi
    limit=290
    if [[ "$LAB_EDITOR_MODE" == mcp ]]; then limit=155; fi
    for ((j=1; j<=limit; j++)); do
      if ! kill -0 "$pid" 2>/dev/null; then break; fi
      if grep -qE "$LAB_DONE|^ERROR" "$LAB_TRACE"; then break; fi
      if (( j == 16 || j == 40 )); then bash "$inspect"; fi
      sleep 1
    done
  else
    wait "$pid"
  fi
' || status=$?
cat "$LAB_TRACE"
echo "EDITOR status $status"
if [[ "$status" != 0 ]] || ! grep -q "$LAB_DONE" "$LAB_TRACE"; then
  if [[ "$1" != vscode-* ]]; then
    grep -iE "error|failed|runner.js|workspace trust" editor.log | tail -n 18 | cut -c1-230 || true
  fi
  exit 1
fi
