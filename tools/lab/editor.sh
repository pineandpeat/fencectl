#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -n "${RUNNER_TEMP:-}" ]] || exit 2
export LAB_EDITOR_ROOT="$RUNNER_TEMP/fixture" LAB_TRACE="$RUNNER_TEMP/observer.log"
export PATH="$RUNNER_TEMP/bin:$PATH"
case "$1" in
  vscode) app=code ;;
  windsurf) app=windsurf ;;
  cursor-desktop) app=cursor ;;
  *) exit 2 ;;
esac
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
xvfb-run -a -s "-screen 0 1600x1000x24" timeout 155 bash -c '
  set -eu
  openbox >wm.log 2>&1 &
  sleep 1
  "$app" --extensions-dir "$PWD/test-ext" --user-data-dir "$PWD/test-user" \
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
' || status=$?
cat "$LAB_TRACE"
echo "EDITOR status $status"
if [[ "$status" != 0 ]] || ! grep -q 'RESULT editor commit after uninstall passed' "$LAB_TRACE"; then
  grep -iE "error|failed|runner.js|workspace trust" editor.log | tail -n 18 | cut -c1-230 || true
  exit 1
fi
