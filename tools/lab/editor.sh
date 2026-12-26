#!/usr/bin/env bash
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && -n "$RUNNER_TEMP" ]] || exit 2
export LAB_EDITOR_ROOT="$RUNNER_TEMP/fixture" LAB_TRACE="$RUNNER_TEMP/observer.log"
export PATH="$RUNNER_TEMP/bin:$PATH"
case "$1" in
  vscode) app=code ;;
  windsurf) app=windsurf ;;
  *) exit 2 ;;
esac
git init -q "$LAB_EDITOR_ROOT"
git -C "$LAB_EDITOR_ROOT" config user.name "Fixture"
git -C "$LAB_EDITOR_ROOT" config user.email "lab@example.invalid"
git -C "$LAB_EDITOR_ROOT" commit -qm "Empty fixture" --allow-empty
lab="$PWD/tools/lab/editor"
cd "$RUNNER_TEMP"
touch "$LAB_TRACE"
status=0
xvfb-run -a timeout 155 "$app" --extensions-dir "$PWD/test-ext" --user-data-dir "$PWD/test-user" \
    --disable-gpu --ozone-platform=x11 --skip-welcome --skip-release-notes \
    --extensionDevelopmentPath="$lab" --extensionTestsPath="$lab/runner.js" \
    --new-window --wait "$LAB_EDITOR_ROOT" >editor.log 2>&1 || status=$?
cat "$LAB_TRACE"
if [[ "$status" != 0 ]] || ! grep -q 'RESULT editor commit after uninstall passed' "$LAB_TRACE"; then
  tail -n 35 editor.log | cut -c1-230
  exit 1
fi
