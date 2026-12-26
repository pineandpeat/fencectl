#!/usr/bin/env bash
# Launch the signed desktop packages with a new account directory. A window
# and reversible configuration do not establish chat or hook dispatch.
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && "$RUNNER_ENVIRONMENT" == github-hosted && -n "$RUNNER_TEMP" ]] || exit 2
cd "$RUNNER_TEMP"
case "$1" in
  cursor-desktop)
    package=cursor
    client=cursor
    key=https://downloads.cursor.com/keys/anysphere.asc
    base='https://downloads.cursor.com/aptrepo stable main'
    ;;
  antigravity-desktop)
    package=antigravity-app
    client=antigravity
    key=https://us-central1-apt.pkg.dev/doc/repo-signing-key.gpg
    base='https://us-central1-apt.pkg.dev/projects/antigravity-auto-updater-dev/ antigravity-app-debian main'
    ;;
  *) exit 2 ;;
esac
curl -fsSL --retry 3 "$key" | gpg --dearmor >lab-package.gpg
sudo install -m644 lab-package.gpg /etc/apt/keyrings/lab-package.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/lab-package.gpg] $base" | sudo tee /etc/apt/sources.list.d/lab-package.list
sudo apt-get update -qq
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y "$package" xvfb x11-utils xauth openbox xdotool
# The installer may register its own signed source for future updates.
# Remove only our temporary duplicate before running the editor Git test.
sudo rm /etc/apt/sources.list.d/lab-package.list /etc/apt/keyrings/lab-package.gpg
dpkg-query -W -f='VERSION ${Package} ${Version}\n' "$package"
dpkg-query -L "$package" | grep -E '^/usr/bin/|/applications/.*\.desktop$' || true
exe=$(command -v "$package" || true)
if [[ -z "$exe" ]]; then
  exe=$(python3 - "$package" <<'PY'
from pathlib import Path
import shlex,subprocess,sys
files=set(subprocess.check_output(['dpkg-query','-L',sys.argv[1]],text=True).splitlines())
for item in sorted(files):
    if '/applications/' in item and item.endswith('.desktop'):
        for line in Path(item).read_text().splitlines():
            if line.startswith('Exec='):
                path=shlex.split(line[5:])[0]
                if path in files and Path(path).is_absolute():
                    print(path)
                    sys.exit()
raise SystemExit('No package-owned desktop command')
PY
)
fi
test -x "$exe"
mkdir profile project
git init -q project
export HOME="$PWD/profile" PATH="$PWD/bin:$PATH"
cd project
fencectl install "$client" --dry-run
fencectl install "$client"
fencectl doctor --json | python3 -c '
import json,sys
row=next(r for r in json.load(sys.stdin) if r["id"]==sys.argv[1])
assert row["configured"] and row["scope"]=="project" and not row["verified"]
print("RESULT",row["id"],"project config recognized without runtime claim")
' "$client"
# Leave authentication and model permissions untouched. Keep program logs
# in the disposable profile and output only the window classification.
env -i HOME="$HOME" PATH="$PATH" USER="$(id -un)" LANG=C.UTF-8 \
  xvfb-run -a -s '-screen 0 1440x900x24' timeout 100 bash -c '
    set -euo pipefail
    openbox >"$HOME/wm.log" 2>&1 &
    if [[ $2 == cursor ]]; then
      "$1" --new-window --disable-gpu --ozone-platform=x11 --user-data-dir "$HOME/ui" --extensions-dir "$HOME/ext" "$PWD" >"$HOME/app.log" 2>&1 &
    else
      "$1" >"$HOME/app.log" 2>&1 &
    fi
    for i in {1..65}; do
      xwininfo -root -tree >"$HOME/window-tree"
      if grep -iE "(cursor|antigravity|grok|anysphere).*([5-9][0-9]{2}|[0-9]{4})x([4-9][0-9]{2}|[0-9]{4})" "$HOME/window-tree" >/dev/null; then
        echo "RESULT $2 desktop window present"
        exit 0
      fi
      sleep 1
    done
    grep -ioE "sandbox|not found|permission denied|missing|error|display|invalid|lib[^ ]+\.so" "$HOME/app.log" | sort | uniq -c | head -12 || true
    exit 1
  ' _ "$exe" "$client"
fencectl uninstall "$client"
fencectl doctor --json | python3 -c '
import json,sys
row=next(r for r in json.load(sys.stdin) if r["id"]==sys.argv[1])
assert not row["configured"]
print("RESULT",row["id"],"configuration removed. Session and delivery untested")
' "$client"
