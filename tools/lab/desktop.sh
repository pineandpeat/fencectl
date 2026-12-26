#!/usr/bin/env bash
# The editor, its extension host and individual extensions have different evidence.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || exit 2
sudo apt-get update -qq
sudo apt-get install -y x11-utils xvfb xauth
case "$1" in
  vscode)
    curl -fsSL --retry 3 https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor >code.gpg
    sudo install -m644 code.gpg /etc/apt/keyrings/code.gpg
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/code.gpg] https://packages.microsoft.com/repos/code stable main" | sudo tee /etc/apt/sources.list.d/code.list
    sudo apt-get update -qq
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y code
    app="$(command -v code)"
    ;;
  windsurf)
    repo=https://windsurf-stable.codeiumdata.com/wVxQEIWkwPUEAGf3
    curl --retry 3 -fsSL "$repo/windsurf.gpg" | gpg --dearmor >wind.gpg
    sudo install -m644 wind.gpg /etc/apt/keyrings/windsurf-stable.gpg
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/windsurf-stable.gpg] $repo/apt stable main" | sudo tee /etc/apt/sources.list.d/windsurf.list
    sudo apt-get update -qq
    sudo apt-get install -y windsurf
    app="$(command -v windsurf)"
    ;;
  *) exit 2 ;;
esac
"$app" --version 2>&1
mkdir sample
if [[ "$1" == vscode ]]; then
  for ext in GitHub.copilot-chat saoudrizwan.claude-dev; do
    builtin=$(node - "$ext" <<'JS'
const fs=require("fs"), base="/usr/share/code/resources/app/extensions/";
for (const dir of fs.readdirSync(base)){
  const file=base+dir+"/package.json";
  if (!fs.existsSync(file)) continue;
  const info=require(file);
  if ((info.publisher+"."+info.name).toLowerCase()===process.argv[2].toLowerCase()) {
    console.log(file);
    break;
  }
}
JS
)
    if [[ -e "$builtin" ]]; then
      node -e 'let pkg=require(process.argv[1]);console.log("RESULT bundled",pkg.publisher+"."+pkg.name,pkg.version)' "$builtin"
    else
      "$app" --extensions-dir "$PWD/ext" --install-extension "$ext"
      "$app" --extensions-dir "$PWD/ext" --list-extensions --show-versions | grep -Fi "$ext@"
      echo "RESULT $ext installed; authentication untested"
    fi
  done
fi
xvfb-run -a bash -c '
  set -eu
  "$1" --verbose --user-data-dir "$PWD/user" --extensions-dir "$PWD/ext" --disable-gpu --ozone-platform=x11 --skip-welcome --skip-release-notes --wait --new-window "$PWD/sample" >startup.log 2>&1 &
  for i in {1..35}; do
    if xwininfo -root -tree | grep -Ei "(Code|Windsurf|Devin).*([4-9][0-9]{2}|[0-9]{4})x[0-9]+"; then
      echo "RESULT $2 launched real editor window"
      exit 0
    fi
    sleep 1
  done
  xwininfo -root -tree | head -n 45
  tail -n 20 startup.log
  find "$PWD/user/logs" -name main.log -exec tail -n 12 {} \;
  exit 1
' _ "$app" "$1"
