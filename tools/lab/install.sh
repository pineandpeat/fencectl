#!/usr/bin/env bash
# Run only in a disposable, credential-free CI VM. Does not prove hook dispatch.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true ]] || { echo 'Requires disposable CI'; exit 2; }
target=$1
source_dir=$(cd "$(dirname "$0")" && pwd)
cd "$RUNNER_TEMP"
export PATH="$HOME/.local/bin:$HOME/.antigravity/bin:$HOME/.grok/bin:$PATH"
export NO_COLOR=1
install_npm() {
  local version
  version="$(npm view "$1" dist-tags.latest)"
  echo "PKG $1@$version"
  npm install --global --no-audit --no-fund "$1@$version"
}
vendor_install() {
  curl --retry 3 --max-time 90 -fsSL "$1" -o setup.sh
  sha256sum setup.sh
  bash setup.sh </dev/null
}
case "$target" in
  codex) install_npm @openai/codex ;;
  claude) install_npm @anthropic-ai/claude-code ;;
  gemini) install_npm @google/gemini-cli ;;
  pi) install_npm @earendil-works/pi-coding-agent ;;
  t3) install_npm t3 ;;
  copilot) install_npm @github/copilot ;;
  cline) install_npm cline ;;
  opencode) install_npm opencode-ai ;;
  antigravity) vendor_install https://antigravity.google/cli/install.sh; target=agy ;;
  cursor) vendor_install https://cursor.com/install; target=cursor-agent ;;
  grok) vendor_install https://x.ai/cli/unified/install.sh ;;
  aider)
    python -m venv aider-env
    source aider-env/bin/activate
    python -m pip install -q aider-chat
    ;;
  vscode|windsurf) exec bash "$source_dir/desktop.sh" "$target" ;;
  *) exit 2 ;;
esac
type -p "$target"
"$target" --version
"$target" --help >help.txt
test -s help.txt
head -n 16 help.txt
echo "RESULT $target installed and started; session and hook delivery untested"
