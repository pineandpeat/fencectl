#!/usr/bin/env bash
# Run only in a disposable, credential-free CI VM. Does not prove hook dispatch.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]] || { echo 'Requires disposable CI'; exit 2; }
target=$1
source_dir=$(cd "$(dirname "$0")" && pwd)
cd "$RUNNER_TEMP"
export PATH="$HOME/.local/bin:$HOME/.antigravity/bin:$HOME/.grok/bin:$PATH"
export NO_COLOR=1
install_npm() {
  echo "PKG $1"
  npm install --global --no-audit --no-fund "$1"
}
vendor_install() {
  curl --retry 3 --max-time 90 -fsSL "$1" -o setup.sh
  printf '%s  setup.sh\n' "$2" | sha256sum --check
  bash setup.sh </dev/null
}
case "$target" in
  codex) install_npm @openai/codex@0.180.0 ;;
  claude) install_npm @anthropic-ai/claude-code@2.1.358 ;;
  gemini) install_npm @google/gemini-cli@0.74.1 ;;
  pi) install_npm @earendil-works/pi-coding-agent@1.12.0 ;;
  t3) install_npm t3@0.1.17 ;;
  copilot) install_npm @github/copilot@1.0.129 ;;
  cline) install_npm cline@3.0.77 ;;
  opencode) install_npm opencode-ai@1.19.6 ;;
  antigravity) vendor_install https://antigravity.google/cli/install.sh 588bcc376fb7c3ba60f3720bccb3c431644e1e19aebffb32db2be857dcbd15d5; target=agy ;;
  cursor) vendor_install https://cursor.com/install 2c0fdeb367752d237fb2f51155ffdbebf08c6867db700af8c721013f62172800; target=cursor-agent ;;
  grok) vendor_install https://x.ai/cli/unified/install.sh c944cdde8b1882cc471005469f270c45e55a269b8a9aa47adc38ed1c0db4ad19 ;;
  aider)
    python -m venv aider-env
    source aider-env/bin/activate
    python -m pip install -q aider-chat==0.86.2
    ;;
  vscode|windsurf) exec bash "$source_dir/desktop.sh" "$target" ;;
  *) exit 2 ;;
esac
type -p "$target"
"$target" --version
"$target" --help >help.txt 2>&1
test -s help.txt
head -n 16 help.txt
if [[ "$target" == t3 ]]; then
  t3 --no-browser --host 127.0.0.1 --port 4321 --base-dir "$PWD/t3-data" >t3.log 2>&1 &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || true' EXIT
  curl -fsS --retry 12 --retry-delay 2 --retry-connrefused http://127.0.0.1:4321/ -o index.html
  grep -qi '<html' index.html
  echo "RESULT T3 served its web application"
fi
echo "RESULT $target installed and started; session and hook delivery untested"
