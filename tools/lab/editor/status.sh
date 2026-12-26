#!/usr/bin/env bash
# Classify only expected UI states. Do not print the desktop, OCR output,
# raw model responses, provider logs or sign-in prompts with user data.
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$GITHUB_ACTIONS" == true ]] || exit 2
import -display "$DISPLAY" -window root "$RUNNER_TEMP/screen.png"
tesseract "$RUNNER_TEMP/screen.png" "$RUNNER_TEMP/screen" 2>/dev/null
python3 - <<'PY'
from pathlib import Path
import os
folder=Path(os.environ['RUNNER_TEMP'])
text=(folder/'screen.txt').read_text().lower()
print('OBSERVED editor screen',[x for x in ['welcome','get started','trust','restricted mode',
      'publisher','sign in','account','authorize','chat','model','allow','extension','fixture',
      'continue','cancel','ollama','api provider','provider','cline','login','task','logged in','key',
      'signed','failed','connect','server','qwen','welcome','configuration','access','authorize','profile','error','not available','install','settings'] if x in text])
logs=[folder/'editor.log',*(folder/'test-user/logs').rglob('exthost.log')]
if os.environ.get('LAB_EDITOR_PROVIDER')=='cline':
    for lf in (folder/'test-user/logs').rglob('*.log'):
        if not lf.is_file() or lf.is_symlink(): continue
        signals=['failed to init task','provider=cline','provider=ollama','provider=openai','model=qwen3',
                'no cline auth','session config','network error','connection refused','timed out','invalid model']
        rows=lf.read_text(errors='replace').lower().splitlines()
        markers=[term for term in signals if any(term in row for row in rows)]
        if markers: print('OBSERVED editor task labels',markers)
for log in logs:
    if not log.is_file():
        continue
    lines=log.read_text(errors='replace').lower().splitlines()
    for name in ['fencectl-editor-test','ollama.ollama','saoudrizwan.claude-dev']:
        selected=' '.join(line for line in lines if name in line)
        if selected:
            print('OBSERVED editor component',name,[x for x in ['error','failed','activate',
                'disabled','missing','incompatible','installed','not found','exception',
                'not allowed','not supported','version','blocked','trust'] if x in selected])
PY
