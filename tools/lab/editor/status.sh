#!/usr/bin/env bash
# Classify only expected UI states. Do not print the desktop, OCR output,
# raw model responses, provider logs or sign-in prompts with user data.
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$GITHUB_ACTIONS" == true ]] || exit 2
import -display "$DISPLAY" -window root "$RUNNER_TEMP/screen.png"
tesseract "$RUNNER_TEMP/screen.png" "$RUNNER_TEMP/screen" --psm 11 2>/dev/null
python3 - <<'PY'
from pathlib import Path
import os
folder=Path(os.environ['RUNNER_TEMP'])
text=(folder/'screen.txt').read_text().lower()
print('OBSERVED editor screen',[x for x in ['welcome','get started','trust','restricted mode',
      'publisher','sign in','account','authorize','chat','model','allow','extension','fixture',
      'mcp','marklab','server','approve','start','continue','cancel','denied','disabled','failed',
      'authentication','logged in','enoent','permission','directory','copilot','runtime','output','profile','error','not available','install','settings'] if x in text])
logs=[folder/'editor.log',*(folder/'test-user/logs').rglob('exthost.log')]
if os.getenv('LAB_EDITOR_MODE')=='mcp':
    words=['ok','yes','no','change','server','author','trust','access','permission','agent','start','untrusted',
        'mcp','marklabnative','workspace','folder','configuration','select','allow','deny','enable','use','run',
        'again','review','allowlist','file','tool','response','start','once','chat','credentials','connect',
        'discovery','automatic','available','tools','auth','authentication','cancel','application','loading',
        'code','initialized','new','authorize','consent','unavailable','disabled','continue','open','view','error',
        'timeout','failed','sign','copilot','local','output','status','blocked','starting','requires','approval']
    import re
    for line in text.splitlines():
        labels=[s for s in re.findall('[a-z]+',line) if s in words]
        if labels: print('OBSERVED editor UI labels',' '.join(labels[:12]))
for lf in (folder/'test-user/logs').rglob('*.log'):
    if lf.is_symlink():
        continue
    lines=lf.read_text(errors='replace').lower().splitlines()
    specific=' '.join(l for l in lines if 'marklab' in l and len(l)<850)
    if os.getenv('LAB_EDITOR_MODE')=='mcp':
        terms=['keyring','encryption service','secret service','credentials service','keychain','libsecret','serviceunknown',
               'mcp registry','mcp server','unknown method','not authenticated','logged out','mcp service',
               'language model tools','connection factory','could not find','user interaction required']
        state=[term for term in terms if any(term in line for line in lines)]
        if state: print('OBSERVED editor services',state)
    if specific:
        print('OBSERVED editor MCP log',[term for term in ['enoent','connection failed','authentication',
             'not authenticated','logged in','login','error','trust','denied','permission','unsupported',
             'missing','invalid','start','spawn','list','closed','disconnected','refused','timed out',
             'not found','failed','disabled','requires','copilot','provider','agent host','unknown',
             'no trust prompt','unchanged','untrusted','starting','running','discovery','connection',
             'updated','interaction','sandbox','enabled','allow','policy','no delegate','waiting'] if term in specific])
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
