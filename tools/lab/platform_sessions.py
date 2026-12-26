"""Official clients and a loopback-only Ollama server on a fresh hosted OS."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import urllib.request
import zipfile

if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
    raise SystemExit('Requires a fresh hosted VM')
if os.getenv('LAB_CLIENT') not in ('pi','claude','codex'):
    raise SystemExit('Select an installed client')

root=Path(os.environ['RUNNER_TEMP']).resolve()
windows=sys.platform=='win32'
version='v0.40.26'
archive='ollama-windows-amd64.zip' if windows else 'ollama-darwin.tgz'
dest=root/archive
print('START',platform.system(),platform.machine(),archive)
# Immutable release location and previously reviewed vendor digests. A
# public API lookup is unnecessary and can be rate-limited on shared runners.
digest=('sha256:29af00634c3e9122d0c48bc4973b96b5a1fd62ce359b0a25043c36c522bfc891'
        if windows else 'sha256:9398294c675959cbe0e01aa87682dc01efd36a38d307eaa7ce1ba4bae040ab3c')
url='https://github.com/ollama/ollama/releases/download/'+version+'/'+archive
subprocess.run(['curl.exe' if windows else 'curl','-fLsS','--retry','2','--max-time','390',
                '--proto','=https','-o',str(dest),url],check=True)
with dest.open('rb') as f:
    if 'sha256:'+hashlib.file_digest(f,'sha256').hexdigest()!=digest:
        raise ValueError('Archive digest mismatch')
print('VERIFIED',archive,digest)
directory=root/'ollama'
directory.mkdir()
if windows:
    with zipfile.ZipFile(dest) as data:
        for item in data.infolist():
            if not any(word in item.filename.lower() for word in ('cuda','vulkan','rocm','mlx')):
                data.extract(item,directory)
else:
    subprocess.run(['tar','-xzf',str(dest),'-C',str(directory)],check=True)
dest.unlink()
exe=next(directory.rglob('ollama.exe' if windows else 'ollama'))
os.environ.update(OLLAMA_HOST='127.0.0.1:11434',OLLAMA_NO_CLOUD='1',
                  OLLAMA_CONTEXT_LENGTH='24576',OLLAMA_MODELS=str(root/'models'),
                  PATH=str(root/'bin')+os.pathsep+os.environ['PATH'])
model=os.environ['LAB_MODEL']
apple_cpu=sys.platform=='darwin' and platform.machine()=='arm64'
server_log=root/'server.log'
with server_log.open('w') as log:
    p=subprocess.Popen([str(exe),'serve'],stdin=subprocess.DEVNULL,stdout=log,stderr=log)
    try:
        for attempt in range(45):
            time.sleep(1)
            if p.poll() is not None: raise RuntimeError('Server not running')
            try:
                with urllib.request.urlopen('http://127.0.0.1:11434/api/version',timeout=3) as res:
                    print('VERSION',json.load(res)['version'])
                break
            except OSError:
                continue
        else:
            raise RuntimeError('Local provider did not start')
        subprocess.run([str(exe),'pull',model],timeout=570,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,check=True)
        subprocess.run([str(exe),'list'],check=True)
        if not apple_cpu:
            subprocess.run([sys.executable,'-u',str(Path(__file__).with_name('sessions.py'))],check=True)
    finally:
        p.terminate()
        try: p.wait(timeout=15)
        except subprocess.TimeoutExpired: p.kill()
        lines=server_log.read_text(errors='replace').splitlines()
        for line in [s for s in lines if '[GIN]' in s or 'level=ERROR' in s][-10:]:
            print(line[:205])

if apple_cpu:
    from apple_cpu import run
    run(root,model)
