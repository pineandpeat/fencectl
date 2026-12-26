"""Run the same verified local GGUF with a small CPU context on hosted Apple VMs."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import urllib.request

BUILD='b13718'
ARCHIVE='llama-b13718-bin-macos-arm64.tar.gz'
SHA='51e7cdb802fd2cf885bee0ef85ae0af97c4d39527b25d0cc19825ac86fbfd852'


def run(root,model):
    if (sys.platform!='darwin' or platform.machine()!='arm64'
            or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted'):
        raise SystemExit('Requires hosted Apple Silicon')
    if model!='qwen3:4b-instruct-2507-q4_K_M':
        raise ValueError('Use the reviewed test model')
    tag=model.split(':',1)[1]
    manifests=root/'models/manifests/registry.ollama.ai/library/qwen3'
    manifest=json.loads((manifests/tag).read_text())
    layers=[x for x in manifest['layers'] if x['mediaType']=='application/vnd.ollama.image.model']
    if len(layers)!=1:
        raise ValueError('Expected one model layer')
    digest=layers[0]['digest']
    blob=root/'models/blobs'/digest.replace(':','-')
    if blob.parent!=root/'models/blobs' or digest!='sha256:85e4a5b7b8ef0e48af0e8658f5aaab9c2324c76c1641493f4d1e25fce54b18b9':
        raise ValueError('Invalid blob')
    with blob.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=digest[7:]:
            raise ValueError('Model digest mismatch')
    print('VERIFIED model layer',digest)
    context='16384' if os.getenv('LAB_CLIENT')=='codex' else '8192'
    archive=root/ARCHIVE
    url='https://github.com/ggml-org/llama.cpp/releases/download/'+BUILD+'/'+ARCHIVE
    subprocess.run(['curl','-fsSL','--proto','=https','--retry','2','--max-time','140',
                    '-o',str(archive),url],check=True)
    with archive.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=SHA:
            raise ValueError('Server archive digest mismatch')
    print('VERIFIED',ARCHIVE,SHA)
    directory=root/'llama'
    directory.mkdir()
    subprocess.run(['tar','-xzf',str(archive),'-C',str(directory)],check=True)
    server=next(directory.rglob('llama-server'))
    env=dict(os.environ,LAB_APPLE_CPU='1')
    # Hold sampler defaults fixed for Codex's literal patch-copying tasks.
    sampling=['--temp','0','--seed','42'] if os.getenv('LAB_CLIENT')=='codex' else []
    print('CONFIG Apple server sampler',sampling or 'default')
    output=root/'cpu-server.log'
    with output.open('w') as log:
        proc=subprocess.Popen([str(server),'--host','127.0.0.1','--port','11435',
                    '--model',str(blob),'--alias',model,'--ctx-size',context,
                    '--threads','3','--parallel','1','--n-gpu-layers','0','--jinja',*sampling],
                    env=env,cwd=server.parent,stdin=subprocess.DEVNULL,
                    stdout=log,stderr=subprocess.STDOUT)
        try:
            for _ in range(120):
                if proc.poll() is not None:
                    raise RuntimeError('CPU server exited')
                try:
                    with urllib.request.urlopen('http://127.0.0.1:11435/health',timeout=3) as reply:
                        if json.load(reply).get('status')=='ok':
                            break
                except OSError:
                    pass
                time.sleep(1)
            else:
                raise RuntimeError('CPU provider readiness timeout')
            print('RESULT local CPU server ready',BUILD,model,'context',context)
            subprocess.run([sys.executable,'-u',str(Path(__file__).with_name('sessions.py'))],
                           env=env,timeout=3540 if os.getenv('LAB_CLIENT')=='codex' else 2400,check=True)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            for line in [s for s in output.read_text(errors='replace').splitlines()
                         if any(tag in s for tag in ('error loading','failed to load','invalid argument',
                                   'prompt eval time','POST /v1/','failed to initialize'))][-12:]:
                print('OBSERVED cpu',line[:174])
