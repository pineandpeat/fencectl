"""Download the official release artifact into this VM only and record provenance."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import zipfile

if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
    raise SystemExit('A disposable hosted VM is required')
project=sys.argv[1]
repo={'dcg':'Dicklesworthstone/destructive_command_guard',
      'openmoat':'crocodile-labs/openmoat','roo':'RooCodeInc/Roo-Code'}[project]
dest=Path(os.environ['RUNNER_TEMP'])
version={'dcg':'v0.18.1','openmoat':'v0.32.0','roo':'v3.54.0'}[project]
print('RELEASE',repo,version,flush=True)
pinned={'dcg':('dcg-x86_64-unknown-linux-musl.tar.xz','ef067df4607f3abfd2da467a28048b8da6a91790f4ad9b51b9f95c14a70ad53a'),
        'openmoat':('openmoat-x86_64-unknown-linux-gnu.tar.xz','635820b18718a1f7ab8c3506bd5a314f17887836accde6f3191f6a4a86a07790'),
        'roo':('roo-cline-3.54.0.vsix','615b7e30ab456c51fe2e1f413a6e05fe4bd370f2350e14de574ec92e25366b4b')}
filename, expected=pinned[project]
url='https://github.com/'+repo+'/releases/download/'+version+'/'+filename
out=dest/('archive.vsix' if project=='roo' else 'artifact')
print('ASSET',filename,'sha256:'+expected)
subprocess.run(['curl','-fsSL','--retry','2','--max-time','220','--proto','=https',
                '-o',str(out),url],check=True)
with out.open('rb') as f:
    digest='sha256:'+hashlib.file_digest(f,'sha256').hexdigest()
if digest!='sha256:'+expected:
    raise SystemExit('Cannot validate release digest')
if project=='roo':
    with zipfile.ZipFile(out) as z:
        pkg=json.loads(z.read('extension/package.json'))
        print('VERIFIED',pkg['publisher'],pkg['name'],pkg['version'])
    sys.exit(0)

exe=dest / project
if tarfile.is_tarfile(out):
    with tarfile.open(out) as tar:
        candidates=[m for m in tar.getmembers() if m.isfile() and Path(m.name).name==project]
        if len(candidates)!=1:
            print('FILES',tar.getnames()[:20])
            raise SystemExit('Ambiguous binary path')
        with tar.extractfile(candidates[0]) as src, exe.open('wb') as f:
            shutil.copyfileobj(src,f)
elif zipfile.is_zipfile(out):
    with zipfile.ZipFile(out) as z:
        members=[i for i in z.namelist() if Path(i).name==project]
        if len(members)!=1: raise SystemExit('Ambiguous binary path')
        exe.write_bytes(z.read(members[0]))
else:
    out.rename(exe)
exe.chmod(0o700)
docs = ['guard','init','uninstall'] if project=='openmoat' else ['install','uninstall']
for arg in [['--version'], *[[entry,'--help'] for entry in docs]]:
    result=subprocess.run([str(exe),*arg],cwd=dest,text=True,input='',capture_output=True,timeout=25)
    print('PROBE',project,arg,result.returncode,(result.stdout+result.stderr)[:2200])
