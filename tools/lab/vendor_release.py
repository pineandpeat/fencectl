"""Download the official release artifact into this VM only and record provenance."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

assert os.environ.get('GITHUB_ACTIONS')=='true'
project=sys.argv[1]
repo={'dcg':'Dicklesworthstone/destructive_command_guard',
      'openmoat':'crocodile-labs/openmoat','roo':'RooCodeInc/Roo-Code'}[project]
dest=Path(os.environ['RUNNER_TEMP'])
version={'dcg':'v0.18.1','openmoat':'v0.32.0','roo':'v3.54.0'}[project]
with urllib.request.urlopen('https://api.github.com/repos/'+repo+'/releases/tags/'+version,timeout=40) as res:
    release=json.load(res)
print('RELEASE',repo,release['tag_name'],flush=True)
assets=release['assets']
pinned={'dcg':('dcg-x86_64-unknown-linux-musl.tar.xz','ef067df4607f3abfd2da467a28048b8da6a91790f4ad9b51b9f95c14a70ad53a'),
        'openmoat':('openmoat-x86_64-unknown-linux-gnu.tar.xz','635820b18718a1f7ab8c3506bd5a314f17887836accde6f3191f6a4a86a07790'),
        'roo':('roo-cline-3.54.0.vsix','615b7e30ab456c51fe2e1f413a6e05fe4bd370f2350e14de574ec92e25366b4b')}
filename, expected=pinned[project]
choices=[a for a in assets if a['name']==filename]
if len(choices)!=1:
    print('ASSETS', [a['name'] for a in assets if project=='roo' or 'linux' in a['name'].lower()][:36])
    raise SystemExit('No unambiguous release asset')
asset=choices[0]
if not asset['browser_download_url'].startswith('https://github.com/'+repo+'/releases/download/'):
    raise SystemExit('Unexpected release origin')
out=dest/('archive.vsix' if project=='roo' else 'artifact')
print('ASSET',asset['name'],asset.get('digest'))
subprocess.run(['curl','-fsSL','--retry','2','--max-time','220','--proto','=https',
                '-o',str(out),asset['browser_download_url']],check=True)
with out.open('rb') as f:
    digest='sha256:'+hashlib.file_digest(f,'sha256').hexdigest()
if digest!='sha256:'+expected or asset.get('digest')!=digest:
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
