"""Execute only bytes from the matching archive produced by this workflow run."""
import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import zipfile


def checked_binary(folder, version, system, arch):
    def filename(target):
        return f'fencectl_{version}_{target}.' + ('zip' if target.startswith('windows') else 'tar.gz')
    targets = {'linux_amd64', 'linux_arm64', 'darwin_arm64', 'darwin_amd64', 'windows_amd64'}
    manifest = (folder / 'checksums.txt').read_bytes()
    if hashlib.sha256(manifest).hexdigest() != os.environ['LAB_MANIFEST']:
        raise ValueError('Build manifest mismatch')
    lines = manifest.decode('ascii').splitlines()
    digests = {}
    for line in lines:
        digest, name = line.split('  ')
        digests[name] = digest
    if len(lines) != len(targets) or set(digests) != {filename(t) for t in targets}:
        raise ValueError('Incomplete or unexpected target list')
    target = f'{system}_{arch}'
    archive = folder / filename(target)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digests[archive.name]:
        raise ValueError('Downloaded file mismatch')
    if system == 'windows':
        exe = 'fencectl.exe'
        with zipfile.ZipFile(archive) as z:
            if z.namelist() != [exe] or z.getinfo(exe).is_dir():
                raise ValueError('Unexpected ZIP members')
            return exe, z.read(exe)
    exe = 'fencectl'
    with tarfile.open(archive, 'r:gz') as t:
        member, = t.getmembers()
        if member.name != exe or not member.isfile() or not member.mode & 0o100:
            raise ValueError('Expected a single executable in the release tarball')
        with t.extractfile(member) as src:
            return exe, src.read()


def main():
    if os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise SystemExit('Run only on a disposable hosted machine')
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'arm64': 'arm64',
            'aarch64': 'arm64'}[platform.machine().lower()]
    system = platform.system().lower()
    version = os.environ.get('LAB_VERSION') or '0.0.0-lab.' + os.environ['GITHUB_SHA'][:12]
    temp = Path(os.environ['RUNNER_TEMP'])
    name, data = checked_binary(temp / 'packages', version, system, arch)
    print('RESULT packaged', system, arch, 'verified manifest, archive and executable')
    with tempfile.TemporaryDirectory(dir=temp, prefix='native package ') as output:
        binary = Path(output) / name
        binary.write_bytes(data)
        binary.chmod(0o700)
        env = dict(os.environ, HOME=output, USERPROFILE=output)
        def read(*args):
            return subprocess.check_output([str(binary), *args], cwd=output, env=env,
                                           encoding='utf-8', timeout=40)
        if read('version').strip() != 'fencectl ' + version:
            raise ValueError('Unexpected build version')
        report = read('eval')
        if not all(token in report for token in ('345 cases', '249/249 blocked', '96/96')):
            raise ValueError('Unexpected public regression result')
        print('RESULT packaged', system, arch, version, 'ran public corpus 249/249 and 96/96')
        tests = Path(__file__).resolve().with_name('contracts.py')
        subprocess.run([sys.executable, '-I', str(tests), str(binary)], check=True, timeout=350)
        print('RESULT packaged', system, arch, 'passed CLI contract suite')


if __name__ == '__main__':
    main()
