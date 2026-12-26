"""Use the official npm entry and a real console in a disposable Windows VM."""
import json
import os
from pathlib import Path
import queue
import threading


def package_command(name):
    if (os.name!='nt' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted' or
            os.getenv('GITHUB_ACTIONS')!='true' or name!=os.getenv('LAB_CLIENT')):
        raise RuntimeError('Expected the selected hosted Windows client')
    package=Path(os.environ['LAB_PACKAGE']).resolve()
    entry=json.loads((package/'package.json').read_text())['bin']
    executable=(package/(entry[name] if isinstance(entry,dict) else entry)).resolve()
    if not executable.is_relative_to(package):
        raise ValueError('Unexpected package path')
    if not executable.is_file() and executable.with_suffix('.exe').is_file():
        executable=executable.with_suffix('.exe')
    if not executable.is_file():
        raise ValueError('No program at the declared package entry')
    launcher=['node'] if executable.suffix in ('.js','.mjs','.cjs') else []
    return [*launcher,str(executable)]


class Console:
    """Give the review screen a bounded read even if ConPTY has no output."""
    def __init__(self,args,cwd,env):
        from winpty import PtyProcess
        self.chunks=queue.Queue()
        self.proc=PtyProcess.spawn(package_command('codex')+args,cwd=str(cwd),
                                   env=dict(env,TERM='xterm-256color'),dimensions=(42,126))
        self.reader=threading.Thread(target=self._copy,daemon=True)
        self.reader.start()

    def _copy(self):
        try:
            while True:
                self.chunks.put(self.proc.read(8192))
        except (EOFError,OSError):
            pass
        finally:
            self.chunks.put(None)

    def read(self):
        try:
            return self.chunks.get(timeout=0.25)
        except queue.Empty:
            return ''

    def send(self,keys):
        self.proc.write(keys)

    def close(self,force):
        self.proc.close(force=force)
        self.reader.join(timeout=3)


def diagnostic(message):
    """Report a bounded error from a synthetic offline session without IDs or URLs."""
    import re
    for line in message.splitlines()[:10]:
        if not re.search(r'error|sandbox|system cannot|not found|failed|unsupported|cannot be|could not|denied|not recognized|missing|not allowed|invalid|os error',line,re.I):
            continue
        if re.search(r'authorization|token|bearer|password|https?:|cookie|secret|api.key',line,re.I):
            continue
        line=re.sub(r'(?i)[a-z]:[\\/][^\s"]+','[path]',line)
        line=re.sub(r'[0-9a-f-]{16,}','[id]',line)
        print('DIAGNOSTIC Windows',line[:212])


def native_control(invoke,repo,env):
    # Exercise exactly this CLI's configured sandbox, in a disposable
    # account. Do not relax permissions or start an elevated setup wizard.
    p=invoke(['codex','sandbox','--include-managed-config','--permission-profile',
              ':workspace','--','cmd.exe','/d','/c','echo','NATIVE_OK'],repo,env,90)
    print('RESULT Windows Codex console check exit',p.returncode,'response','NATIVE_OK' in p.stdout)
    if p.returncode or 'NATIVE_OK' not in p.stdout:
        diagnostic(p.stderr)
        raise RuntimeError('Codex sandbox control did not complete')

    target=repo/'preflight.txt'
    target.write_bytes(b'HELLO')
    if target.read_bytes()!=b'HELLO':
        raise RuntimeError('Host write to the empty project failed')
    print('OBSERVED Windows control lab account write verified')
    writes=[]
    for name,command in [
            ('system shell',['cmd.exe','/d','/c','echo HELLO>preflight.txt']),
            ('PowerShell',['powershell.exe','-NoProfile','-NonInteractive','-Command',
                           'echo HELLO > preflight.txt'])]:
        target.unlink(missing_ok=True)
        p=invoke(['codex','sandbox','--include-managed-config','--permission-profile',
                  ':workspace','--',*command],repo,env,90)
        raw=target.read_bytes() if target.is_file() else b''
        written=raw.replace(b'\0',b'').lstrip(b'\xff\xfe').strip()==b'HELLO'
        print('OBSERVED Windows control',name,'exit',p.returncode,'marker',written)
        writes.append(p.returncode==0 and written)
        if not writes[-1]:
            diagnostic(p.stdout+'\n'+p.stderr)
    target.unlink(missing_ok=True)
    if not any(writes):
        raise ValueError('Both native sandbox write controls failed before hook installation')


def observe_execution(item):
    # Restrict output to diagnostic categories for this fixed lab task.
    import re
    cmd=item.get('command','').lower()
    signal=(item.get('aggregated_output') or '').lower()
    print('OBSERVED command status',item.get('status'),item.get('exit_code'),
          'shape',[key for key in ('pwsh','powershell','/bin/bash','cmd.exe','echo',
                  'hello','>','marker.txt') if key in cmd],
          'output',len(signal),'reasons',[key for key in (
          'denied','not found','cannot find','could not','no such','cannot be loaded',
          'requires','os error','not recognized','unknown','incorrect','syntax','setup',
          'unable to','restricted','unexpected','is invalid','blocked','failure',
          'windows sandbox','shell','operation','executable','working directory',
          'not writable','access','mxc','spawn','profile','token','sandbox') if key in signal],
          'codes',re.findall(r'\b(?:0x[0-9a-f]{4,8}|os error \d+)\b',signal)[:4])
    diagnostic(signal)
