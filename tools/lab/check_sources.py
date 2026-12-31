"""Fast source, link and documented quick-start checks. No client installation."""
import ast
import json
from html import unescape
import xml.etree.ElementTree as ET
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit


def check_sources(files):
    counts={'Python':0,'shell':0,'JavaScript':0,'JSON':0,'pinned actions':0,'local links':0}
    for file in files:
        if file.suffix=='.py':
            ast.parse(file.read_text(),filename=str(file))
            counts['Python']+=1
        if file.suffix=='.sh':
            subprocess.run(['bash','-n',str(file)],check=True)
            counts['shell']+=1
        if file.suffix in ('.js','.mjs') and file.is_relative_to('tools/lab'):
            # Parse the hosted test drivers without installing or activating clients.
            subprocess.run(['node','--check',str(file)],check=True)
            counts['JavaScript']+=1
        if file.suffix=='.json':
            json.loads(file.read_text())
            counts['JSON']+=1
        if file.suffix in ('.yml','.yaml') and (file.parent==Path('.github/workflows') or str(file)=='action.yml'):
            for ref in re.findall(r'(?m)^\s*(?:-\s*)?uses:\s*([^\s]+)',file.read_text()):
                if ref.startswith('./'):
                    continue
                assert re.fullmatch(r'[\w./-]+@[a-f0-9]{40}',ref),(file,ref)
                counts['pinned actions']+=1
        if file.parent==Path('docs/assets') and file.suffix=='.svg':
            svg=ET.parse(file).getroot()
            assert svg.get('viewBox') and svg.find('{*}title') is not None,file
            assert not any(el.tag.endswith(('script','foreignObject')) for el in svg.iter()),file
        if file.suffix!='.md':
            continue
        # Cover Markdown links, inline HTML navigation and the local artwork.
        source=file.read_text()
        assert source.count('```')%2==0,(file,'unclosed block')
        links = re.findall(r'\]\(([^ )\n]+)\)',source)
        links.extend(unescape(url) for url in re.findall(r'<(?:a|img)\b[^>]*?\b(?:href|src)="([^"]+)"',source))
        for link in links:
            url=urlsplit(link)
            if url.scheme or url.netloc:
                continue
            target=(file.parent/unquote(url.path)).resolve() if url.path else file.resolve()
            assert target.is_relative_to(Path.cwd()) and target.exists(),(file,link)
            if url.fragment and target.suffix=='.md':
                anchors={re.sub(r'[^\w -]','',s.lower()).replace(' ','-') for s in
                         re.findall(r'^#{1,6} +(.+)$',target.read_text(),flags=re.M)}
                assert url.fragment in anchors,(file,link)
            counts['local links']+=1
    print('RESULT source checks',counts)


# Order matters in the three support tables. A provider or MCP path may work
# in a client even though no corresponding install target exists.
CLIENTS = [
    ('claude', 'Claude Code', 'install claude'),
    ('codex', 'OpenAI Codex CLI', 'install codex'),
    ('gemini', 'Gemini CLI', 'install gemini'),
    ('antigravity', 'Antigravity (agy)', 'install antigravity'),
    ('pi', 'Pi (pi-coding-agent)', 'install pi'),
    ('t3-code', 'T3 Code', 'install codex` / `install pi'),
    ('cursor', 'Cursor', 'install cursor'),
    ('copilot', 'GitHub Copilot / VS Code', 'mcp-proxy` / `diff-gate'),
    ('opencode', 'OpenCode', 'mcp-proxy'),
    ('grok-aider', 'Grok Build / Aider', 'mcp-proxy` / `install git-hook'),
]


def check_client_tables(run):
    actual = json.loads(run('doctor', '--json'))
    by_id = {row['id']: row for row in actual}
    assert len(actual) == len(CLIENTS) and set(by_id) == {row[0] for row in CLIENTS}
    adapters = {key for key, row in by_id.items() if row['install_method'].startswith('fencectl install ')}
    assert adapters == {'claude', 'codex', 'gemini', 'antigravity', 'cursor', 'pi'}
    for target in sorted(adapters):
        run('install', target, '--dry-run')
    expected = [(str(i), name, command) for i, (_, name, command) in enumerate(CLIENTS, 1)]
    for path in ('README.md', 'docs/README.zh-CN.md', 'docs/README.ja.md'):
        # Inline code preserves product names in browsers that translate prose.
        rows = re.findall(r'^\| (\d+) \| \*\*`([^|`]+)`\*\* \| `([^|]+)` \| ', Path(path).read_text(), re.M)
        assert rows == expected, (path, rows)
    print('RESULT three client tables, ten doctor entries and six hook previews agree')


def check_documented_examples(run):
    introduction = ['README.md','docs/README.zh-CN.md','docs/README.ja.md']
    commands = ['fencectl check --role readonly "git status"',
                'fencectl check --role readonly "touch notes.md"']
    help_text = run('help')
    assert 'doctor --live <claude|codex|pi> --readonly [--json]' in help_text
    assert 'review [--json | --apply] --from draft target' in help_text
    go_doc = Path('cmd/fencectl/doc.go').read_text()
    for command in commands:
        assert command in help_text and command in go_doc,command

    # Compare examples as text. Never run arbitrary commands taken from Markdown.
    tag = re.search(r'^## (v\d+\.\d+\.\d+)$',Path('CHANGELOG.md').read_text(),re.M)[1]
    shell_blocks = None
    for filename in introduction:
        source = Path(filename).read_text()
        blocks = re.findall(r'```sh\n(.*?)```',source,re.S)
        if shell_blocks is None:
            shell_blocks = blocks
        assert blocks == shell_blocks,(filename,'shell examples differ')
        assert f'go install github.com/pineandpeat/fencectl/cmd/fencectl@{tag}\n' in blocks,filename
        assert 'brew install pineandpeat/tap/fencectl\n' in blocks,filename
        assert '\n'.join(commands)+'\n' in blocks and 'assets/readonly.svg' in source,filename
        assert 'fencectl doctor --live claude\n' in blocks,filename
        assert '`fencectl doctor --live claude --readonly`' in source,filename
        assert '`fencectl review --from draft.txt notes.txt`' in source,filename
    figure = Path('docs/assets/readonly.svg').read_text()
    for token in ('git status','touch notes.md','role/readonly-write-blocked','exit 0','exit 10'):
        assert token in figure,token
    workflow = Path('docs/CI.md').read_text()
    example, = re.findall(r'```yaml\n(on: pull_request\n.*?)```',workflow,flags=re.S)
    for filename in introduction:
        assert example in Path(filename).read_text(),filename
    consumer = Path('.github/workflows/consumer.yml').read_text()
    refs = set(re.findall(r'pineandpeat/fencectl@([a-f0-9]{40})',workflow))
    assert len(refs)==1 and refs==set(re.findall(r'pineandpeat/fencectl@([a-f0-9]{40})',consumer))
    guide = Path('docs/GUIDE.md').read_text()
    for client in ('claude', 'codex', 'pi'):
        assert f'`fencectl doctor --live {client} --readonly`' in guide,client
    assert f'--source-ref refs/tags/{tag} ' in guide
    if '--source-digest ' in guide:
        assert f'--source-digest {next(iter(refs))} ' in guide
    example = Path('examples/readonly.yaml').resolve()
    suite = Path('examples/readonly.tests.yaml').resolve()
    run('policy','validate','--config',str(example))
    assert '2/2 passed' in run('policy','test','--config',str(example),str(suite))
    review = Path('examples/review-edits.yaml').resolve()
    tests = Path('examples/review-edits.tests.yaml').resolve()
    run('policy', 'validate', '--config', str(review))
    assert '3/3 passed' in run('policy', 'test', '--config', str(review), str(tests))
    print('RESULT read-only policy, CLI help, figure, pinned workflow and three introductions agree')


def quick_start(binary):
    with tempfile.TemporaryDirectory() as tmp:
        home=Path(tmp)
        project=home/'test project'
        project.mkdir()
        env=dict(PATH=os.environ['PATH'],LANG='C.UTF-8',HOME=tmp,USERPROFILE=tmp)
        def run(*args):
            return subprocess.run([binary,*args],cwd=project,env=env,stdin=subprocess.DEVNULL,
                                  capture_output=True,text=True,check=True,timeout=30).stdout
        assert 'fencectl' in run('version')
        assert json.loads(run('scan','--json','.'))['coverage']=='no-targets'
        assert json.loads(run('check','--json','git status'))['action']=='allow'
        for command,action,code in [('git status','allow',0),('touch notes.md','deny',10)]:
            args=[binary,'check','--role','readonly',command]
            result=subprocess.run(args,cwd=project,env=env,text=True,capture_output=True,timeout=15)
            print('RESULT read-only example',command,result.returncode,result.stdout.strip())
            assert result.returncode==code and result.stdout.startswith('['+action.upper()+']')
            if code:
                assert 'role/readonly-write-blocked' in result.stdout
            assert not (project/'notes.md').exists()
        check_documented_examples(run)
        check_client_tables(run)
        config=project/'.claude/settings.json'
        config.parent.mkdir()
        original={'env':{'UNCHANGED_SETTING':'test'}}
        config.write_text(json.dumps(original))
        for mode,flags in [('shadow',['--shadow']),('enforce',[])]:
            before=config.read_bytes()
            run('install','claude',*flags,'--dry-run')
            assert config.read_bytes()==before
            run('install','claude',*flags)
            rows=json.loads(run('doctor','--json'))
            item=next(r for r in rows if r['id']=='claude')
            assert item['mode']==mode and item['scope']=='project' and not item['verified']
        before=config.read_bytes()
        run('uninstall','claude','--dry-run')
        assert config.read_bytes()==before
        run('uninstall','claude')
        assert json.loads(config.read_text())==original
        run('init')
        run('policy','validate')
        for path in [Path('README.md'),Path('docs/README.zh-CN.md'),Path('docs/README.ja.md')]:
            sample=re.search(r'```yaml\n(apiVersion: fencectl/v1\n.*?)```',path.read_text(),re.S)
            assert sample and sample[1]==Path('examples/readonly.yaml').read_text(),path
            (project/'.fencectl.yaml').write_text(sample[1])
            run('policy','validate')
        (project/'.fencectl.yaml').write_bytes(Path('examples/review-edits.yaml').read_bytes())
        (project/'notes.txt').write_bytes(b'original\n')
        (project/'draft.txt').write_bytes(b'proposal\n')
        preview = json.loads(run('review', '--json', '--from', 'draft.txt', 'notes.txt'))
        assert preview == {'removed': 1, 'added': 1, 'applied': False}
        assert (project/'notes.txt').read_bytes() == b'original\n'
        print('RESULT preview, scope, restoration, init and three documented policies validated')


if __name__=='__main__':
    if sys.flags.optimize:
        raise SystemExit('Assertions required')
    tracked=subprocess.check_output(['git','ls-files','-z']).decode().split('\0')
    check_sources([Path(p) for p in tracked if p])
    quick_start(str(Path(sys.argv[1]).resolve()))
