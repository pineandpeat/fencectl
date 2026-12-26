"""Drive the real, interactive Codex /hooks review in an empty ephemeral profile."""
import json
import re
from pathlib import Path
import time

import pexpect
import pyte


def review(cwd, env, model, shadow=False, project=False):
    profile = Path(env['HOME']) / '.codex/hooks.json'
    local = cwd / '.codex/hooks.json'
    source = local if project else profile
    if project and profile.exists():
        raise ValueError('Unexpected global hook in project fixture')
    # Never answer review questions for an ambient or unrecognised command.
    expected = {"hooks":{"PreToolUse":[{"matcher":"Bash|apply_patch","hooks":[
        {"type":"command","command":"fencectl hook codex"+(" --shadow" if shadow else "")}]}]}}
    files = [local] if project else []
    if json.loads(source.read_text()) != expected or list(cwd.glob('.codex/*')) != files:
        raise ValueError('Unexpected hook definition in disposable Codex profile')
    cli = pexpect.spawn('codex', ['--oss','--local-provider','ollama','--model',model,
                                  '--no-alt-screen','--sandbox','workspace-write'],
                        cwd=str(cwd), env=dict(env, TERM='xterm-256color'),
                        encoding='utf8',codec_errors='replace', dimensions=(42,126))
    screen = pyte.Screen(126,42)
    stream = pyte.Stream(screen)

    def read_panel(seconds):
        end = time.monotonic()+seconds
        while time.monotonic()<end:
            try:
                data = cli.read_nonblocking(8192,0.25)
            except pexpect.TIMEOUT:
                continue
            except pexpect.EOF:
                break
            if '\x1b[6n' in data:
                cli.send('\x1b[1;1R')
            stream.feed(data)
        lines = [line.strip() for line in screen.display if line.strip()]
        print('CODEX REVIEW', ' | '.join(lines[-24:])[:1500])
        return ' '.join(lines).lower()
    try:
        panel=read_panel(7)
        if 'trust' in panel and 'folder' in panel and ('yes' in panel or 'continue' in panel):
            cli.send('\r')
            panel=read_panel(3)
        if ('hooks need review' in panel and '1 hook is new or changed' in panel and
                '2. trust all and continue' in panel and json.loads(source.read_text())==expected):
            # Fresh temporary HOME, a single reviewed definition and no project hooks.
            # Confirm using the client's own interactive command, never edit its trust store.
            cli.send('\x1b[B')
            selected=read_panel(1)
            if '› 2. trust all and continue' not in selected:
                raise ValueError('Codex trust selection did not match the reviewed single hook')
            cli.send('\r')
            panel=read_panel(3)
        if 'sign in' in panel or 'log in' in panel:
            raise ValueError("Interactive login required")
        for attempt in range(4):
            if re.search(r'\bpretooluse\s+1\s+1\b',panel):
                return
            if 'lifecycle hooks from config' in panel:
                break
            if 'ask codex' in panel:
                cli.send('/hooks')
                # Keep answering terminal-position requests before Enter.
                panel=read_panel(2)
            if '/hooks' in panel and 'lifecycle hooks' in panel:
                cli.send('\r')
            panel=read_panel(3)
        if re.search(r'\bpretooluse\s+1\s+1\b',panel):
            return
        raise ValueError('Codex did not confirm one active PreToolUse hook')
    finally:
        cli.close(force=True)
