"""Drive the real, interactive Codex /hooks review in an empty ephemeral profile."""
import json
import os
import re
from pathlib import Path
import time

import pexpect
import pyte


def review(cwd, env, model, shadow=False, project=False):
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise RuntimeError('Only for a fresh hosted test VM')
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
    args=['--oss','--local-provider','ollama','--model',model,
          '--no-alt-screen','--sandbox','workspace-write']
    if os.getenv('LAB_APPLE_CPU'):
        # llama.cpp is a documented custom Responses provider.
        args=args[3:]
    if os.name=='nt':
        from windows_client import Console
        cli=Console(args,cwd,env)
    else:
        cli=pexpect.spawn('codex',args,cwd=str(cwd),env=dict(env,TERM='xterm-256color'),
                          encoding='utf8',codec_errors='replace',dimensions=(42,126))
    screen = pyte.Screen(126,42)
    stream = pyte.Stream(screen)

    def read_panel(seconds):
        end = time.monotonic()+seconds
        while time.monotonic()<end:
            try:
                data = cli.read() if os.name=='nt' else cli.read_nonblocking(8192,0.25)
                if data is None:
                    break
            except pexpect.TIMEOUT:
                continue
            except pexpect.EOF:
                break
            if '\x1b[6n' in data:
                cli.send('\x1b[1;1R')
            stream.feed(data)
        lines = [line.strip() for line in screen.display if line.strip()]
        panel=' '.join(lines).lower()
        # Keep the Unicode text for the checks. Emit only known ASCII
        # labels so neither the console encoding nor session data leaks
        # into the CI evidence.
        labels=['Trust this folder?', 'Hooks need review', '1 hook is new or changed',
                'Trust all and continue', 'Lifecycle hooks', 'Ask Codex', 'Sign in',
                'Log in', 'Windows sandbox', 'Set up sandbox', 'Access denied']
        signals=[label for label in labels if label.lower() in panel]
        if re.search(r'\bpretooluse\s+1\s+1\b',panel):
            signals.append('PreToolUse 1 1')
        print('CODEX REVIEW', ' | '.join(signals) or 'no recognized labels')
        return panel
    try:
        # macOS can show the empty composer briefly before Folder access.
        # Answer only the explicit UI of this just-created CI project.
        deadline=time.monotonic()+80
        approved_folder=approved_command=opened=False
        while time.monotonic()<deadline:
            panel=read_panel(3)
            if re.search(r'\bpretooluse\s+1\s+1\b',panel):
                return
            if 'sign in' in panel or 'log in' in panel:
                raise ValueError("Interactive login required")
            if 'trust this folder?' in panel:
                if (approved_folder or '› 1. trust and continue' not in panel
                        or (str(cwd).lower() not in panel and str(cwd.resolve()).lower() not in panel)):
                    raise ValueError('Unexpected folder review prompt')
                cli.send('\r')
                approved_folder=True
                continue
            if 'hooks need review' in panel:
                if (approved_command or '1 hook is new or changed' not in panel
                        or '2. trust all and continue' not in panel
                        or list(cwd.glob('.codex/*'))!=files or (project and profile.exists())
                        or json.loads(source.read_text())!=expected):
                    raise ValueError('Unexpected hook review prompt')
                cli.send('\x1b[B')
                selected=read_panel(1)
                if '› 2. trust all and continue' not in selected or json.loads(source.read_text())!=expected:
                    raise ValueError('Unexpected hook review selection')
                cli.send('\r')
                approved_command=True
                continue
            if 'lifecycle hooks from config' in panel:
                break
            if not opened and 'ask codex' in panel and model.lower() in panel:
                # Wait for the initialized composer. Some clients render
                # the empty placeholder before the review screen appears.
                cli.send('/hooks')
                opened=True
                panel=read_panel(2)
            if '/hooks' in panel and 'lifecycle hooks' in panel:
                cli.send('\r')
        raise ValueError('Codex did not confirm one active PreToolUse hook')
    finally:
        cli.close(force=True)
