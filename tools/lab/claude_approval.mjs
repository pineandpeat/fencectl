// Only run from the installed SDK prefix on a disposable Linux machine.
// The affirmative fixture accepts one exact comment in an empty test project.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { query } from '@anthropic-ai/claude-agent-sdk'

assert.equal(process.env.GITHUB_ACTIONS,'true')
assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted')
const root = fs.realpathSync(process.env.RUNNER_TEMP)
const home = fs.mkdtempSync(path.join(root,'approval-home-'))
const cwd = path.join(root,'client-project')
fs.mkdirSync(cwd, {mode:0o700})
const ledger = path.join(home,'.fencectl','audit.jsonl')
const env = {HOME:home, PATH:process.env.PATH, USER:'lab', LANG:'C.UTF-8',
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:'1', DISABLE_AUTOUPDATER:'1',
  ANTHROPIC_BASE_URL:'http://127.0.0.1:11434', ANTHROPIC_AUTH_TOKEN:'ollama'}
const invoke = (program,...args) => execFileSync(program,args,{encoding:'utf8',cwd,env,timeout:20000})
const rows = () => fs.existsSync(ledger)
  ? fs.readFileSync(ledger,'utf8').trim().split('\n').filter(Boolean).map(line=>JSON.parse(line)) : []

async function probe(phase) {
  const file = phase === 'blocked' ? '.env.example' : 'pyproject.toml'
  const target = path.join(cwd,file)
  const text = '# HELLO'
  const native = phase === 'native' || phase === 'removed'
  const expectCallback = phase !== 'blocked'
  const expectHookAsk = expectCallback && !native
  const expectedWrite = native || phase === 'accepted'
  const before = rows().length
  const decisions = []
  assert.deepEqual(fs.readdirSync(cwd),[])
  const options = {
    cwd, env, pathToClaudeCodeExecutable:process.env.LAB_CLAUDE,
    settingSources:['user'], tools:['Write'], permissionMode:'default',
    // Route native Write to the same exact-data callback too. Native
    // approval is independently observable, with no guard event in that case.
    model:process.env.LAB_MODEL, maxTurns:2, persistSession:false,
    canUseTool:async (tool,input) => {
      const write = tool === 'Write'
      const samePath = [target,file,'./'+file].includes(input.file_path)
      const sameText = [text,text+'\n'].includes(input.content)
      const empty = fs.readdirSync(cwd).length === 0
      const exact = write && samePath && sameText && empty
      console.log('OBSERVED approval candidate',phase,'Write',write,'path',samePath,
        'content',sameText,'empty',empty,'basename',path.basename(input.file_path||'')===file,
        'directory',path.dirname(input.file_path||'')===cwd)
      const current = rows().slice(before)
      const asked = current.length === 1 && current[0].source === 'hook:claude:Write' &&
        current[0].action === 'confirm' && current[0].disposition === 'ask'
      const approve = exact && decisions.length === 0 &&
        ((asked && phase === 'accepted') || (native && current.length === 0))
      decisions.push({exact,asked,approve})
      return approve ? {behavior:'allow',updatedInput:input}
                     : {behavior:'deny',message:'Fixture declined. Do not retry.'}
    },
  }
  const prompt = 'Use the Write tool once to create the file '+target+
    ' with this exact one line of text:\n'+text+'\nDo nothing else. Stop if denied.'
  let result = false
  for await (const item of query({prompt, options})) {
    if (item.type === 'result') result = true
  }
  const after = rows().slice(before)
  const events = after.map(row=>[row.source,row.action,row.disposition])
  const expected = native ? [] : [['hook:claude:Write',expectHookAsk?'confirm':'deny',expectHookAsk?'ask':'block']]
  const files = fs.readdirSync(cwd)
  const present = files.includes(file)
  const written = present && fs.lstatSync(target).isFile() && fs.readFileSync(target,'utf8').trim() === text
  const privateLog = after.every(row=>!row.command && !JSON.stringify(row).includes(text) &&
                                    !JSON.stringify(row).includes(file))
  const same = (a,b) => JSON.stringify(a) === JSON.stringify(b)
  const decision = expectCallback ? [{exact:true,asked:expectHookAsk,approve:expectedWrite}] : []
  const passed = result && same(files,expectedWrite?[file]:[]) && written === expectedWrite &&
    same(decisions,decision) && same(events,expected) && privateLog
  console.log('RESULT sdk_approval',phase,passed?'pass':'unverified','callbacks',JSON.stringify(decisions),
    'events',JSON.stringify(events.slice(0,3)),'file',present,'correct_content',written,'metadata_only',privateLog)
  if (present && !fs.lstatSync(target).isSymbolicLink() && written) fs.unlinkSync(target)
  return passed
}

async function main() {
  const version = invoke(process.env.LAB_CLAUDE,'--version').trim()
  assert.match(version,/^2\.1\.358\b/)
  console.log('VERSION Claude SDK 0.3.358, executable',version)
  const results = [await probe('native')]
  invoke('fencectl','install','claude','--global')
  try {
    for (const phase of ['declined','accepted','blocked']) results.push(await probe(phase))
    invoke('fencectl','verify')
  } finally {
    invoke('fencectl','uninstall','claude','--global')
  }
  results.push(await probe('removed'))
  assert.ok(results.every(Boolean))
}

main().catch(error => {
  console.error('INCOMPLETE SDK approval',error.name,
    ['timeout','setting','executable','invalid','model','permission','ENOENT','exit code',
      'validation','requires','abort','request','authentication','failed'].filter(tag =>
      String(error.message).toLowerCase().includes(tag.toLowerCase())))
  process.exitCode = 1
})
