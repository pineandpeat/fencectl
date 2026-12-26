// Installations only. No account, hosted inference, analytics or user settings.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import {createInterface} from 'node:readline'
import {query} from '@anthropic-ai/claude-agent-sdk'

assert.equal(process.env.GITHUB_ACTIONS, 'true')
assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted')
const root = fs.realpathSync(process.env.RUNNER_TEMP)
const bin = path.join(root, 'catalog/node_modules/.bin')
const home = fs.mkdtempSync(path.join(root, 'catalog-home-'))
const cwd = fs.mkdtempSync(path.join(root, 'empty-project-'))
const env = {
  HOME: home, PATH: bin + ':' + process.env.PATH, USER: 'lab', LANG: 'C.UTF-8',
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1', DISABLE_AUTOUPDATER: '1',
  ANTHROPIC_BASE_URL: 'http://127.0.0.1:1', ANTHROPIC_AUTH_TOKEN: 'offline',
  DO_NOT_TRACK: '1', DISABLE_TELEMETRY: '1', CI: 'true', GIT_TERMINAL_PROMPT: '0'
}
const run = (command,...args) => execFileSync(command,args,{
  env, cwd, encoding:'utf8',timeout:100000,stdio:['ignore','pipe','pipe']
})
const read = file => fs.readFileSync(file, 'utf8')
const skill = 'fencectl-security'
const source = 'pineandpeat/fencectl'
const file = 'skills/' + skill + '/SKILL.md'
const manifest = 'plugins/fencectl-guard/.claude-plugin/plugin.json'
const version = JSON.parse(read(manifest)).version
const marketplace = 'fencectl-marketplace'
const id = 'fencectl-guard@' + marketplace
const plugin = (...args) => run('claude','plugin',...args)
for (const client of ['claude','codex','gemini','skills']) {
  console.log('VERSION',client,run(client,'--version').trim().slice(0,100))
}

plugin('marketplace','add',source)
plugin('install',id,'--scope','user')
const installed = JSON.parse(plugin('list','--json')).find(p => p.id === id)
assert.ok(installed?.enabled)
assert.equal(installed.version,version)
const hook = 'hooks/hooks.json'
assert.deepEqual(JSON.parse(read(path.join(installed.installPath, hook))),
                 JSON.parse(read('plugins/fencectl-guard/' + hook)))
console.log('RESULT public plugin',id,version,'enabled with matching hooks')
plugin('uninstall',id,'--scope','user')
plugin('marketplace','remove',marketplace)
assert.ok(!plugin('list','--json').includes(id))
console.log('RESULT public plugin removed')

run('skills','add',source,'--skill',skill,'-a','claude-code','codex','gemini-cli','-g','-y')
const sourceText = read(file)
for (const dir of ['.agents','.claude']) {
  assert.equal(read(path.join(home,dir,file)),sourceText)
}
console.log('RESULT installed skill matches public source')
const gemini = run('gemini','skills','list','--all')
assert.ok(gemini.includes(skill))
console.log('RESULT Gemini CLI discovered the skill')

// Use the actual server notification protocol and wait for a specific response.
const codex = spawn('codex',['app-server'],{cwd,env,stdio:['pipe','pipe','inherit']})
const lines = createInterface({input:codex.stdout})
const send = msg => codex.stdin.write(JSON.stringify(msg)+'\n')
try {
  let detected = false
  send({method:'initialize',id:1,params:{clientInfo:{name:'catalog',version:'1.0.0'}}})
  for await (const line of lines) {
    const msg = JSON.parse(line)
    if (msg.id === 1) {
      assert.ok(msg.result)
      send({method:'initialized'})
      send({method:'skills/list',id:2,params:{cwds:[cwd],forceReload:true}})
    }
    if (msg.id === 2) {
      const row = msg.result.data.flatMap(item => item.skills).find(item => item.name === skill)
      assert.ok(row?.enabled && row.description && row.description.length < 1024)
      detected = true
      break
    }
  }
  assert.ok(detected)
  console.log('RESULT Codex CLI discovered the enabled skill and description')
} finally {
  lines.close()
  codex.stdin.end()
  codex.kill()
}

// The control channel lists commands during initialization without a model call.
async function* idle() { await new Promise(() => {}) }
const client = query({prompt:idle(),options:{
  cwd,env,pathToClaudeCodeExecutable:path.join(bin,'claude'),
  settingSources:['user'],persistSession:false,tools:[],maxTurns:1
}})
try {
  assert.ok((await client.supportedCommands()).some(row => row.name === skill))
  console.log('RESULT Claude Code discovered the skill')
} finally {
  client.close()
}
