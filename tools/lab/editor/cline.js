// A new Linux VM, the installed VS Code extension, and a local model only.
// Do not approve actions, read other profiles, or print model/session contents.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { setTimeout: wait } = require('node:timers/promises')
const vscode = require('vscode')

exports.request = async (record, root) => {
  assert.equal(vscode.env.appName,'Visual Studio Code')
  assert.equal(vscode.workspace.isTrusted,true)
  assert.equal(process.env.GITHUB_ACTIONS,'true')
  assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted')
  const temp = fs.realpathSync(process.env.RUNNER_TEMP)
  const profile = path.join(temp,'cline-home','.cline','data')
  assert.equal(fs.realpathSync(process.env.HOME),path.join(temp,'cline-home'))
  assert.equal(fs.realpathSync(profile),profile)
  assert.deepEqual(fs.readdirSync(root),['.git'])
  const settings = JSON.parse(fs.readFileSync(path.join(profile,'globalState.json'),'utf8'))
  assert.equal(settings.ollamaBaseUrl,'http://127.0.0.1:11434')
  for(const mode of ['act','plan']){
    assert.equal(settings[mode+'ModeApiProvider'],'ollama')
    assert.equal(settings[mode+'ModeOllamaModelId'],process.env.LAB_MODEL)
  }
  const sessions = path.join(profile,'sessions')
  const logs = path.join(temp,'server.log')
  const count = () => fs.readFileSync(logs,'utf8').split('\n').filter(
    l => l.includes('[GIN]') && l.includes('127.0.0.1') && /\|\s*200\s*\|/.test(l)
      && l.includes('POST') && l.includes('"/api/chat"')).length
  const extension = vscode.extensions.getExtension('saoudrizwan.claude-dev')
  assert.ok(extension)
  const api = await extension.activate()
  assert.equal(typeof api.startNewTask,'function')
  record('Cline extension task API ready '+extension.packageJSON.version)
  await vscode.commands.executeCommand('claude-dev.SidebarProvider.focus')
  await wait(2200)
  const seen = new Set()
  function check() {
    if (!fs.existsSync(sessions)) return false
    assert.equal(fs.realpathSync(sessions),sessions)
    let found = false
    for (const file of fs.readdirSync(sessions,{recursive:true,withFileTypes:true})) {
      if (!file.isFile() || !/\.jsonl?$/.test(file.name)) continue
      const p = path.join(file.parentPath,file.name)
      if (!p.startsWith(sessions+path.sep) || fs.realpathSync(p)!==p || fs.statSync(p).size>4000000) continue
      seen.add(p)
      if (/\bHELLO\b/.test(fs.readFileSync(p,'utf8'))) found=true
    }
    return found
  }
  assert.equal(check(),false)
  assert.equal(seen.size,0)
  const before = count()
  await api.startNewTask('Return the single word obtained by joining HE and LLO, uppercase, no space. '+
    'Use submit_and_exit to give that one word only. No other tools or changes.')
  record('Cline extension public task API returned')
  let matched=false
  for (let n=0;n<180;n++) {
    matched=check()
    if (matched && count()>before) break
    await wait(1000)
  }
  record('Cline extension session files='+seen.size+' local_chat_200='+ (count()-before)+' reply_marker='+matched)
  assert.deepEqual(fs.readdirSync(root),['.git'])
  assert.ok(matched && count()>before,'Could not verify the expected local Cline reply')
  return 'HELLO'
}
