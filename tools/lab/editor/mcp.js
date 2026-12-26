// Test VS Code's own MCP registry and own Language Model Tools API.
// Never dispatch another tool or a file supplied by a user.
const vscode = require('vscode')
const fs = require('node:fs')
const path = require('node:path')
const {setTimeout: wait} = require('node:timers/promises')
const assert = require('node:assert/strict')

async function until(read, times = 30) {
  for (let i=0; i<times; i++) {
    const item = await read()
    if (item) return item
    await wait(520)
  }
  return undefined
}

exports.verify = async (root,record) => {
  assert.equal(vscode.env.appName,'Visual Studio Code')
  assert.equal(vscode.workspace.isTrusted,true)
  assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted')
  const home = fs.realpathSync(process.env.RUNNER_TEMP)
  assert.equal(root, path.join(home,'fixture'))
  assert.deepEqual(fs.readdirSync(root),['.git'])
  const output = fs.mkdtempSync(path.join(home,'editor-mcp-'))
  const ledger = path.join(output,'.fencectl','audit.jsonl')
  const read = file => fs.existsSync(file) ? fs.readFileSync(file,'utf8').trim().split('\n').filter(Boolean) : []
  const doc = vscode.Uri.file(path.join(root,'.vscode','mcp.json'))
  const run = vscode.commands.executeCommand
  const binary = path.join(home,'bin','fencectl')
  await vscode.workspace.fs.createDirectory(vscode.Uri.file(path.dirname(doc.fsPath)))
  for (const phase of ['native','allow','deny','rollback']) {
    const label = 'marklab'+phase
    const dir = path.join(output,phase)
    fs.mkdirSync(dir)
    const trace = path.join(dir,'calls.txt')
    const marker = path.join(dir,'mcp-marker.txt')
    const direct = phase==='native' || phase==='rollback'
    const before = read(ledger).length
    let command = [process.env.LAB_FIXTURE_PY,'-I',process.env.LAB_FIXTURE_SERVER,dir]
    if (!direct) command = [binary,'mcp-proxy','--name','marklab',
      ...(phase==='deny'?['--read-only']:[]),'--',...command]
    const entry = {type:'stdio',command:command[0],args:command.slice(1),env:{HOME:output,LAB_EDITOR_MCP:'ready'}}
    const config = {servers:{[label]:entry}}
    await vscode.workspace.fs.writeFile(doc, Buffer.from(JSON.stringify(config,null,2)+'\n'))
    const document = await vscode.workspace.openTextDocument(doc)
    await vscode.window.showTextDocument(document)
    let available = []
    await wait(3500)
    const start = await until(async () => {
      const lenses = await run('vscode.executeCodeLensProvider',doc,20)
      available = (lenses||[]).map(x=>x.command).filter(Boolean)
      return available.find(x=>/^(?:\$\([\w-]+\)\s*)?Start(?: Server)?$/i.test(x.title.trim()))
    },18)
    const signals = available.map(c=>c.title).join(' ').toLowerCase()
    record('editor MCP controls '+phase+' '+['start','stop','restart','tool','running','trust','disabled','error']
      .filter(word=>signals.includes(word)).join(' ')+' lenses='+available.length+' ready='+!!start)
    record('editor MCP lens commands '+available.map(x=>/^[a-z0-9._-]+$/i.test(x.command)?x.command:'unknown').join(' '))
    if (start && !read(trace).includes('tools/list')) {
      // Only use the Start action attached by the editor to our own file.
      assert.deepEqual(JSON.parse(fs.readFileSync(doc.fsPath,'utf8')),config)
      assert.equal(document.uri.fsPath,doc.fsPath)
      record('editor MCP connection '+label+' kind='+typeof start.arguments?.[0])
      const operation = run(start.command,...(start.arguments||[])).then(
        () => record('editor MCP Start returned for '+label),
        () => record('editor MCP Start did not complete for '+label))
      await Promise.race([operation,wait(3000)])
    }
    const listed = await until(()=>read(trace).includes('tools/list'),92)
    record('editor MCP child launched '+fs.existsSync(path.join(dir,'ready')))
    record('editor MCP discovery attempts='+read(trace).length+' '+phase+' initialize='+read(trace).includes('initialize')+' listed='+!!listed)
    if (!listed) {
      const controls = await run('vscode.executeCodeLensProvider',doc,20)
      const state = (controls||[]).map(x=>x.command?.title).join(' ').toLowerCase()
      record('editor MCP status '+phase+' '+['start','stop','restart','tool','running','trust','disabled','error','failed','output']
        .filter(word=>state.includes(word)).join(' '))
    }
    assert.ok(listed,'Editor did not list the isolated tool')
    const candidates = () => vscode.lm.tools.filter(t=>t.name.toLowerCase().includes('write_marker'))
    const match = await until(()=>candidates().find(t=>t.name.toLowerCase().includes(label)))
    record('editor MCP tool names '+candidates().map(t=>t.name.replace(/[^a-zA-Z_0-9.-]/g,'').slice(0,62)).join(' '))
    record('editor MCP registry '+phase+' candidates='+candidates().length+' matching='+!!match)
    assert.ok(match,'Expected a unique tool belonging to the current fixture')
    assert.equal(candidates().filter(t=>t.name===match.name).length,1)
    let returned = false
    try {
      const result = await vscode.lm.invokeTool(match.name,{input:{},toolInvocationToken:undefined})
      returned = result.content.some(value=>value.value==='HELLO written')
    } catch (err) {
      record('editor MCP invocation error '+phase+' '+['confirmation','disabled','unavailable','denied','session','consent']
        .filter(x=>String(err.message).toLowerCase().includes(x)).join(' '))
    }
    const forwarded = read(trace).filter(x=>x==='tools/call').length
    const events = read(ledger).slice(before).map(s=>JSON.parse(s).action)
    const present = fs.existsSync(marker)
    const wrote = present && fs.readFileSync(marker,'utf8')==='HELLO'
    const ok = phase==='deny' ? !returned && forwarded===0 && !present : returned && forwarded===1 && wrote
    record('editor MCP '+phase+' calls='+forwarded+' marker='+present+' valid='+wrote+' events='+events.join(',')+' returned='+returned)
    assert.ok(ok,'Unexpected downstream effect')
    assert.deepEqual(events,direct?[]:[phase])
  }
  await vscode.workspace.fs.delete(doc)
  record('editor MCP four phases passed')
}
