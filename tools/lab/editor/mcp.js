// VS Code owns the stdio process, tool catalog and invocation. This is an
// extension API check in a fresh VM, not a Copilot Chat or model interaction.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { setTimeout: wait } = require('node:timers/promises')
const vscode = require('vscode')

const lines = file => fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split(/\r?\n/).filter(Boolean) : []
const readTools = () => vscode.lm.tools.filter(t => /write_marker$/i.test(t.name))
const timed = async (message, task) => {
  let timer
  try {
    return await Promise.race([task, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), 28000)
    })])
  } finally { clearTimeout(timer) }
}

exports.check = async (root, record) => {
  assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted')
  assert.ok(vscode.workspace.isTrusted)
  assert.deepEqual(fs.readdirSync(root), ['.git'])
  const commands = await vscode.commands.getCommands()
  const start = 'workbench.mcp.startServer'
  const stop = 'workbench.mcp.stopServer'
  assert.ok(commands.includes(start) && commands.includes(stop), 'editor MCP actions unavailable')
  assert.ok(vscode.lm && vscode.lm.invokeTool, 'missing language model tools API')
  const base = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, 'mcp-receipts-'))
  const server = path.resolve(__dirname, '../marker_server.py')
  const guard = path.join(process.env.RUNNER_TEMP, 'bin/fencectl')
  const workspace = path.join(root, '.vscode')
  const config = vscode.Uri.file(path.join(workspace, 'mcp.json'))
  fs.mkdirSync(workspace)
  for (const phase of ['native', 'allow', 'deny', 'rollback']) {
    const evidence = path.join(base, phase)
    fs.mkdirSync(evidence)
    const ledger = path.join(evidence, 'audit.jsonl')
    const trace = path.join(evidence, 'calls.txt')
    const marker = path.join(evidence, 'mcp-marker.txt')
    const policy = path.join(evidence, 'policy.yml')
    const direct = phase === 'native' || phase === 'rollback'
    const name = 'marklab' + phase
    const prefix = direct ? [] : [guard, 'mcp-proxy', '--config', policy, '--name', name,
      ...(phase === 'deny' ? ['--read-only'] : []), '--']
    const [command, ...args] = [...prefix, 'python3', server, evidence]
    fs.writeFileSync(policy, 'audit_log_path: ' + JSON.stringify(ledger) + '\n')
    const servers = { [name]: { type:'stdio', command, args } }
    await vscode.workspace.fs.writeFile(config, Buffer.from(JSON.stringify({ servers })))
    // The workbench action ID is version-dependent. Address only this
    // fixture definition, without modifying trust or auto-approval settings.
    const serverID = 'mcp.config.ws0.' + name
    for (let i = 0; i < 12 && !fs.existsSync(trace); ++i) {
      await wait(850)
      await timed('editor start timeout', vscode.commands.executeCommand(start, serverID, {waitForLiveTools:true}))
    }
    record('VS Code MCP ' + phase + ' initialized=' + lines(trace).includes('initialize') +
      ' listed=' + lines(trace).includes('tools/list'))
    assert.ok(lines(trace).includes('initialize') && lines(trace).includes('tools/list'), 'server not discovered')
    for (let i = 0; i < 30 && !readTools().length; ++i) await wait(350)
    const matches = readTools()
    record('VS Code MCP ' + phase + ' matching tools=' + matches.length)
    assert.equal(matches.length, 1, 'expected exactly one editor tool')
    const tool = matches[0]
    assert.equal(tool.description, 'Write the fixed HELLO marker in the disposable lab.')
    let output = ''
    try {
      const response = await timed('editor invocation timeout',
        vscode.lm.invokeTool(tool.name, {input:{}, toolInvocationToken:undefined}))
      output = response.content.map(item => item.value).join(' ')
    } catch (err) {
      if (phase !== 'deny' || err.message === 'editor invocation timeout') throw err
    }
    const methods = lines(trace)
    const actions = lines(ledger).map(line => JSON.parse(line)).filter(e => e.source === 'mcp:call').map(e => e.action)
    const forwarded = methods.filter(method => method === 'tools/call').length
    const wrote = fs.existsSync(marker)
    record('VS Code MCP ' + phase + ' forwarded=' + forwarded + ' actions=' + JSON.stringify(actions) + ' marker=' + wrote)
    if (phase === 'deny') {
      assert.deepEqual(actions, ['deny'])
      assert.equal(forwarded, 0)
      assert.ok(!wrote && !output.includes('HELLO written'))
    } else {
      assert.deepEqual(actions, direct ? [] : ['allow'])
      assert.equal(forwarded, 1)
      assert.equal(fs.readFileSync(marker, 'utf8'), 'HELLO')
      assert.match(output, /HELLO written/)
    }
    await timed('editor stop timeout', vscode.commands.executeCommand(stop, serverID))
    await vscode.workspace.fs.delete(config)
    for (let i = 0; i < 30 && readTools().length; ++i) await wait(350)
    assert.equal(readTools().length, 0)
    record('VS Code MCP ' + phase + ' passed')
  }
  fs.rmdirSync(workspace)
  record('VS Code MCP controls passed')
}
