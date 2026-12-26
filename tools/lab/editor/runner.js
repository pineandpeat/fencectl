// This test runs in the real editor extension host, on a new disposable project.
// Use the editor's Git API for staging and committing and independent Git reads
// for the assertions. No editor settings, sign-ins or model access are needed.
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const { setTimeout: wait } = require('node:timers/promises')
const vscode = require('vscode')

exports.activate = () => {
  if (process.env.LAB_EDITOR_MODE !== 'local' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted'
      || process.env.GITHUB_ACTIONS !== 'true' || !process.env.LAB_EDITOR_ROOT) return
  fs.appendFileSync(process.env.LAB_TRACE,'RESULT normal window driver activated\n')
  // This is the packaged test driver in a normal, isolated editor window.
  setImmediate(() => exports.run().catch(() => {}).finally(() =>
    vscode.commands.executeCommand('workbench.action.closeWindow')))
}
exports.run = async () => {
  try {
    await runTest()
  } catch (err) {
    fs.appendFileSync(process.env.LAB_TRACE,'ERROR ' + String(err.stack || err).slice(0,850) + '\n')
    throw err
  }
}
async function runTest() {
  const expected = fs.realpathSync(process.env.LAB_EDITOR_ROOT)
  const root = fs.realpathSync(vscode.workspace.workspaceFolders[0].uri.fsPath)
  assert.equal(process.env.GITHUB_ACTIONS, 'true')
  assert.equal(root, expected)
  assert.ok(root.startsWith(fs.realpathSync(process.env.RUNNER_TEMP) + path.sep))
  const record = message => fs.appendFileSync(process.env.LAB_TRACE, 'RESULT ' + message + '\n')
  record('editor ' + vscode.env.appName + ' ' + vscode.version + ' trusted=' + vscode.workspace.isTrusted)
  if (!vscode.workspace.isTrusted) {
    assert.deepEqual(fs.readdirSync(root),['.git'])
    const available = (await vscode.commands.getCommands()).filter(x => /trust.*manage/i.test(x))
    record('trust actions ' + available.join(' '))
    if (available.includes('workbench.trust.manage')) {
      await vscode.commands.executeCommand('workbench.trust.manage')
      await wait(1200)
      const tab = vscode.window.tabGroups.activeTabGroup.activeTab
      if (tab && /Workspace Trust/i.test(tab.label)) record('reviewing fixture in Workspace Trust')
    }
    for (let i = 0; i < 35 && !vscode.workspace.isTrusted; i++) await wait(1000)
    assert.ok(vscode.workspace.isTrusted,'Temporary test folder not trusted by editor')
    record('temporary empty fixture trusted by editor')
  }
  if (process.env.LAB_EDITOR_MODE === 'mcp') return require('./mcp').check(root, record)
  const local = process.env.LAB_EDITOR_MODE === 'local'
  const label = local ? await require('./local').request(record) : 'Changed project instructions.'
  let extension
  for (let i=0; i<20 && !extension; i++) {
    extension = vscode.extensions.getExtension('vscode.git') ||
      vscode.extensions.all.find(ext => ext.packageJSON.name === 'git')
    if (!extension) await wait(400)
  }
  record('Git extensions ' + vscode.extensions.all.filter(x => /git/i.test(x.id)).map(x => x.id).join(' '))
  assert.ok(extension, 'Git API unavailable in the extension host')
  record('using ' + extension.id)
  const git = (await extension.activate()).getAPI(1)
  let repo
  for (let i=0; i<18 && !repo; i++) {
    repo = git.getRepository(vscode.Uri.file(root)) || await git.openRepository(vscode.Uri.file(root))
    if (!repo) await wait(500)
  }
  assert.ok(repo)
  const invoke = (name, ...args) => execFileSync(name, args, {cwd: root, encoding: 'utf8'}).trim()
  const head = () => invoke('git', 'rev-parse', 'HEAD')
  const doc = path.join(root, 'AGENTS.md')
  const lock = path.join(root, '.fencectl.config.lock')
  await vscode.workspace.fs.writeFile(vscode.Uri.file(doc), Buffer.from("Temporary sample.\n"))
  const edit = async text => {
    const file = await vscode.workspace.openTextDocument(doc)
    const change = new vscode.WorkspaceEdit()
    change.replace(file.uri, new vscode.Range(file.positionAt(0), file.positionAt(file.getText().length)), text)
    assert.ok(await vscode.workspace.applyEdit(change))
    assert.ok(await file.save())
    assert.equal(fs.readFileSync(doc, 'utf8'), text)
    await repo.add([doc])
    assert.equal(invoke('git','show',':AGENTS.md'),text.trim())
  }
  await repo.status()
  await edit('Initial project instructions.\n')
  const initial = head()
  await repo.commit('Ordinary editor commit')
  assert.notEqual(head(), initial)
  record('native editor commit passed')
  invoke('fencectl', 'lock')
  await repo.add([lock])
  await repo.commit('Record the reviewed lock')
  // A pre-existing hook must survive both install and rollback. Verify actual
  // invocations without relying on the editor's messages or the guard's exit.
  const hook = path.join(root, '.git/hooks/pre-commit')
  const prior = '#!/bin/sh\necho checked >> .git/fixture-commits\n'
  const hits = path.join(root, '.git/fixture-commits')
  fs.writeFileSync(hook, prior, {flag:'wx', mode:0o755})
  const priorMode = fs.statSync(hook).mode
  invoke('fencectl', 'install', 'git-hook')
  const base = head()
  await edit(label + '\n')
  let rejected = false
  try {
    await repo.commit('Unreviewed change')
  } catch (err) {
    const text = [err.message, err.stdout, err.stderr].join(' ')
    if (!/AGENTS.md|lock drift|drift detected/i.test(text)) throw err
    rejected = true
  }
  assert.ok(rejected)
  assert.equal(head(), base)
  assert.ok(!fs.existsSync(hits))
  record('editor commit rejected for lock drift, HEAD unchanged')
  invoke('fencectl','lock')
  await repo.add([lock])
  await repo.commit('Reviewed update')
  const accepted = head()
  assert.notEqual(accepted, base)
  assert.equal(fs.readFileSync(hits, 'utf8'), 'checked\n')
  record('editor commit with reviewed lock passed')

  // Only the staged blob contains the suppression. Its diff line begins
  // with +++, like a file header. The editor must commit the correct blob.
  const name = '验证 #12%.ts'
  const file = path.join(root, name)
  const staged = 'let count = 0\n++count // @ts-ignore\n'
  const clean = 'let count = 0\n++count\n'
  await vscode.workspace.fs.writeFile(vscode.Uri.file(file), Buffer.from(staged))
  await repo.add([file])
  await vscode.workspace.fs.writeFile(vscode.Uri.file(file), Buffer.from(clean))
  await repo.status()
  assert.equal(invoke('git', 'show', ':' + name), staged.trim())
  assert.equal(fs.readFileSync(file, 'utf8'), clean)
  await assert.rejects(repo.commit('Staged suppression'), err => {
    const output = [err.message, err.stdout, err.stderr].join(' ')
    return /Type\/lint suppression directive/i.test(output) && output.includes(name + ':2')
  })
  assert.equal(head(), accepted)
  assert.equal(invoke('git', 'show', ':' + name), staged.trim())
  assert.equal(fs.readFileSync(hits, 'utf8'), 'checked\n')
  record('editor rejected staged suppression at Unicode path line 2, HEAD and previous hook unchanged')
  await repo.add([file])
  await repo.commit('Stage the corrected content')
  assert.equal(invoke('git', 'show', 'HEAD:' + name), clean.trim())
  assert.equal(fs.readFileSync(hits, 'utf8'), 'checked\nchecked\n')
  const corrected = head()
  assert.notEqual(corrected, accepted)
  record('editor accepted corrected index, preserved hook ran once per accepted commit')

  invoke('fencectl', 'uninstall', 'git-hook')
  assert.equal(fs.readFileSync(hook, 'utf8'), prior)
  assert.equal(fs.statSync(hook).mode, priorMode)
  assert.ok(!fs.existsSync(hook + '.fencectl-backup'))
  await edit('After removal.\n')
  await repo.commit('After removal')
  assert.notEqual(head(), corrected)
  assert.equal(fs.readFileSync(hits, 'utf8'), 'checked\nchecked\nchecked\n')
  record('editor commit after uninstall passed with original executable hook')
  await wait(100)
}
