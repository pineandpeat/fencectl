// This test runs in the real editor extension host, on a new disposable project.
// Use the editor's Git API for staging and committing and independent Git reads
// for the assertions. No editor settings, sign-ins or model access are needed.
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const { setTimeout: wait } = require('node:timers/promises')
const vscode = require('vscode')

exports.activate = () => {}
exports.run = async () => {
  const expected = fs.realpathSync(process.env.LAB_EDITOR_ROOT)
  const root = fs.realpathSync(vscode.workspace.workspaceFolders[0].uri.fsPath)
  assert.equal(process.env.GITHUB_ACTIONS, 'true')
  assert.equal(root, expected)
  assert.ok(root.startsWith(fs.realpathSync(process.env.RUNNER_TEMP) + path.sep))
  const record = message => fs.appendFileSync(process.env.LAB_TRACE, 'RESULT ' + message + '\n')
  record('editor ' + vscode.env.appName + ' ' + vscode.version + ' trusted=' + vscode.workspace.isTrusted)
  const extension = vscode.extensions.getExtension('vscode.git')
  assert.ok(extension)
  const git = (await extension.activate()).getAPI(1)
  const repo = await git.openRepository(vscode.Uri.file(root))
  assert.ok(repo)
  const invoke = (name, ...args) => execFileSync(name, args, {cwd: root, encoding: 'utf8'}).trim()
  const head = () => invoke('git', 'rev-parse', 'HEAD')
  const doc = path.join(root, 'AGENTS.md')
  const lock = path.join(root, '.fencectl.config.lock')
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
  invoke('fencectl', 'install', 'git-hook')
  const base = head()
  await edit('Changed project instructions.\n')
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
  record('editor commit rejected for lock drift, HEAD unchanged')
  invoke('fencectl','lock')
  await repo.add([lock])
  await repo.commit('Reviewed update')
  const accepted = head()
  assert.notEqual(accepted, base)
  record('editor commit with reviewed lock passed')
  invoke('fencectl', 'uninstall', 'git-hook')
  assert.ok(!fs.existsSync(path.join(root, '.git/hooks/pre-commit')))
  await edit('After removal.\n')
  await repo.commit('After removal')
  assert.notEqual(head(), accepted)
  record('editor commit after uninstall passed')
  await wait(100)
}
