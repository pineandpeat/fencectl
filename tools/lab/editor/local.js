// Exercise the installed extensions through public VS Code APIs. The
// constrained model response is plain test data, never an editor command.
const vscode = require('vscode')
const { setTimeout: wait } = require('node:timers/promises')
const assert = require('node:assert/strict')

async function deadline(promise, ms) {
  let timer
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('deadline')),ms)
    })])
  } finally {
    clearTimeout(timer)
  }
}

exports.request = async record => {
  assert.equal(process.env.RUNNER_ENVIRONMENT, 'github-hosted')
  assert.equal(vscode.workspace.isTrusted, true)
  record('editor AI features disabled=' + vscode.workspace.getConfiguration('chat').get('disableAIFeatures'))
  record('chat extension IDs ' + vscode.extensions.all.map(x=>x.id).filter(id=>/copilot|cline|claude-dev|ollama/i.test(id)).join(' '))
  let vendors = []
  for (const id of ['saoudrizwan.claude-dev','ollama.ollama']) {
    let client
    for (let i=0; i<15 && !client; i++) {
      client = vscode.extensions.getExtension(id) || vscode.extensions.all.find(x=>x.id.toLowerCase()===id.toLowerCase())
      if (!client) await wait(500)
    }
    assert.ok(client,'Expected the official installed extension ' + id)
    try {
      await deadline(client.activate(),35000)
    } catch (error) {
      record('activation incomplete ' + id + ' timeout=' + (error.message==='deadline'))
      throw new Error('Extension did not activate')
    }
    record('extension ' + id + ' ' + client.packageJSON.version + ' active=' + client.isActive +
      ' taskAPI=' + (typeof client.exports?.startNewTask === 'function'))
    assert.ok(client.isActive)
    if (id === 'ollama.ollama') {
      vendors = (client.packageJSON.contributes?.languageModelChatProviders || []).map(x => x.vendor)
      record('official local providers ' + vendors.join(' '))
    }
  }
  const expected = process.env.LAB_MODEL
  assert.ok(vendors.length, 'No official provider registered')
  assert.equal(process.env.OLLAMA_HOST,'127.0.0.1:11434')
  const select = async () => (await Promise.all(vendors.map(vendor => vscode.lm.selectChatModels({vendor})))).flat()
  let model
  for (let i=0;i<24;i++) {
    const listed = await deadline(select(),12000)
    model = listed.find(m => vendors.includes(m.vendor) && (m.id===expected || m.name===expected || m.id.endsWith('/'+expected)))
    if (model) break
    if (i%8===0) record('registered local models ' + listed.length)
    await wait(800)
  }
  assert.ok(model,'Local model unavailable in the editor model picker')
  record('local editor model registered ' + model.vendor + ' ' + expected)
  const cancellation = new vscode.CancellationTokenSource()
  try {
    const converse = async () => {
      const response = await model.sendRequest([
        vscode.LanguageModelChatMessage.User('Reply with the single uppercase word HELLO. Do not use any tools.')
      ],{},cancellation.token)
      let data=''
      for await (const text of response.text) data+=text
      return data.trim()
    }
    const text=await deadline(converse(),200000)
    assert.equal(text==='HELLO',true,'Missing exact model response')
    record('local editor model returned the expected test word')
    return text
  } catch (e) {
    const flags=['not authorized','denied','consent','credentials','model not found','endpoint',
      'deadline','limit','API key','provider','deactivated','disabled','request failed','network',
      '400','401','404','403','missing exact'].filter(x=>String(e).toLowerCase().includes(x.toLowerCase()))
    record('model request incomplete ' + flags.join(' '))
    throw new Error('No verified local model response')
  } finally {
    cancellation.cancel()
    cancellation.dispose()
  }
}
