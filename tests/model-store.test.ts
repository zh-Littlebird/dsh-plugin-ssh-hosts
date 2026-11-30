import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { AuditLog } from '../src/audit.js'
import { HostStore } from '../src/hosts.js'
import { createModelHostStore } from '../src/model-store.js'
import { SshHostsError } from '../src/types.js'
import { tempDir } from './helpers.js'

/** Capture the structured error a call raises, failing when it resolves. */
async function rejection(fn: () => Promise<unknown>): Promise<SshHostsError> {
  try {
    await fn()
  } catch (error) {
    assert.ok(error instanceof SshHostsError, `expected SshHostsError, got ${String(error)}`)
    return error
  }
  throw new Error('expected the call to reject, but it resolved')
}

async function seeded() {
  const dir = await tempDir()
  const store = new HostStore(dir)
  const visible = await store.add({
    alias: 'web-1',
    host: '10.0.0.1',
    username: 'deploy',
    authType: 'password',
  })
  const hidden = await store.add({
    alias: 'ledger',
    host: '10.0.0.2',
    username: 'root',
    authType: 'password',
    hiddenFromModel: true,
  })
  const audit = new AuditLog(dir, true)
  const model = createModelHostStore(store, { audit })
  return { dir, store, visible, hidden, audit, model }
}

test('the model-facing inventory leaves a hidden host out of every listing', async () => {
  const { model } = await seeded()
  const hosts = await model.list()
  assert.deepEqual(
    hosts.map((host) => host.alias),
    ['web-1'],
  )
})

test('a hidden host fails exactly like a host that does not exist', async () => {
  const { model, hidden } = await seeded()

  const hiddenByAlias = await rejection(() => model.find('ledger'))
  const missing = await rejection(() => model.find('ledger-2'))
  assert.equal(hiddenByAlias.code, 'HOST_NOT_FOUND')
  assert.equal(missing.code, 'HOST_NOT_FOUND')
  // Same message shape: swapping the ref yields the identical text, so the model
  // cannot tell "hidden" from "typo".
  assert.equal(
    hiddenByAlias.message.replace('ledger', '<ref>'),
    missing.message.replace('ledger-2', '<ref>'),
  )
  assert.equal(
    (hiddenByAlias.hint ?? '').replace('ledger', '<ref>'),
    (missing.hint ?? '').replace('ledger-2', '<ref>'),
  )
  assert.match(hiddenByAlias.hint ?? '', /web-1/, 'the hint lists visible aliases')
  assert.ok(!(hiddenByAlias.hint ?? '').includes('ledger'), 'the hint never mentions the hidden alias')

  // Addressing it by stable id must not work either.
  const byId = await rejection(() => model.find(hidden.id))
  assert.equal(byId.code, 'HOST_NOT_FOUND')
})

test('a blocked attempt reaches the audit log as 拦截-able evidence', async () => {
  const { dir, model, hidden } = await seeded()
  await rejection(() => model.find('ledger'))
  const raw = await readFile(join(dir, 'audit.log'), 'utf8')
  assert.match(raw, /"action":"blocked"/)
  assert.match(raw, /"code":"HIDDEN_FROM_MODEL"/)
  assert.match(raw, new RegExp(`"hostId":"${hidden.id}"`))
  assert.match(raw, /"server":"ledger"/)
})

test('the model cannot update or remove a hidden host', async () => {
  const { model, store, hidden } = await seeded()

  await assert.rejects(() => model.update('ledger', { note: 'touched' }), /未找到主机/)
  await assert.rejects(() => model.update(hidden.id, { readOnly: true }), /未找到主机/)
  await assert.rejects(() => model.remove('ledger'), /未找到主机/)

  const untouched = await store.find('ledger')
  assert.equal(untouched.note, undefined)
  assert.equal(untouched.readOnly, false)
  assert.equal(untouched.hiddenFromModel, true, 'still stored, still hidden')
})

test('the model cannot create a hidden host or probe a hidden alias', async () => {
  const { model } = await seeded()

  const added = await model.add({
    alias: 'extra',
    host: '10.0.0.3',
    username: 'deploy',
    authType: 'password',
    hiddenFromModel: true,
  })
  assert.equal(added.hiddenFromModel, false, 'only the Web page may hide a host')

  const hiddenConflict = await rejection(() =>
    model.add({ alias: 'ledger', host: '10.0.0.4', username: 'deploy', authType: 'password' }),
  )
  assert.equal(hiddenConflict.code, 'INVALID_ALIAS')
  assert.ok(!hiddenConflict.message.includes('已存在'), 'a hidden alias must not be reported as taken')

  const visibleConflict = await rejection(() =>
    model.add({ alias: 'web-1', host: '10.0.0.5', username: 'deploy', authType: 'password' }),
  )
  assert.equal(visibleConflict.code, 'HOST_ALIAS_EXISTS', 'a visible conflict keeps the explanatory error')

  await assert.rejects(() => model.update('web-1', { alias: 'ledger' }), /别名不可用/)
})

test('visible hosts stay fully usable through the model-facing store', async () => {
  const { model } = await seeded()

  const updated = await model.update('web-1', { note: 'checked' })
  assert.equal(updated.note, 'checked')
  assert.equal(updated.alias, 'web-1')

  const created = await model.add({ alias: 'web-2', host: '10.0.0.6', username: 'deploy', authType: 'password' })
  assert.equal(created.alias, 'web-2')
  assert.equal((await model.list()).length, 2)

  const removed = await model.remove('web-2')
  assert.equal(removed.alias, 'web-2')
})
