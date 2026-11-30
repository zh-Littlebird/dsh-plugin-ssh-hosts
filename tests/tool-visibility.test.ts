/**
 * Tool-layer proof for “对模型隐藏”.
 *
 * These tests register the real tools through `apply()`, so they cover the
 * wiring in `index.ts` (the model half receives the filtered facade while the
 * Web half keeps the real store), not just the facade in isolation.
 */

import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import type { Context } from '@deepseek-ai/cordis'
import type { ToolDefinition, ToolRunContext } from '@deepseek-ai/dsh-tools'
import { HostStore } from '../src/hosts.js'
import { apply } from '../src/index.js'
import { tempDir } from './helpers.js'

function toolContext(): { ctx: Context; registered: Map<string, ToolDefinition> } {
  const registered = new Map<string, ToolDefinition>()
  const ctx = {
    tools: {
      register(definition: ToolDefinition) {
        registered.set(definition.name, definition)
        return () => registered.delete(definition.name)
      },
    },
    get: () => undefined,
    effect(fn: () => void | (() => void)) {
      const disposer = fn()
      return () => {
        if (typeof disposer === 'function') disposer()
      }
    },
  } as unknown as Context
  return { ctx, registered }
}

function runContext(): ToolRunContext {
  return {
    agent: { id: 'agent-1', session: { id: 'session-1', header: { id: 'session-1', cwd: process.cwd() } } },
    callId: 'call-1',
    signal: new AbortController().signal,
    deferContext() {},
    concludeTurn() {},
  } as unknown as ToolRunContext
}

async function seeded() {
  const dir = await tempDir('dsh-ssh-visibility-')
  const store = new HostStore(dir)
  await store.add({
    alias: 'web-1',
    host: '10.0.0.10',
    username: 'deploy',
    authType: 'password',
    services: [{ name: 'api', directory: '~/app' }],
  })
  await store.add({
    alias: 'ledger',
    host: '10.0.0.11',
    username: 'root',
    authType: 'password',
    hiddenFromModel: true,
    services: [{ name: 'ledgerd', directory: '/srv/ledger' }],
  })
  const { ctx, registered } = toolContext()
  // sessionConsent: allow keeps the approval seam out of the way; the visibility
  // filter is a separate layer that must still apply.
  apply(ctx, { dataDir: dir, sessionConsent: 'allow', audit: true })
  return { dir, store, registered }
}

function tool(registered: Map<string, ToolDefinition>, name: string): ToolDefinition {
  const definition = registered.get(name)
  assert.ok(definition !== undefined, `${name} should be registered`)
  return definition
}

/** Run a tool and return the model-facing error message. */
async function failure(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn()
  } catch (error) {
    assert.ok(error instanceof Error, `expected an Error, got ${String(error)}`)
    return error.message
  }
  throw new Error('expected the call to reject, but it resolved')
}

test('ssh_host_list and ssh_services omit a hidden host', async () => {
  const { registered } = await seeded()

  const listed = (await tool(registered, 'ssh_host_list').execute({}, runContext())) as {
    hosts: Array<Record<string, unknown>>
    count: number
  }
  assert.deepEqual(
    listed.hosts.map((host) => host.alias),
    ['web-1'],
  )
  assert.equal(listed.count, 1, 'count reflects only visible hosts')
  assert.ok(!('hiddenFromModel' in listed.hosts[0]!), 'the model-facing view never carries the flag')

  const services = (await tool(registered, 'ssh_services').execute({}, runContext())) as {
    services: Array<{ server: string; name: string }>
    count: number
  }
  assert.deepEqual(
    services.services.map((entry) => entry.name),
    ['api'],
    'a hidden host contributes no service entries',
  )

  await assert.rejects(async () => tool(registered, 'ssh_services').execute({ server: 'ledger' }, runContext()), /未找到主机/)
})

test('every server-addressed tool treats a hidden host as nonexistent', async () => {
  const { dir, registered } = await seeded()
  const calls: Array<[string, Record<string, unknown>]> = [
    ['ssh_exec', { server: 'ledger', command: 'true' }],
    ['ssh_test', { server: 'ledger' }],
    ['ssh_read_file', { server: 'ledger', path: '/etc/hostname' }],
    ['ssh_write_file', { server: 'ledger', path: '/tmp/x', content: 'x' }],
    ['ssh_upload', { server: 'ledger', localPath: 'placeholder.txt', remotePath: '/tmp/x' }],
    ['ssh_download', { server: 'ledger', remotePath: '/tmp/x', localPath: 'placeholder.txt' }],
    ['ssh_services', { server: 'ledger' }],
    ['ssh_host_update', { server: 'ledger', note: 'touched' }],
    ['ssh_host_remove', { server: 'ledger' }],
  ]
  for (const [name, args] of calls) {
    const message = await failure(async () => tool(registered, name).execute(args, runContext()))
    assert.match(message, /未找到主机/, `${name} must not reach a hidden host`)
    assert.match(message, /\[HOST_NOT_FOUND\]/, `${name} reports the plain not-found code`)
  }

  // The inventory on disk must be intact: nothing ran, nothing changed.
  const reloaded = await new HostStore(dir).load()
  assert.deepEqual(
    reloaded.map((host) => host.alias),
    ['web-1', 'ledger'],
  )
  const ledger = reloaded.find((host) => host.alias === 'ledger')
  assert.equal(ledger?.hiddenFromModel, true)
  assert.equal(ledger?.note, undefined, 'a rejected update changed nothing')

  // Indistinguishable from a typo: same text once the ref is swapped.
  const hiddenMessage = await failure(async () =>
    tool(registered, 'ssh_exec').execute({ server: 'ledger', command: 'true' }, runContext()),
  )
  const typoMessage = await failure(async () =>
    tool(registered, 'ssh_exec').execute({ server: 'ledger-2', command: 'true' }, runContext()),
  )
  assert.equal(
    hiddenMessage.replace('ledger', '<ref>'),
    typoMessage.replace('ledger-2', '<ref>'),
    'a hidden host and a misspelled name produce the same model-facing error',
  )

  const audit = await readFile(join(dir, 'audit.log'), 'utf8')
  assert.match(audit, /"action":"blocked"/)
  assert.match(audit, /"code":"HIDDEN_FROM_MODEL"/)
})

test('the model tools cannot change visibility in either direction', async () => {
  const { dir, registered } = await seeded()
  // Read back through fresh store instances: `apply()` owns its own HostStore,
  // so an instance captured before the call would serve a stale cache.
  const flags = async () => (await new HostStore(dir).load()).map((host) => [host.alias, host.hiddenFromModel])

  // The store itself refuses the field on the model-facing update path.
  await assert.rejects(() => new HostStore(dir).update('web-1', { hiddenFromModel: true } as never), /VISIBILITY_LOCKED/)

  // ssh_host_update silently ignores the field: it is not part of its argument
  // surface, so a model cannot hide or reveal anything through it.
  await tool(registered, 'ssh_host_update').execute({ server: 'web-1', hiddenFromModel: true }, runContext())
  assert.deepEqual(await flags(), [
    ['web-1', false],
    ['ledger', true],
  ])

  // ssh_host_add creates a visible host even when the flag is forced in.
  await tool(registered, 'ssh_host_add').execute(
    { alias: 'extra', host: '10.0.0.12', username: 'deploy', authType: 'password', hiddenFromModel: true },
    runContext(),
  )
  assert.deepEqual(await flags(), [
    ['web-1', false],
    ['ledger', true],
    ['extra', false],
  ])
})
