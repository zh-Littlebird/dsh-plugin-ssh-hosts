import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { Readable } from 'node:stream'
import test from 'node:test'
import type { Context } from '@deepseek-ai/cordis'
import { apply } from '../src/index.js'
import { AuditLog } from '../src/audit.js'
import { HostStore } from '../src/hosts.js'
import { registerPrefixRoute, sendJson, type WebPeerLike, type WebRouteLike } from '../src/web.js'
import { tempDir } from './helpers.js'

const OWNER_PEER: WebPeerLike = { principal: { kind: 'owner' } }

function fakeRequest(method: string, url: string): IncomingMessage {
  return Object.assign(Readable.from([]), {
    method,
    url,
    headers: { host: '127.0.0.1:64289', 'x-ssh-hosts-ui': '1' },
    socket: { remoteAddress: '127.0.0.1' },
  }) as unknown as IncomingMessage
}

function fakeResponse() {
  const state = { status: 0, body: '', headers: {} as Record<string, unknown> }
  const res = {
    writeHead(status: number, headers?: Record<string, unknown>) {
      state.status = status
      state.headers = headers ?? {}
      return res
    },
    end(text?: string) {
      state.body = text ?? ''
    },
  }
  return { state, res: res as unknown as ServerResponse }
}

function fakeRoutingContext(routes: WebRouteLike[], tools = new Map<string, unknown>()): Context {
  const webServer = {
    register(route: WebRouteLike) {
      routes.push(route)
      return () => undefined
    },
  }
  const ctx = {
    tools: {
      register(definition: { name: string }) {
        tools.set(definition.name, definition)
        return () => undefined
      },
    },
    get(name: string) {
      return name === 'webServer' ? webServer : undefined
    },
    effect(fn: () => unknown) {
      const disposer = fn()
      return () => {
        if (typeof disposer === 'function') (disposer as () => void)()
      }
    },
    inject(_deps: string[], execute: (inner: unknown) => unknown) {
      execute(ctx)
    },
  } as unknown as Context
  return ctx
}

test('apply mounts the history and management routes', async () => {
  const dir = await tempDir()
  const routes: WebRouteLike[] = []
  const tools = new Map<string, unknown>()
  const ctx = fakeRoutingContext(routes, tools)

  apply(ctx, { dataDir: dir, audit: true, sessionConsent: 'allow' })
  assert.ok(tools.has('ssh_exec'))
  assert.deepEqual(
    routes.map((route) => route.path).sort(),
    ['/ssh-hosts-api', '/ssh-hosts-ui'],
  )
  assert.ok(routes.every((route) => route.auth === 'required'))

  const store = new HostStore(dir)
  const host = await store.add({ alias: 'wired', host: '10.0.0.1', username: 'root', authType: 'password' })
  await new AuditLog(dir, true).append({
    action: 'exec',
    server: 'wired',
    hostId: host.id,
    user: 'root',
    command: 'true',
    exitCode: 0,
    ok: true,
  })

  const uiRoute = routes.find((route) => route.path === '/ssh-hosts-ui')
  assert.ok(uiRoute)
  const ui = fakeResponse()
  await uiRoute.handler(fakeRequest('GET', '/ssh-hosts-ui/hosts'), ui.res, OWNER_PEER)
  assert.equal(ui.state.status, 200)
  const uiBody = JSON.parse(ui.state.body) as Record<string, unknown>
  assert.equal(uiBody.count, 1)

  const historyRoute = routes.find((route) => route.path === '/ssh-hosts-api')
  assert.ok(historyRoute)
  const history = fakeResponse()
  await historyRoute.handler(fakeRequest('GET', '/ssh-hosts-api/history'), history.res, OWNER_PEER)
  assert.equal(history.state.status, 200)
  const historyBody = JSON.parse(history.state.body) as {
    servers: Array<{ id: string; ip: string; count: number; aliases: string[] }>
    entries: Array<{ serverId?: string }>
  }
  assert.equal(historyBody.servers.length, 1)
  assert.equal(historyBody.servers[0]?.ip, '10.0.0.1')
  assert.equal(historyBody.servers[0]?.id, 'ip:10.0.0.1')
  assert.deepEqual(historyBody.servers[0]?.aliases, ['wired'])
  assert.equal(historyBody.entries[0]?.serverId, 'ip:10.0.0.1')
})

test('prefix routes require an owner Peer before invoking the handler', async () => {
  const dir = await tempDir()
  const routes: WebRouteLike[] = []
  const ctx = fakeRoutingContext(routes)
  let handlerCalls = 0

  registerPrefixRoute(ctx, {
    dataDir: dir,
    path: '/ssh-hosts-owner-test',
    name: 'owner-test',
    statusFile: 'owner-test.json',
    debug: () => {},
    handler(_req, res) {
      handlerCalls += 1
      sendJson(res, 200, { ok: true })
    },
  })

  const route = routes[0]
  assert.ok(route)
  assert.equal(route.auth, 'required')

  const deniedPeers: Array<WebPeerLike | undefined> = [
    undefined,
    { principal: { kind: 'viewer' } },
    {},
  ]
  for (const peer of deniedPeers) {
    const denied = fakeResponse()
    await route.handler(fakeRequest('POST', '/ssh-hosts-owner-test/hosts'), denied.res, peer)
    assert.equal(denied.state.status, 403)
    assert.match(String(denied.state.headers['content-type']), /^application\/json/)
    const body = JSON.parse(denied.state.body) as { error: { code: string; message: string } }
    assert.equal(body.error.code, 'FORBIDDEN')
    assert.equal(body.error.message, 'owner access required')
    assert.equal(handlerCalls, 0)
  }

  const allowed = fakeResponse()
  await route.handler(fakeRequest('POST', '/ssh-hosts-owner-test/hosts'), allowed.res, OWNER_PEER)
  assert.equal(handlerCalls, 1)
  assert.equal(allowed.state.status, 200)
  assert.deepEqual(JSON.parse(allowed.state.body), { ok: true })
})
