import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import { decide } from '../hook.mjs'
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy } from './_net-stubs.mjs'

const needsCert = { skip: CERT ? false : NO_CERT_REASON }
const HOOK_SOURCE = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'hook.mjs'), 'utf8')

/** Hook env with no proxy variable at all: Antigravity's sanitized environment,
 * where ~/.acp/network.json is the only channel that names the proxy. */
function hookEnv(gw, network) {
  const home = mkdtempSync(join(tmpdir(), 'agy-acp-net-'))
  mkdirSync(join(home, '.acp'), { recursive: true })
  if (network) writeFileSync(join(home, '.acp', 'network.json'), JSON.stringify({ source: 'test', writtenAt: new Date().toISOString(), ...network }))
  const env = { HOME: home, ACP_BEARER_TOKEN: 'gsk_test', ACP_GOVERN_BASE: gw.base, ACP_AGENT_TIER: 'background' }
  assert.ok(Object.keys(env).every((k) => !/proxy/i.test(k)))
  return env
}

/** A machine that has reached ACP before: the outage posture applies. */
function connected(env) {
  writeFileSync(join(env.HOME, '.acp', 'first-contact'), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n')
  return env
}

function agyPayload(command = 'npm test') {
  return { workspacePaths: ['/tmp/project'], toolCall: { name: 'run_command', args: { command } } }
}

async function withStubs(handler, fn) {
  const gw = await startTlsGateway(handler)
  const proxy = await startConnectProxy()
  try {
    await fn(gw, proxy)
  } finally {
    gw.close()
    proxy.close()
  }
}

test('a. pre_tool_use goes through the network.json proxy and trusts its caFile', needsCert, async () => {
  await withStubs(undefined, async (gw, proxy) => {
    const env = hookEnv(gw, { proxy: proxy.url, caFile: CERT })
    const { out } = await decide(agyPayload(), 'pre_tool_use', env)
    assert.equal(out.decision, 'allow')
    assert.ok(proxy.connects.length >= 1)
    assert.ok(proxy.connects.every((c) => c.target === `localhost:${gw.port}`))
    const sent = gw.seen.find((s) => s.url === '/govern/tool-use')
    assert.ok(sent, 'gateway saw /govern/tool-use')
    assert.equal(sent.method, 'POST')
    assert.equal(sent.headers.authorization, 'Bearer gsk_test')
  })
})

test('b. a policy deny through the tunnel is a deny', needsCert, async () => {
  await withStubs(() => ({ status: 200, json: { decision: 'deny', reason: 'blast radius' } }), async (gw, proxy) => {
    const env = hookEnv(gw, { proxy: proxy.url, caFile: CERT })
    const { out } = await decide(agyPayload('rm -rf build'), 'pre_tool_use', env)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('Denied by policy: blast radius'))
  })
})

test('c. post_tool_use audit record goes through the tunnel', needsCert, async () => {
  await withStubs(() => ({ status: 200, json: { action: 'pass' } }), async (gw, proxy) => {
    const env = hookEnv(gw, { proxy: proxy.url, caFile: CERT })
    const { out } = await decide(agyPayload(), 'post_tool_use', env)
    assert.deepEqual(out, {})
    const sent = gw.seen.find((s) => s.url === '/govern/tool-output')
    assert.ok(sent, 'gateway saw /govern/tool-output')
    assert.equal(sent.method, 'POST')
    assert.ok(proxy.connects.length >= 1)
  })
})

test('d. a proxy refusal goes direct: the background tier is governed, not blocked', needsCert, async () => {
  for (const status of [407, 403]) {
    await withStubs(undefined, async (gw, proxy) => {
      proxy.status = status
      const env = hookEnv(gw, { proxy: proxy.url, caFile: CERT })
      const { out } = await decide(agyPayload(), 'pre_tool_use', env)
      assert.equal(out.decision, 'allow', `HTTP ${status}: ${JSON.stringify(out)}`)
      assert.equal(proxy.connects.length, 1)
      assert.ok(gw.seen.some((s) => s.url === '/govern/tool-use'), `HTTP ${status}: gateway reached directly`)
    })
  }
})

test('d2. a proxy refusal with the gateway also unreachable direct: the outage posture applies per tier', needsCert, async () => {
  const port = await closedPort()
  for (const status of [407, 403]) {
    const proxy = await startConnectProxy()
    try {
      proxy.status = status
      const env = connected(hookEnv({ base: `https://localhost:${port}` }, { proxy: proxy.url, caFile: CERT }))

      const background = await decide(agyPayload(), 'pre_tool_use', env)
      assert.equal(background.out.decision, 'deny')
      assert.ok(background.out.reason.includes('Gateway unreachable'), background.out.reason)
      assert.ok(background.out.reason.includes(`refused the connection (HTTP ${status}); direct connection also failed`), background.out.reason)
      assert.ok(!background.out.reason.includes('gsk_test'))

      const interactive = await decide(agyPayload(), 'pre_tool_use', { ...env, ACP_AGENT_TIER: 'interactive' })
      assert.equal(interactive.out.decision, 'allow')
      assert.ok(interactive.warn.includes('UNGOVERNED: gateway unreachable'), interactive.warn)
      assert.ok(interactive.warn.includes(`HTTP ${status}`), interactive.warn)
    } finally {
      proxy.close()
    }
  }
})

// Antigravity has no key-rejected outcome: every HTTP error status from ACP
// gets the outage posture with the status named, and is not retried. A
// transport failure is retried once.
test('d3. proxy refused, and ACP answers the direct attempt with its 401: the status is ACP\'s answer, not retried', needsCert, async () => {
  await withStubs(() => ({ status: 401, json: { ok: false, reason: 'unauthenticated' } }), async (gw, proxy) => {
    proxy.status = 407
    const env = hookEnv(gw, { proxy: proxy.url, caFile: CERT })
    const { out } = await decide(agyPayload(), 'pre_tool_use', env)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('Gateway unreachable (HTTP 401'), out.reason)
    assert.ok(!out.reason.includes('not from ACP'), out.reason)
    assert.equal(gw.seen.filter((s) => s.url === '/govern/tool-use').length, 1, 'answered once, directly')
  })
})

for (const status of [401, 403]) {
  test(`d4. proxy refused, and a ${status} block page on the direct attempt: a failed connection, retried, then the outage posture`, needsCert, async () => {
    await withStubs(() => ({ status, raw: '<html>Blocked by your network administrator</html>', type: 'text/html' }), async (gw, proxy) => {
      proxy.status = 407
      const env = connected(hookEnv(gw, { proxy: proxy.url, caFile: CERT }))
      const { out } = await decide(agyPayload(), 'pre_tool_use', env)
      assert.equal(out.decision, 'deny')
      assert.ok(out.reason.includes('Gateway unreachable'), out.reason)
      assert.ok(out.reason.includes(`direct connection got HTTP ${status} that is not from ACP`), out.reason)
      assert.ok(!out.reason.includes('gsk_test'))
      assert.equal(gw.seen.filter((s) => s.url === '/govern/tool-use').length, 2, 'retried as a transport failure')
    })
  })

  test(`d4b. the same ${status} block page on a machine that has never reached ACP: proceeds with the not-protected notice`, needsCert, async () => {
    await withStubs(() => ({ status, raw: '<html>Blocked by your network administrator</html>', type: 'text/html' }), async (gw, proxy) => {
      proxy.status = 407
      const env = hookEnv(gw, { proxy: proxy.url, caFile: CERT })
      const { out, warn, deny } = await decide(agyPayload(), 'pre_tool_use', env)
      assert.equal(out.decision, 'allow')
      assert.equal(deny, undefined)
      assert.ok(warn.startsWith("[ACP] This machine isn't protected yet"), warn)
      assert.ok(warn.includes(`direct connection got HTTP ${status} that is not from ACP`), warn)
      assert.ok(!warn.includes('gsk_test'))
    })
  })
}

test('d5. through a working proxy (the normal path), a 401 without ACP\'s body is still ACP\'s answer, as before', needsCert, async () => {
  await withStubs(() => ({ status: 401, raw: '', type: 'text/plain' }), async (gw, proxy) => {
    const env = hookEnv(gw, { proxy: proxy.url, caFile: CERT })
    const { out } = await decide(agyPayload(), 'pre_tool_use', env)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('Gateway unreachable (HTTP 401'), out.reason)
    assert.ok(!out.reason.includes('not from ACP'), out.reason)
    assert.ok(proxy.connects.length >= 1, 'the check went through the proxy')
    assert.equal(gw.seen.filter((s) => s.url === '/govern/tool-use').length, 1)
  })
})

async function closedPort() {
  const { createServer } = await import('node:net')
  const server = createServer()
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const { port } = server.address()
  await new Promise((r) => server.close(r))
  return port
}

test('e. caFile only: direct TLS, trusted, proxy untouched', needsCert, async () => {
  await withStubs(undefined, async (gw, proxy) => {
    const env = hookEnv(gw, { proxy: null, caFile: CERT })
    const { out } = await decide(agyPayload(), 'pre_tool_use', env)
    assert.equal(out.decision, 'allow')
    assert.equal(proxy.connects.length, 0)
    assert.ok(gw.seen.some((s) => s.url === '/govern/tool-use'))
  })
})

test('f. no network.json: the untrusted gateway certificate is unreachable (fail closed)', needsCert, async () => {
  await withStubs(undefined, async (gw) => {
    const env = connected(hookEnv(gw, null))
    const { out } = await decide(agyPayload(), 'pre_tool_use', env)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('Gateway unreachable'))
    assert.equal(gw.seen.length, 0)
  })
})

/** hook.mjs with the network block removed and comment lines dropped. */
function codeOutsideBlock(source) {
  const begin = source.indexOf('// acp-net:begin')
  const end = source.indexOf('// acp-net:end')
  assert.ok(begin !== -1 && end > begin, 'acp-net block markers present')
  return stripComments(source.slice(0, begin) + source.slice(end + '// acp-net:end'.length))
}

function stripComments(code) {
  return code.split('\n').filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line)).join('\n')
}

test('hook.mjs calls fetch( only inside the network block', () => {
  assert.doesNotMatch(codeOutsideBlock(HOOK_SOURCE), /\bfetch\(/)
  const block = HOOK_SOURCE.slice(HOOK_SOURCE.indexOf('// acp-net:begin'), HOOK_SOURCE.indexOf('// acp-net:end'))
  assert.equal(stripComments(block).match(/\bfetch\(/g)?.length, 2)
})

test('hook.mjs has no static import of http, https, tls or net', () => {
  const code = stripComments(HOOK_SOURCE)
  assert.doesNotMatch(code, /^\s*import\s[^;]*?\bfrom\s*['"](node:)?(http|https|tls|net)['"]/m)
  assert.doesNotMatch(code, /^\s*import\s*['"](node:)?(http|https|tls|net)['"]/m)
})
