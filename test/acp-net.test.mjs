import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, symlinkSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor, acpFetch } from '../hook.mjs'
import { CERT, NO_CERT_REASON, startTlsGateway, startConnectProxy } from './_net-stubs.mjs'

const needsCert = { skip: CERT ? false : NO_CERT_REASON }

/** A fresh ~/.acp stand-in; `config` (when given) becomes its network.json. */
function netDir(config) {
  const dir = mkdtempSync(join(tmpdir(), 'acp-net-dir-'))
  if (config !== undefined) {
    writeFileSync(join(dir, 'network.json'), JSON.stringify({ source: 'test', writtenAt: new Date().toISOString(), ...config }))
  }
  return dir
}

function makeInit(extra = {}) {
  return {
    method: 'POST',
    headers: { Authorization: 'Bearer gsk_test', 'Content-Type': 'application/json' },
    body: JSON.stringify({ a: 'é' }),
    ...extra,
  }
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

test('1. proxy + caFile from network.json: tunnelled, trusted, response intact', needsCert, async () => {
  const handler = () => ({ status: 200, json: { decision: 'allow' }, headers: { 'x-acp-probe': 'seen' } })
  await withStubs(handler, async (gw, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT })
    const init = makeInit()
    const res = await acpFetch(`${gw.base}/govern/tool-use?probe=1`, init, { env: {}, dir })
    assert.equal(res.status, 200)
    assert.ok(res.ok)
    assert.equal(res.headers.get('x-acp-probe'), 'seen')
    assert.equal((await res.json()).decision, 'allow')

    assert.equal(proxy.connects.length, 1)
    assert.equal(proxy.connects[0].target, `localhost:${gw.port}`)
    assert.equal(proxy.connects[0].auth, undefined)

    assert.equal(gw.seen.length, 1)
    assert.equal(gw.seen[0].method, 'POST')
    assert.equal(gw.seen[0].url, '/govern/tool-use?probe=1')
    assert.equal(gw.seen[0].headers.authorization, 'Bearer gsk_test')
    assert.equal(gw.seen[0].body, init.body)
  })
})

test('2. HTTPS_PROXY wins over the file, credentials become Proxy-Authorization; a 4xx is a response', needsCert, async () => {
  await withStubs(() => ({ status: 429, json: { decision: 'deny' } }), async (gw, proxy) => {
    const dir = netDir({ proxy: 'http://127.0.0.1:1', caFile: CERT })
    const env = { HTTPS_PROXY: `http://us%40er:p%3Ass@127.0.0.1:${proxy.port}` }
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env, dir })
    assert.equal(proxy.connects.length, 1)
    assert.equal(proxy.connects[0].auth, `Basic ${Buffer.from('us@er:p:ss').toString('base64')}`)
    assert.equal(res.status, 429)
    assert.equal(res.ok, false)
    assert.equal((await res.json()).decision, 'deny')
  })
})

test('3. NO_PROXY bypasses the proxy but still trusts caFile', needsCert, async () => {
  await withStubs(undefined, async (gw, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT })
    const env = { NO_PROXY: 'example.com, localhost' }
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env, dir })
    assert.equal(res.status, 200)
    assert.equal(proxy.connects.length, 0)
    assert.equal(gw.seen.length, 1)
  })
})

test('4. a proxy refusal (407/403) goes direct once; if that fails too, the error names both', needsCert, async () => {
  for (const status of [407, 403]) {
    await withStubs(undefined, async (gw, proxy) => {
      proxy.status = status
      const dir = netDir({ proxy: proxy.url, caFile: CERT })
      const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir })
      assert.equal(res.status, 200)
      assert.equal(proxy.connects.length, 1)
      assert.equal(gw.seen.length, 1)

      // Gateway down as well: one more CONNECT, one direct attempt, both named.
      // (A fresh ~/.acp: the direct 200 above started a proxy skip in `dir`.)
      gw.close()
      await assert.rejects(
        acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: proxy.url, caFile: CERT }) }),
        (err) => {
          assert.match(err.message, new RegExp(`proxy 127\\.0\\.0\\.1:\\d+ refused the connection \\(HTTP ${status}\\); direct connection also failed`))
          assert.equal(err.httpStatus, undefined)
          return true
        },
      )
      assert.equal(proxy.connects.length, 2)
    })
  }
})

test('4b. a proxy refusal without caFile goes direct through the bare platform fetch', async () => {
  const proxy = await startConnectProxy()
  const original = globalThis.fetch
  try {
    proxy.status = 407
    const calls = []
    globalThis.fetch = async (url) => { calls.push(String(url)); return new Response('{"decision":"allow"}') }
    const url = 'https://govern.example.test/govern/tool-use'
    const res = await acpFetch(url, makeInit(), { env: { HTTPS_PROXY: proxy.url }, dir: netDir() })
    assert.equal((await res.json()).decision, 'allow')
    assert.deepEqual(calls, [url])
    assert.equal(proxy.connects.length, 1)
  } finally {
    globalThis.fetch = original
    proxy.close()
  }
})

test('4c. a caFile over the size cap, or not a regular file, is not read', needsCert, async () => {
  await withStubs(undefined, async (gw) => {
    // The real certificate, padded past 4 MB: trusted only if the file were read.
    const big = join(netDir(), 'big.pem')
    writeFileSync(big, readFileSync(CERT, 'utf8') + '\n'.repeat(4 * 1024 * 1024 + 1))
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: big }) }),
      /secure connection to localhost failed/,
    )
    // A directory named as the caFile: skipped, never thrown.
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: netDir() }) }),
      /secure connection to localhost failed/,
    )
    // The same certificate at normal size is trusted, so the cap is what refused it.
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: CERT }) })
    assert.equal(res.status, 200)
  })
})

test('5. an unreachable proxy falls back to a direct connection', needsCert, async () => {
  await withStubs(undefined, async (gw) => {
    const dir = netDir({ proxy: 'http://127.0.0.1:1', caFile: CERT })
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir })
    assert.equal(res.status, 200)
    assert.equal(gw.seen.length, 1)
  })
})

test('6. init.signal aborting rejects with an AbortError', needsCert, async () => {
  await withStubs(() => null, async (gw, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT })
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 150)
    try {
      await assert.rejects(
        acpFetch(`${gw.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir }),
        (err) => err.name === 'AbortError',
      )
    } finally {
      clearTimeout(timer)
    }
  })
})

test('7. without caFile the self-signed gateway certificate is refused', needsCert, async () => {
  await withStubs(undefined, async (gw, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: null })
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir }),
      /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/,
    )
    assert.equal(gw.seen.length, 0)
  })
})

test('8. nothing configured is the bare platform fetch with the same url and init', async () => {
  const calls = []
  const original = globalThis.fetch
  globalThis.fetch = async (...args) => { calls.push(args); return new Response('{}') }
  const proxy = await startConnectProxy()
  try {
    // (a) no env, no network.json, an https:// URL
    const emptyDir = netDir()
    const url = 'https://govern.example.test/govern/tool-use'
    const init = makeInit()
    await acpFetch(url, init, { env: {}, dir: emptyDir })
    assert.equal(calls.length, 1)
    assert.equal(calls[0].length, 2)
    assert.equal(calls[0][0], url)
    assert.equal(calls[0][1], init)
    assert.equal(routeFor(url, resolveNetwork({}, emptyDir)), null)

    // (b) a proxy is set, but an http:// URL is never routed
    const httpUrl = `http://127.0.0.1:${proxy.port}/govern/tool-use`
    const httpInit = makeInit()
    await acpFetch(httpUrl, httpInit, { env: { HTTPS_PROXY: proxy.url }, dir: emptyDir })
    assert.equal(calls.length, 2)
    assert.equal(calls[1][0], httpUrl)
    assert.equal(calls[1][1], httpInit)
    assert.equal(proxy.connects.length, 0)
  } finally {
    globalThis.fetch = original
    proxy.close()
  }
})

test('9. a 204 from the gateway comes back as a 204', needsCert, async () => {
  await withStubs(() => ({ status: 204 }), async (gw, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT })
    const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir })
    assert.equal(res.status, 204)
  })
})

test('an unreachable proxy without caFile goes direct through the bare platform fetch', async () => {
  const calls = []
  const original = globalThis.fetch
  const dir = netDir({ proxy: 'http://127.0.0.1:1', caFile: null })
  const url = 'https://govern.example.test/govern/tool-use'
  try {
    globalThis.fetch = async (...args) => { calls.push(args); return new Response('{"decision":"allow"}') }
    const init = makeInit()
    const res = await acpFetch(url, init, { env: {}, dir })
    assert.equal((await res.json()).decision, 'allow')
    assert.equal(calls.length, 1)
    assert.equal(calls[0][0], url)
    assert.equal(calls[0][1], init)

    // Direct fails too: both hops are named, no credentials.
    // (A fresh ~/.acp: the direct 200 above started a proxy skip in `dir`.)
    globalThis.fetch = async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }) }
    await assert.rejects(
      acpFetch(url, makeInit(), { env: {}, dir: netDir({ proxy: 'http://127.0.0.1:1', caFile: null }) }),
      /proxy 127\.0\.0\.1:1 (unreachable \(.+\)|did not answer); direct connection also failed \(ENOTFOUND\)/,
    )

    // A timeout on the direct leg stays an AbortError for the caller's timeout handling.
    globalThis.fetch = async () => { throw netAbort() }
    await assert.rejects(acpFetch(url, makeInit(), { env: {}, dir }), (err) => err.name === 'AbortError')
  } finally {
    globalThis.fetch = original
  }
})

function netAbort() {
  const e = new Error('This operation was aborted')
  e.name = 'AbortError'
  return e
}

test('an abort that fires while the tunnel is still loading is not missed', needsCert, async () => {
  await withStubs(() => null, async (gw, proxy) => {
    const dir = netDir({ proxy: proxy.url, caFile: CERT })
    const controller = new AbortController()
    const pending = acpFetch(`${gw.base}/govern/tool-use`, makeInit({ signal: controller.signal }), { env: {}, dir })
    // Fires before the tunnel has attached any abort listener.
    controller.abort()
    let timer
    const hang = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('the request ignored an abort that fired before its listeners were attached')), 3000)
    })
    try {
      await assert.rejects(Promise.race([pending, hang]), (err) => err.name === 'AbortError')
    } finally {
      clearTimeout(timer)
    }
    assert.equal(proxy.connects.length, 0)
    assert.equal(gw.seen.length, 0)
  })
})

test('10. units: parseProxy, noProxyMatch, readNetworkFile', () => {
  assert.equal(parseProxy('https://p:1'), null)
  assert.equal(parseProxy('socks5://p:1'), null)
  assert.equal(parseProxy(''), null)
  assert.deepEqual(parseProxy('proxy.corp:8080'), { host: 'proxy.corp', port: 8080, auth: null, label: 'proxy.corp:8080' })
  const withAuth = parseProxy('http://u:secret@proxy.corp:3128')
  assert.equal(withAuth.label, 'proxy.corp:3128')
  assert.ok(!withAuth.label.includes('secret'))

  assert.equal(noProxyMatch('govern.agenticcontrolplane.com', 443, '.agenticcontrolplane.com'), true)
  assert.equal(noProxyMatch('govern.agenticcontrolplane.com', 443, 'agenticcontrolplane.com:8443'), false)
  assert.equal(noProxyMatch('govern.agenticcontrolplane.com', 443, '*'), true)
  assert.equal(noProxyMatch('notagenticcontrolplane.com', 443, 'agenticcontrolplane.com'), false)

  const none = { proxy: null, caFile: null }
  assert.deepEqual(readNetworkFile(netDir()), none)

  const badJson = netDir()
  writeFileSync(join(badJson, 'network.json'), '{ not json')
  assert.deepEqual(readNetworkFile(badJson), none)

  const real = netDir({ proxy: 'http://proxy.corp:3128', caFile: '/etc/company-ca.pem' })
  const linked = netDir()
  symlinkSync(join(real, 'network.json'), join(linked, 'network.json'))
  assert.deepEqual(readNetworkFile(linked), none)
  assert.deepEqual(readNetworkFile(real), { proxy: 'http://proxy.corp:3128', caFile: '/etc/company-ca.pem' })

  const relative = netDir({ proxy: 'http://proxy.corp:3128', caFile: 'certs/company-ca.pem' })
  assert.deepEqual(readNetworkFile(relative), { proxy: 'http://proxy.corp:3128', caFile: null })
})
