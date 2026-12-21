import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { decide, notProtectedMessage, failureDetail, neverConnected, operatorFailClosed, HOOK_VERSION } from '../hook.mjs'

const FIRST_CONTACT = '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n'

/** Gateway stub. `reply(req, res)` answers; a handler that never answers is a dead gateway. */
async function startStub(reply) {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => reply(req, res))
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  return {
    base: `http://127.0.0.1:${server.address().port}`,
    close: () => { server.closeAllConnections?.(); server.close() },
  }
}

const dead = () => startStub(() => { /* never answers */ })
const status = (code, body = '{}') => startStub((req, res) => { res.statusCode = code; res.setHeader('content-type', 'application/json'); res.end(body) })
const verdict = (json) => status(200, JSON.stringify(json))

async function withStub(start, fn) {
  const stub = await start()
  try { return await fn(stub) } finally { stub.close() }
}

function newHome({ firstContact = false } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'agy-acp-never-'))
  mkdirSync(join(home, '.acp'), { recursive: true })
  if (firstContact) writeFileSync(join(home, '.acp', 'first-contact'), FIRST_CONTACT)
  return home
}

function makeEnv(home, base, extra = {}) {
  return { HOME: home, ACP_BEARER_TOKEN: 'gsk_test', ACP_GOVERN_BASE: base, ACP_AGENT_TIER: 'background', ACP_CHECK_TIMEOUT_MS: '300', ...extra }
}

const payload = () => ({ conversationId: 'never-conv', workspacePaths: ['/tmp/project'], toolCall: { name: 'run_command', args: { command: 'npm test' } } })
const lapseLines = (home) => readFileSync(join(home, '.acp', 'lapse.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l))
const firstContactPath = (home) => join(home, '.acp', 'first-contact')

test('1-3. dead gateway, never connected: allow, notice at most once per 10 minutes, a lapse line per call', async () => {
  const home = newHome()
  await withStub(dead, async (gw) => {
    const env = makeEnv(home, gw.base)

    const first = await decide(payload(), 'pre_tool_use', env)
    assert.equal(first.out.decision, 'allow')
    assert.ok(first.warn.includes("This machine isn't protected yet"), first.warn)
    assert.equal(first.warn, notProtectedMessage('request timed out'))
    assert.equal(first.deny, undefined)
    let lines = lapseLines(home)
    assert.equal(lines.length, 1)
    assert.equal(lines[0].posture, 'never-connected')
    assert.equal(lines[0].tier, 'background')
    assert.equal(lines[0].kind, 'UNGOVERNED')
    assert.ok(readFileSync(join(home, '.acp', 'lapse.log'), 'utf8').includes('"posture":"never-connected"'))
    assert.equal(existsSync(firstContactPath(home)), false)

    const second = await decide(payload(), 'pre_tool_use', env)
    assert.equal(second.out.decision, 'allow')
    assert.equal(second.warn, undefined)
    lines = lapseLines(home)
    assert.equal(lines.length, 2)
    assert.ok(lines.every((l) => l.posture === 'never-connected'))

    writeFileSync(join(home, '.acp', 'notices', 'not-protected'), new Date(Date.now() - 11 * 60 * 1000).toISOString())
    const third = await decide(payload(), 'pre_tool_use', env)
    assert.equal(third.out.decision, 'allow')
    assert.ok(third.warn.includes("This machine isn't protected yet"), third.warn)
  })
})

test('4. dead gateway, first-contact present: background stays blocked as before', async () => {
  const home = newHome({ firstContact: true })
  await withStub(dead, async (gw) => {
    const { out, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(deny, true)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('stays blocked'), out.reason)
  })
  assert.equal(readFileSync(firstContactPath(home), 'utf8'), FIRST_CONTACT)
})

test('5. the first verdict writes first-contact once; afterwards a dead gateway blocks', async () => {
  const home = newHome()
  await withStub(() => verdict({ decision: 'allow' }), async (gw) => {
    const { out } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(out.decision, 'allow')
  })
  const written = readFileSync(firstContactPath(home), 'utf8')
  assert.ok(written.endsWith('\n'))
  assert.equal(written.trim().split('\n').length, 1)
  const record = JSON.parse(written)
  assert.ok(!Number.isNaN(Date.parse(record.at)), record.at)
  assert.equal(record.client, `antigravity-hook/${HOOK_VERSION}`)

  await withStub(dead, async (gw) => {
    const { out, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(deny, true)
    assert.equal(out.decision, 'deny')
    assert.ok(out.reason.includes('stays blocked'), out.reason)
  })

  await new Promise((r) => setTimeout(r, 5))
  await withStub(() => verdict({ decision: 'allow' }), async (gw) => {
    const { out } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(out.decision, 'allow')
  })
  assert.equal(readFileSync(firstContactPath(home), 'utf8'), written)
})

test('5b. a deny or ask verdict also counts as an answer; the post-call audit does not', async () => {
  for (const decision of ['deny', 'ask']) {
    const home = newHome()
    await withStub(() => verdict({ decision, reason: 'r' }), async (gw) => {
      await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    })
    assert.ok(existsSync(firstContactPath(home)), decision)
  }
  const home = newHome()
  await withStub(() => verdict({ action: 'pass' }), async (gw) => {
    await decide(payload(), 'post_tool_use', makeEnv(home, gw.base))
  })
  assert.equal(existsSync(firstContactPath(home)), false)
})

test('6. a 401 or 403 is handled as before, never as never-connected', async () => {
  for (const [code, text] of [[401, 'Unauthorized'], [403, 'Forbidden']]) {
    for (const firstContact of [false, true]) {
      const home = newHome({ firstContact })
      await withStub(() => status(code), async (gw) => {
        const result = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
        assert.deepEqual(result, {
          out: {
            decision: 'deny',
            reason: `[ACP] Gateway unreachable (HTTP ${code} ${text}) — background tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`,
          },
          deny: true,
        })
      })
      assert.equal(existsSync(firstContactPath(home)), firstContact)
      assert.equal(existsSync(join(home, '.acp', 'lapse.log')), false)
    }
  }
})

test('7. a 503 on a never-connected machine proceeds with the notice', async () => {
  const home = newHome()
  await withStub(() => status(503), async (gw) => {
    const { out, warn } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(out.decision, 'allow')
    assert.equal(warn, notProtectedMessage('HTTP 503 Service Unavailable'))
  })
  assert.equal(existsSync(firstContactPath(home)), false)
})

test('8. an operator fail-closed choice keeps unattended tiers blocked on a never-connected machine', async () => {
  await withStub(dead, async (gw) => {
    const fileHome = newHome()
    writeFileSync(join(fileHome, '.acp', 'failmode'), 'closed\n')
    const byFile = await decide(payload(), 'pre_tool_use', makeEnv(fileHome, gw.base))
    assert.equal(byFile.out.decision, 'deny')
    assert.ok(byFile.out.reason.includes('stays blocked'), byFile.out.reason)

    const envHome = newHome()
    const byEnv = await decide(payload(), 'pre_tool_use', makeEnv(envHome, gw.base, { ACP_FAIL_MODE: 'closed' }))
    assert.equal(byEnv.out.decision, 'deny')
    assert.ok(byEnv.out.reason.includes('stays blocked'), byEnv.out.reason)

    // An ACP_FAIL_MODE value other than open/closed is ignored: the file decides.
    const junkHome = newHome()
    writeFileSync(join(junkHome, '.acp', 'failmode'), 'closed')
    const junk = await decide(payload(), 'pre_tool_use', makeEnv(junkHome, gw.base, { ACP_FAIL_MODE: 'sometimes' }))
    assert.equal(junk.out.decision, 'deny')

    // ACP_FAIL_MODE=open is an explicit choice too: it wins over a file that says closed.
    const openHome = newHome()
    writeFileSync(join(openHome, '.acp', 'failmode'), 'closed')
    const open = await decide(payload(), 'pre_tool_use', makeEnv(openHome, gw.base, { ACP_FAIL_MODE: 'open' }))
    assert.equal(open.out.decision, 'allow')
    assert.equal(open.deny, undefined)

    // A failmode that exists but cannot be read keeps today's posture.
    const unreadableHome = newHome()
    mkdirSync(join(unreadableHome, '.acp', 'failmode'))
    const unreadable = await decide(payload(), 'pre_tool_use', makeEnv(unreadableHome, gw.base))
    assert.equal(unreadable.out.decision, 'deny')
    assert.ok(unreadable.out.reason.includes('stays blocked'), unreadable.out.reason)
  })
})

test('8b. operatorFailClosed reads only a cleanly absent failmode as "not chosen"', () => {
  const home = newHome()
  const dir = join(home, '.acp')
  assert.equal(operatorFailClosed(dir, {}), false)
  writeFileSync(join(dir, 'failmode'), 'open\n')
  assert.equal(operatorFailClosed(dir, {}), false)
  writeFileSync(join(dir, 'failmode'), ' Closed \n')
  assert.equal(operatorFailClosed(dir, {}), true)
  assert.equal(operatorFailClosed(dir, { ACP_FAIL_MODE: 'open' }), false)
  // <dir> is a plain file, so reading <dir>/failmode fails with ENOTDIR, not ENOENT.
  assert.equal(operatorFailClosed(join(dir, 'failmode'), {}), true)
})

test('6b. any other HTTP status on a never-connected machine proceeds with the notice', async () => {
  for (const [code, text] of [[400, 'Bad Request'], [404, 'Not Found'], [407, 'Proxy Authentication Required'], [429, 'Too Many Requests']]) {
    const home = newHome()
    await withStub(() => status(code), async (gw) => {
      const { out, warn, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
      assert.equal(out.decision, 'allow', String(code))
      assert.equal(deny, undefined)
      // fetch itself fails on a bare 407, so its detail is the transport error.
      assert.equal(warn, notProtectedMessage(code === 407 ? 'fetch failed' : `HTTP ${code} ${text}`))
    })
    assert.equal(existsSync(firstContactPath(home)), false)
    assert.equal(lapseLines(home)[0].posture, 'never-connected')
  }
})

test('6c. the same statuses on a machine that has connected keep unattended tiers blocked', async () => {
  for (const [code, text] of [[404, 'Not Found'], [429, 'Too Many Requests']]) {
    const home = newHome({ firstContact: true })
    await withStub(() => status(code), async (gw) => {
      const result = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
      assert.deepEqual(result, {
        out: {
          decision: 'deny',
          reason: `[ACP] Gateway unreachable (HTTP ${code} ${text}) — background tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`,
        },
        deny: true,
      })
    })
  }
})

test('6d. a 200 that is not a verdict (captive portal HTML) leaves first-contact unset and proceeds with the notice', async () => {
  const home = newHome()
  const portal = () => startStub((req, res) => { res.statusCode = 200; res.setHeader('content-type', 'text/html'); res.end('<html><body>Sign in to the network</body></html>') })
  await withStub(portal, async (gw) => {
    const { out, warn, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(out.decision, 'allow')
    assert.equal(deny, undefined)
    assert.ok(warn.startsWith("[ACP] This machine isn't protected yet"), warn)
  })
  assert.equal(existsSync(firstContactPath(home)), false)
})

test('6e. a 4xx carrying an ACP deny on a never-connected machine is applied as a verdict and marks first contact', async () => {
  for (const code of [429, 403]) {
    const home = newHome()
    await withStub(() => status(code, JSON.stringify({ decision: 'deny', reason: 'rate' })), async (gw) => {
      const { out, warn, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
      assert.equal(deny, true, String(code))
      assert.equal(out.decision, 'deny')
      assert.equal(out.reason, '[ACP] Denied by policy: rate')
      assert.equal(warn, undefined)
    })
    assert.equal(existsSync(firstContactPath(home)), true, String(code))
    assert.equal(existsSync(join(home, '.acp', 'lapse.log')), false)
  }
})

test('6f. a 4xx carrying an ACP ask on a never-connected machine prompts (force_ask) and marks first contact', async () => {
  const home = newHome()
  await withStub(() => status(429, JSON.stringify({ decision: 'ask', reason: 'confirm' })), async (gw) => {
    const { out } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base, { ACP_AGENT_TIER: 'interactive' }))
    assert.equal(out.decision, 'force_ask')
    assert.equal(out.reason, '[ACP] Approval required: confirm')
  })
  assert.equal(existsSync(firstContactPath(home)), true)
})

test('6g. a 4xx block page without a verdict keeps the never-connected notice and writes no first-contact', async () => {
  const blockPage = (code) => () => startStub((req, res) => { res.statusCode = code; res.setHeader('content-type', 'text/html'); res.end('<html><body>Blocked by policy</body></html>') })
  for (const [code, text] of [[429, 'Too Many Requests'], [404, 'Not Found']]) {
    const home = newHome()
    await withStub(blockPage(code), async (gw) => {
      const { out, warn, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
      assert.equal(out.decision, 'allow')
      assert.equal(deny, undefined)
      assert.equal(warn, notProtectedMessage(`HTTP ${code} ${text}`))
    })
    assert.equal(existsSync(firstContactPath(home)), false)
  }
  // A 403 block page is still read as a rejected key, never as never-connected or an answer.
  const home = newHome()
  await withStub(blockPage(403), async (gw) => {
    const { out, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(deny, true)
    assert.ok(out.reason.includes('stays blocked'), out.reason)
  })
  assert.equal(existsSync(firstContactPath(home)), false)
})

test('6h. a JSON 4xx body without deny/ask (or a verdict on a 5xx) is not a verdict', async () => {
  for (const [code, body] of [[429, { decision: 'allow' }], [429, { error: 'rate_limited' }], [503, { decision: 'deny' }]]) {
    const home = newHome()
    await withStub(() => status(code, JSON.stringify(body)), async (gw) => {
      const { out } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
      assert.equal(out.decision, 'allow', `${code} ${JSON.stringify(body)}`)
    })
    assert.equal(existsSync(firstContactPath(home)), false)
  }
})

test('11. never connected but the call cannot be logged: unattended tiers blocked as today', async () => {
  const home = newHome()
  mkdirSync(join(home, '.acp', 'lapse.log'))
  await withStub(dead, async (gw) => {
    const { out, warn, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(deny, true)
    assert.ok(out.reason.includes('stays blocked'), out.reason)
    assert.equal(warn, undefined)
  })
})

test('11b. never connected but ~/.acp is not writable: unattended tiers blocked, interactive gets the outage warning', async (t) => {
  if (process.platform === 'win32' || process.getuid?.() === 0) { t.diagnostic('directory permissions not enforced here; covered by 11'); return }
  const home = newHome()
  const dir = join(home, '.acp')
  writeFileSync(join(dir, 'lapse.log'), '')
  chmodSync(join(dir, 'lapse.log'), 0o666)
  chmodSync(dir, 0o555)
  try {
    await withStub(dead, async (gw) => {
      const bg = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
      assert.equal(bg.deny, true)
      assert.ok(bg.out.reason.includes('stays blocked'), bg.out.reason)
      const it = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base, { ACP_AGENT_TIER: 'interactive' }))
      assert.equal(it.out.decision, 'allow')
      assert.ok(it.warn.includes('UNGOVERNED'), it.warn)
      assert.ok(!it.warn.includes("isn't protected yet"), it.warn)
    })
  } finally {
    chmodSync(dir, 0o755)
  }
  assert.equal(existsSync(firstContactPath(home)), false)
})

test('9b. interactive outage on a connected machine writes its lapse line under the hook environment home', async () => {
  const home = newHome({ firstContact: true })
  await withStub(dead, async (gw) => {
    const { out, warn } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base, { ACP_AGENT_TIER: 'interactive' }))
    assert.equal(out.decision, 'allow')
    assert.ok(warn.includes('UNGOVERNED'), warn)
  })
  const lines = lapseLines(home)
  assert.equal(lines.length, 1)
  assert.equal(lines[0].tier, 'interactive')
  assert.equal(lines[0].posture, undefined)
})

test('9. interactive tier, never connected: allow with the not-protected notice, not the outage warning', async () => {
  const home = newHome()
  await withStub(dead, async (gw) => {
    const { out, warn } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base, { ACP_AGENT_TIER: 'interactive' }))
    assert.equal(out.decision, 'allow')
    assert.ok(warn.includes("isn't protected yet"), warn)
    assert.ok(!warn.includes('UNGOVERNED'), warn)
  })
})

test('10. first-contact that is not a plain file still reads as connected', async () => {
  const home = newHome()
  mkdirSync(firstContactPath(home))
  await withStub(dead, async (gw) => {
    const { out, deny } = await decide(payload(), 'pre_tool_use', makeEnv(home, gw.base))
    assert.equal(deny, true)
    assert.equal(out.decision, 'deny')
  })
})

test('10b. an lstat error other than ENOENT reads as connected', () => {
  const home = newHome()
  const dir = join(home, '.acp')
  assert.equal(neverConnected(dir), true)
  // <dir> is a plain file, so lstat of <dir>/first-contact fails with ENOTDIR.
  const notADir = join(dir, 'plain-file')
  writeFileSync(notADir, 'x')
  assert.equal(neverConnected(notADir), false)
})

test('notice names the certificate cause when the detail shows one', () => {
  const plain = notProtectedMessage('fetch failed: ECONNREFUSED')
  assert.ok(plain.startsWith("[ACP] This machine isn't protected yet: ACP has never been reached from here (fetch failed: ECONNREFUSED). "))
  assert.ok(plain.includes('This call was not checked by ACP; it is listed in ~/.acp/lapse.log. '))
  assert.ok(plain.endsWith('then re-run the installer.'))
  assert.ok(!plain.includes('certificate'))
  assert.ok(notProtectedMessage('fetch failed: SELF_SIGNED_CERT_IN_CHAIN').includes("pick up your company's certificate"))
})

test('failureDetail adds the system error code to a bare message', () => {
  assert.equal(failureDetail(Object.assign(new Error('fetch failed'), { cause: { code: 'SELF_SIGNED_CERT_IN_CHAIN' } }), 't'), 'fetch failed: SELF_SIGNED_CERT_IN_CHAIN')
  assert.equal(failureDetail(Object.assign(new Error('x (ENOTFOUND)'), { cause: { code: 'ENOTFOUND' } }), 't'), 'x (ENOTFOUND)')
  assert.equal(failureDetail(Object.assign(new Error('aborted'), { name: 'AbortError' }), 'request timed out'), 'request timed out')
  assert.equal(failureDetail(undefined, 't'), 'network error')
})
