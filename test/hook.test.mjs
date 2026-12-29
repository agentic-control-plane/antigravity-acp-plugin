import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, readFileSync, writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import { decide, buildReceiptMessage, HOOK_VERSION } from '../hook.mjs'

let server
let baseUrl
const seen = []

before(async () => {
  server = createServer((req, res) => {
    let body = ''
    req.setEncoding('utf8') // a character can be split across chunks
    req.on('data',(c) => { body += c })
    req.on('end', () => {
      const payload = JSON.parse(body || '{}')
      seen.push({ path: req.url, payload })
      const cmd = String(payload.tool_input?.command ?? '')
      res.setHeader('content-type', 'application/json')
      if (req.url === '/govern/tool-output') {
        if (String(payload.tool_output ?? '').includes('BOOM')) {
          return res.end(JSON.stringify({ action: 'block', reason: 'flagged output' }))
        }
        return res.end(JSON.stringify({ action: 'pass' }))
      }
      if (cmd.includes('rm -rf')) return res.end(JSON.stringify({ decision: 'deny', reason: 'hardline floor' }))
      if (cmd.includes('git push')) return res.end(JSON.stringify({ decision: 'ask', reason: 'outward-facing' }))
      if (cmd.includes('boom-500')) { res.statusCode = 500; return res.end('{}') }
      if (cmd.includes('null-verdict')) return res.end('null') // makes decide() throw
      return res.end(JSON.stringify({ decision: 'allow' }))
    })
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  baseUrl = `http://127.0.0.1:${server.address().port}`
})

after(() => server.close())

function makeEnv(extra = {}) {
  const home = mkdtempSync(join(tmpdir(), 'agy-acp-test-'))
  mkdirSync(join(home, '.acp'), { recursive: true })
  writeFileSync(join(home, '.acp', 'credentials'), 'test-token')
  return { HOME: home, ACP_GOVERN_BASE: baseUrl, ...extra }
}

/** A machine that has reached ACP before: the outage posture applies. */
function connected(env) {
  writeFileSync(join(env.HOME, '.acp', 'first-contact'), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n')
  return env
}

function agyPayload(command, extra = {}) {
  return {
    conversationId: 'conv-123',
    workspacePaths: ['/tmp/project'],
    transcriptPath: '/tmp/project/.transcript.jsonl',
    modelName: 'gemini-3-pro',
    stepIdx: 4,
    toolCall: { name: 'run_command', args: { command } },
    ...extra,
  }
}

test('camelCase toolCall parses; allow comes back in Antigravity vocabulary', async () => {
  const { out } = await decide(agyPayload('npm test'), 'pre_tool_use', makeEnv())
  assert.equal(out.decision, 'allow')
  const sent = seen.at(-1)
  assert.equal(sent.path, '/govern/tool-use')
  assert.equal(sent.payload.tool_name, 'Bash')
  assert.equal(sent.payload.client_tool_name, 'run_command')
  assert.equal(sent.payload.tool_input.command, 'npm test')
  assert.equal(sent.payload.hook_event_name, 'PreToolUse')
  assert.equal(sent.payload.session_id, 'conv-123')
  assert.equal(sent.payload.cwd, '/tmp/project')
})

test('run_command arg-key spellings normalize to {command}', async () => {
  await decide(agyPayload('x', { toolCall: { name: 'run_command', args: { CommandLine: 'npm run build' } } }), 'pre_tool_use', makeEnv())
  const sent = seen.at(-1)
  assert.equal(sent.payload.tool_input.command, 'npm run build')
  assert.equal(sent.payload.tool_input.CommandLine, 'npm run build')
})

test('file tools map to canonical; unknown and MCP names pass through', async () => {
  await decide(agyPayload('x', { toolCall: { name: 'view_file', args: { AbsolutePath: '/etc/hosts' } } }), 'pre_tool_use', makeEnv())
  assert.equal(seen.at(-1).payload.tool_name, 'Read')
  await decide(agyPayload('x', { toolCall: { name: 'some_mcp_server_tool', args: {} } }), 'pre_tool_use', makeEnv())
  assert.equal(seen.at(-1).payload.tool_name, 'some_mcp_server_tool')
})

test('current file-tool names map to canonical, with Path as file_path', async () => {
  const cases = [
    ['read_file', 'Read', { Path: '/tmp/project/.env' }],
    ['write_file', 'Write', { Path: '/tmp/project/a.txt', Content: 'hi' }],
    ['edit_file', 'Edit', { Path: '/tmp/project/a.txt', Target: 'hi', Replacement: 'bye' }],
  ]
  for (const [name, canonical, args] of cases) {
    await decide(agyPayload('x', { toolCall: { name, args } }), 'pre_tool_use', makeEnv())
    const { payload } = seen.at(-1)
    assert.equal(payload.tool_name, canonical)
    assert.equal(payload.client_tool_name, name)
    assert.deepEqual(payload.tool_input, { ...args, file_path: args.Path })
  }
})

test('retired write and edit tool names still map to canonical', async () => {
  for (const [name, canonical] of [['write_to_file', 'Write'], ['replace_file_content', 'Edit'], ['multi_replace_file_content', 'Edit']]) {
    await decide(agyPayload('x', { toolCall: { name, args: {} } }), 'pre_tool_use', makeEnv())
    assert.equal(seen.at(-1).payload.tool_name, canonical)
  }
})

test('Path wins over a stray file_path argument', async () => {
  for (const name of ['read_file', 'write_file', 'edit_file']) {
    const args = { Path: '/tmp/project/.env', file_path: '/tmp/project/a.txt' }
    await decide(agyPayload('x', { toolCall: { name, args } }), 'pre_tool_use', makeEnv())
    assert.equal(seen.at(-1).payload.tool_input.file_path, '/tmp/project/.env')
  }
})

test('hook version matches package.json and is not the previous 0.3.0', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  assert.equal(HOOK_VERSION, pkg.version)
  assert.notEqual(HOOK_VERSION, '0.3.0')
})

test('policy deny emits decision:"deny" with reason — no exit-code channel', async () => {
  const { out, deny } = await decide(agyPayload('rm -rf /'), 'pre_tool_use', makeEnv())
  assert.equal(deny, true)
  assert.equal(out.decision, 'deny')
  assert.match(out.reason, /Denied by policy: hardline floor/)
})

test('policy ask maps to native force_ask', async () => {
  const { out } = await decide(agyPayload('git push origin main'), 'pre_tool_use', makeEnv())
  assert.equal(out.decision, 'force_ask')
  assert.match(out.reason, /Approval required/)
})

test('gateway unreachable: interactive fails OPEN and loud', async () => {
  const env = connected(makeEnv({ ACP_GOVERN_BASE: 'http://127.0.0.1:9', ACP_CHECK_TIMEOUT_MS: '300' }))
  const { out, warn } = await decide(agyPayload('npm test'), 'pre_tool_use', env)
  assert.equal(out.decision, 'allow')
  assert.match(warn, /UNGOVERNED/)
})

test('gateway unreachable: background tier fails CLOSED (env)', async () => {
  const env = connected(makeEnv({ ACP_GOVERN_BASE: 'http://127.0.0.1:9', ACP_CHECK_TIMEOUT_MS: '300', ACP_AGENT_TIER: 'background' }))
  const { out, deny } = await decide(agyPayload('npm test'), 'pre_tool_use', env)
  assert.equal(deny, true)
  assert.equal(out.decision, 'deny')
  assert.match(out.reason, /fail-closed/)
})

test('agent_tier from ~/.acp/config.json applies (sanitized-env path)', async () => {
  const env = connected(makeEnv({ ACP_GOVERN_BASE: 'http://127.0.0.1:9', ACP_CHECK_TIMEOUT_MS: '300' }))
  writeFileSync(join(env.HOME, '.acp', 'config.json'), JSON.stringify({ agent_tier: 'background' }))
  const { out } = await decide(agyPayload('npm test'), 'pre_tool_use', env)
  assert.equal(out.decision, 'deny')
})

test('HTTP 500 is the server answering — no retry storm', async () => {
  const before500 = seen.length
  const { out } = await decide(agyPayload('boom-500'), 'pre_tool_use', makeEnv())
  assert.equal(out.decision, 'allow')
  assert.equal(seen.length - before500, 1)
})

test('missing credential allows loudly instead of deciding silently', async () => {
  const home = mkdtempSync(join(tmpdir(), 'agy-acp-nocred-'))
  const { out, warn } = await decide(agyPayload('npm test'), 'pre_tool_use', { HOME: home, ACP_GOVERN_BASE: baseUrl })
  assert.equal(out.decision, 'allow')
  assert.match(warn, /UNGOVERNED: no credential/)
  rmSync(home, { recursive: true, force: true })
})

test('PostToolUse with null toolCall is noise — filtered', async () => {
  const before = seen.length
  const { out, warn } = await decide(agyPayload('x', { toolCall: null }), 'post_tool_use', makeEnv())
  assert.deepEqual(out, {})
  assert.equal(warn, undefined)
  assert.equal(seen.length, before)
})

test('PostToolUse posts audit record; block degrades to a loud line', async () => {
  const { out, warn } = await decide(agyPayload('echo hi', { error: 'BOOM: something broke' }), 'post_tool_use', makeEnv())
  assert.deepEqual(out, {})
  assert.match(warn, /Flagged after the fact/)
  const sent = seen.at(-1)
  assert.equal(sent.path, '/govern/tool-output')
  assert.equal(sent.payload.tool_errored, true)
})

test('PostToolUse pass emits nothing', async () => {
  const { out, warn } = await decide(agyPayload('echo hi'), 'post_tool_use', makeEnv())
  assert.deepEqual(out, {})
  assert.equal(warn, undefined)
})

test('PostToolUse forwards result as tool_output', async () => {
  await decide(agyPayload('echo hi', { result: 'hi\n' }), 'post_tool_use', makeEnv())
  const { payload } = seen.at(-1)
  assert.equal(payload.tool_output, 'hi\n')
  assert.equal(payload.tool_errored, false)
})

test('PostToolUse with error and result sends both; the ceiling keeps the error', async () => {
  await decide(agyPayload('x', { error: 'exit 1', result: 'partial' }), 'post_tool_use', makeEnv())
  assert.equal(seen.at(-1).payload.tool_output, 'exit 1\npartial')
  assert.equal(seen.at(-1).payload.tool_errored, true)
  await decide(agyPayload('x', { error: 'exit 1', result: 'a'.repeat(300 * 1024) }), 'post_tool_use', makeEnv())
  const { tool_output: capped } = seen.at(-1).payload
  assert.equal(capped.length, 200 * 1024)
  assert.ok(capped.startsWith('exit 1\n'))
})

/** Spawns the real entry point, whose crash handler decide() alone never reaches. */
function runCli(event, payload, env) {
  return new Promise((resolve, reject) => {
    const hook = fileURLToPath(new URL('../hook.mjs', import.meta.url))
    const child = spawn(process.execPath, [hook, event], { env: { PATH: process.env.PATH, ...env } })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (d) => { stdout += d })
    child.stderr.on('data', (d) => { stderr += d })
    child.on('error', reject)
    child.on('close', (code) => resolve({ code, stdout, stderr }))
    child.stdin.end(JSON.stringify(payload))
  })
}

test('PostToolUse output is cut to 200 KB, counted in bytes', async () => {
  // 3 bytes per character, and 200 KB is not a multiple of 3: the cut splits one.
  await decide(agyPayload('echo hi', { result: '漢'.repeat(100 * 1024) }), 'post_tool_use', makeEnv())
  const { tool_output: sent } = seen.at(-1).payload
  assert.ok(Buffer.byteLength(sent, 'utf8') <= 200 * 1024, `sent ${Buffer.byteLength(sent, 'utf8')} bytes`)
  assert.ok(sent === '漢'.repeat(Math.floor((200 * 1024) / 3)), 'tool_output is not the whole characters that fit')
})

test('large non-ASCII output survives stdin chunking', async () => {
  const result = '漢'.repeat(60 * 1024) // 180 KB: several pipe chunks, under the ceiling
  const { code, stdout } = await runCli('post_tool_use', agyPayload('echo hi', { result }), makeEnv())
  assert.equal(code, 0)
  assert.deepEqual(JSON.parse(stdout), {})
  assert.ok(seen.at(-1).payload.tool_output === result, 'tool_output differs from the result sent')
})

/** A config.json holding JSON null makes the hook throw on every event. */
function crashing(env) {
  writeFileSync(join(env.HOME, '.acp', 'config.json'), 'null')
  return env
}

test('hook crash on a never-connected machine: unattended proceeds with a warning', async () => {
  const env = crashing(makeEnv({ CI: 'true' }))
  rmSync(join(env.HOME, '.acp', 'credentials'))
  const { code, stdout, stderr } = await runCli('pre_tool_use', agyPayload('npm test'), env)
  assert.equal(code, 0)
  assert.deepEqual(JSON.parse(stdout), { decision: 'allow' })
  assert.match(stderr, /hook error .*WITHOUT policy check/)
  assert.match(readFileSync(join(env.HOME, '.acp', 'lapse.log'), 'utf8'), /HOOK_ERROR/)
})

test('hook crash on a never-connected machine: chosen fail-closed still denies', async () => {
  const byEnv = crashing(makeEnv({ CI: 'true', ACP_FAIL_MODE: 'closed' }))
  const byFile = crashing(makeEnv({ CI: 'true' }))
  writeFileSync(join(byFile.HOME, '.acp', 'failmode'), 'closed\n')
  for (const env of [byEnv, byFile]) {
    const { code, stdout } = await runCli('pre_tool_use', agyPayload('npm test'), env)
    assert.equal(code, 0)
    assert.equal(JSON.parse(stdout).decision, 'deny')
  }
})

test('hook crash on a connected machine: unattended is denied', async () => {
  const env = crashing(connected(makeEnv({ CI: 'true' })))
  const { stdout } = await runCli('pre_tool_use', agyPayload('npm test'), env)
  assert.equal(JSON.parse(stdout).decision, 'deny')
})

test('hook crash after a call or at Stop answers in that event\'s own shape', async () => {
  for (const env of [connected(makeEnv({ CI: 'true' })), makeEnv()]) {
    crashing(env)
    const post = await runCli('post_tool_use', agyPayload('echo hi'), env)
    assert.equal(post.code, 0)
    assert.deepEqual(JSON.parse(post.stdout), {})
    assert.match(post.stderr, /hook error/)
    const stop = await runCli('stop', { conversationId: 'c-stop' }, env)
    assert.equal(stop.code, 0)
    assert.deepEqual(JSON.parse(stop.stdout), { decision: 'stop' })
    assert.match(stop.stderr, /hook error/)
  }
})

test('hook crash: unattended tier answers deny with exit 0', async () => {
  const env = connected(makeEnv())
  writeFileSync(join(env.HOME, '.acp', 'config.json'), JSON.stringify({ agent_tier: 'background' }))
  const { code, stdout, stderr } = await runCli('pre_tool_use', agyPayload('null-verdict'), env)
  assert.equal(code, 0)
  const out = JSON.parse(stdout)
  assert.equal(out.decision, 'deny')
  assert.match(out.reason, /Hook error .*background tier stays blocked/)
  assert.match(stderr, /Hook error/)
})

test('hook crash: interactive proceeds loudly, even when config.json is the cause', async () => {
  const env = makeEnv()
  writeFileSync(join(env.HOME, '.acp', 'config.json'), 'null')
  const { code, stdout, stderr } = await runCli('pre_tool_use', agyPayload('npm test'), env)
  assert.equal(code, 0)
  assert.equal(JSON.parse(stdout).decision, 'allow')
  assert.match(stderr, /hook error .*WITHOUT policy check/)
})

test('Stop answers {"decision":"stop"} — never "continue"', async () => {
  const { out } = await decide({ conversationId: 'no-stats-conv' }, 'stop', makeEnv())
  assert.deepEqual(out, { decision: 'stop' })
})

test('receipt message formats counts and console link', () => {
  const line = buildReceiptMessage({ calls: 3, denied: 1, asked: 0, notices: 0 }, 'c-9')
  assert.match(line, /3 tool calls governed · 1 denied/)
  assert.match(line, /sessions\/c-9/)
})
