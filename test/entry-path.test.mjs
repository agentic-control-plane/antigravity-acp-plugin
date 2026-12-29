// The hook must answer however its path is spelled. Antigravity reads an empty
// answer as "proceed", so a hook that does not recognise itself as the entry
// script lets every call run unchecked.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createServer } from 'node:http'
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HOOK = fileURLToPath(new URL('../hook.mjs', import.meta.url))

/** A real (symlink-free) scratch folder: on macOS tmpdir() is itself behind a symlink. */
function scratch(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'agy-entry-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function install(dir) {
  mkdirSync(dir, { recursive: true })
  copyFileSync(HOOK, join(dir, 'hook.mjs'))
  return join(dir, 'hook.mjs')
}

/** 'junction' is what Windows allows without elevation; other systems ignore it. */
function linkedDir(root) {
  install(join(root, 'real'))
  symlinkSync(join(root, 'real'), join(root, 'link'), 'junction')
  return join(root, 'link', 'hook.mjs')
}

/** Run the hook as Antigravity does, against a gateway that denies. */
async function preToolUse(t, root, hookPath, nodeArgs = []) {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ decision: 'deny', reason: 'entry-test' }))
    })
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  t.after(() => { server.closeAllConnections?.(); server.close() })
  const home = join(root, 'home')
  mkdirSync(home, { recursive: true })
  const env = {
    PATH: process.env.PATH,
    HOME: home,
    USERPROFILE: home,
    ACP_BEARER_TOKEN: 'gsk_test',
    ACP_GOVERN_BASE: `http://127.0.0.1:${server.address().port}`,
  }
  const child = spawn(process.execPath, [...nodeArgs, hookPath, 'pre_tool_use'], { env })
  let stdout = ''
  child.stdout.on('data', (c) => { stdout += c })
  child.stderr.resume()
  child.stdin.end(JSON.stringify({ conversationId: 'entry', toolCall: { name: 'run_command', args: { CommandLine: 'pwd' } } }))
  const code = await new Promise((r) => child.on('close', r))
  return { code, stdout }
}

function assertAnswered({ code, stdout }) {
  assert.equal(code, 0)
  assert.notEqual(stdout, '', 'the hook printed nothing')
  assert.deepEqual(JSON.parse(stdout), { decision: 'deny', reason: '[ACP] Denied by policy: entry-test' })
}

test('answers from a plain folder', async (t) => {
  const root = scratch(t)
  assertAnswered(await preToolUse(t, root, install(join(root, 'plain'))))
})

test('answers from a folder with a space in its name', async (t) => {
  const root = scratch(t)
  assertAnswered(await preToolUse(t, root, install(join(root, 'with space'))))
})

test('answers through a symlinked folder', async (t) => {
  const root = scratch(t)
  assertAnswered(await preToolUse(t, root, linkedDir(root)))
})

test('answers through a symlinked folder when Node keeps the symlink path', async (t) => {
  const root = scratch(t)
  assertAnswered(await preToolUse(t, root, linkedDir(root), ['--preserve-symlinks-main']))
})

test('importing the hook does not run it', async (t) => {
  const root = scratch(t)
  const hook = install(join(root, 'with space'))
  const { isEntryPoint } = await import('../hook.mjs')
  assert.equal(isEntryPoint(new URL('../hook.mjs', import.meta.url).href, fileURLToPath(import.meta.url)), false)
  assert.equal(isEntryPoint(new URL('../hook.mjs', import.meta.url).href, undefined), false)
  assert.equal(isEntryPoint(new URL('../hook.mjs', import.meta.url).href, hook), false)
})

test('matches a Windows-style path against its file URL', async () => {
  const { isEntryPoint } = await import('../hook.mjs')
  // Windows path rules on any system; no such file exists, so nothing is resolved on disk.
  const windows = {
    toPath: (url) => decodeURIComponent(new URL(url).pathname).slice(1).replaceAll('/', '\\'),
    realpath: (p) => p,
  }
  const url = 'file:///C:/Users/Ada%20Lovelace/.acp/hooks/antigravity/hook.mjs'
  assert.equal(isEntryPoint(url, 'C:\\Users\\Ada Lovelace\\.acp\\hooks\\antigravity\\hook.mjs', windows), true)
  assert.equal(isEntryPoint(url, 'C:\\Users\\Ada Lovelace\\other.mjs', windows), false)
})

test('a path that cannot be resolved on disk is still compared', async () => {
  const { isEntryPoint } = await import('../hook.mjs')
  const realpath = () => { throw new Error('EPERM') }
  const url = new URL('../hook.mjs', import.meta.url).href
  assert.equal(isEntryPoint(url, HOOK, { realpath }), true)
  assert.equal(isEntryPoint(url, `${HOOK}.other`, { realpath }), false)
})
