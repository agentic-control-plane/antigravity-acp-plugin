#!/usr/bin/env node
/**
 * Agentic Control Plane hook for Google Antigravity (agy — CLI, IDE, and app).
 *
 * Antigravity hooks are one-shot shell commands: the harness invokes the
 * command per lifecycle event with a camelCase JSON payload on stdin and
 * reads a decision from stdout. The payload does NOT name its event, so the
 * registration in hooks/acp.json passes it as the first CLI argument:
 *
 *   hook.mjs pre_tool_use   -> POST {ACP_GOVERN}/govern/tool-use
 *   hook.mjs post_tool_use  -> POST {ACP_GOVERN}/govern/tool-output (audit)
 *   hook.mjs stop           -> session receipt
 *
 * OUTPUT CONTRACT (official docs antigravity.google/docs/hooks/ + binary
 * strings of agy 1.1.21, 2026-08-26):
 *   - PreToolUse parses top-level `decision`: "allow" | "deny" | "ask" |
 *     "force_ask" | "deny_unless_prior_grant" (+ optional `reason`,
 *     `permissionOverrides`). Unknown values are an "unknown pre-tool hook
 *     decision" error; empty decisions are tolerated (changelog 1.1.x).
 *   - There is NO exit-code deny channel. The docs (2026-12-28) say a failing
 *     user or workspace hook (crash, timeout, non-zero exit) is logged and
 *     ignored, so the call RUNS; only organization-required PreToolUse hooks
 *     fail closed. Earlier builds blocked the call instead. This hook
 *     therefore ALWAYS exits 0 and encodes every outcome, including its own
 *     crash handling, as JSON on stdout.
 *   - Stop parses `decision`: "continue" re-enters the loop; anything else
 *     allows the stop. We emit {"decision":"stop"} — a receipt must never
 *     hold an agent hostage.
 *
 * ASK MAPPING: Antigravity is the first harness we integrate with a native
 * ask in the hook vocabulary. An ACP `ask` verdict maps to `force_ask` —
 * it prompts the human and deliberately ignores cached "Always Allow"
 * grants, so a local allow rule cannot outrank an ACP ask (the caveat we
 * document on Grok Build does not exist here). In headless mode (`-p`),
 * Antigravity soft-denies unobtainable approvals itself — the empty chair
 * resolves to deny natively, with a stderr notice.
 *
 * PostToolUse carries `toolCall`, `error` and, per the current docs, `result`
 * (the tool's text output). Both strings go to the post-hoc call for scanning
 * and audit. Older builds send no `result`; there the call is an
 * audit/completion record only.
 *
 * Unreachability posture (never-brick): interactive
 * sessions fail OPEN with a loud UNGOVERNED warning and a ~/.acp/lapse.log
 * entry; unattended tiers fail CLOSED — nobody is watching, so the block is
 * the safety net. Antigravity runs hooks with a sanitized environment, so
 * unattended fleets should pin `agent_tier` in ~/.acp/config.json rather
 * than rely on env vars reaching the hook.
 * A machine that has never had an answer from ACP (no ~/.acp/first-contact)
 * proceeds on every tier with a rate-limited "not protected yet" notice and a
 * lapse.log line, unless the operator chose to fail closed. After the first
 * answer the posture above applies unchanged; a rejected key (401/403) always
 * gets it.
 */

import { accessSync, appendFileSync, mkdirSync, readFileSync, writeFileSync, unlinkSync, lstatSync, statSync, openSync, fstatSync, closeSync, writeSync, fchmodSync, renameSync, realpathSync, constants } from 'node:fs'
import { homedir } from 'node:os'
import { join, isAbsolute } from 'node:path'
import { fileURLToPath } from 'node:url'

// acp-net:begin
// Network route for calls to ACP.
//
// Default: the platform fetch, untouched. Only when a proxy or an extra CA
// file is configured does a request leave through the code below: an
// HTTPS-over-CONNECT tunnel built from node:http and node:tls (no
// dependencies), loaded lazily so the default path pays nothing for it.
//
// Sources, in order:
//   1. HTTPS_PROXY / https_proxy (NO_PROXY / no_proxy is honoured)
//   2. ~/.acp/network.json, written by the installer:
//      { "proxy": "http://host:port" | null, "caFile": "<abs path>" | null,
//        "source": "...", "writtenAt": "<ISO time>" }
// NODE_EXTRA_CA_CERTS is honoured by Node itself. When network.json names a
// caFile, its certificates are trusted in addition to Node's roots (and the
// NODE_EXTRA_CA_CERTS file, which Node drops once a custom list is passed).
//
// Proxy timing. The proxy gets NET_PROXY_CONNECT_MS to accept the TCP
// connection (a laptop that left the office network still has the office
// proxy in network.json, and fails here fast). Once connected, it may take
// until NET_PROXY_ANSWER_SHARE of the caller's budget, counted from the start
// of the request, to answer the CONNECT; the rest is left for one direct
// attempt. The caller's abort signal still bounds everything.
//
// Failed-proxy memory. The hook is a new process for every tool call, so the
// memory is a small file, ~/.acp/proxy-skip.json (owner-only, best-effort).
// After a proxy failure, if ACP itself answered the direct attempt (a 2xx, or
// an error whose body has ACP's JSON shape), later calls skip that proxy and
// go direct for NET_PROXY_SKIP_MS. Any other direct outcome ends the skip.
// A change to network.json ends it too.

// How long the proxy gets to accept the TCP connection before the request
// goes direct instead.
const NET_PROXY_CONNECT_MS = 1000;
// Once connected, the proxy has until this share of the caller's budget
// (from the start of the request) to answer the CONNECT.
const NET_PROXY_ANSWER_SHARE = 0.5;
// The budget assumed when a caller passes none: the per-request timeout most
// of the hook's calls to ACP use.
const NET_DEFAULT_BUDGET_MS = 4000;
// After a proxy failure, when ACP answered the direct attempt, go direct for this long.
const NET_PROXY_SKIP_MS = 60_000;
const NET_SKIP_FILE = "proxy-skip.json";
const NET_SKIP_MAX_BYTES = 4096;
// An error body longer than this is not read for ACP's JSON shape.
const NET_SHAPE_MAX_BYTES = 64 * 1024;

// A CA file larger than this is not read: a certificate bundle is far
// smaller, and a synchronous read of a huge file or a device would stall
// the hook past its own timeout.
const NET_CA_MAX_BYTES = 4 * 1024 * 1024;

function netAbortError() {
  const e = new Error("This operation was aborted");
  e.name = "AbortError";
  return e;
}

function netBareHost(hostname) {
  return String(hostname).toLowerCase().replace(/^\[|\]$/g, "");
}

// "http://user:pass@host:port" -> { host, port, auth, label }, or null when
// empty, malformed, or not an http:// proxy. `label` never carries credentials.
export function parseProxy(raw) {
  if (typeof raw !== "string" || raw.trim() === "") return null;
  const text = raw.trim();
  try {
    const u = new URL(text.includes("://") ? text : `http://${text}`);
    if (u.protocol !== "http:" || !u.hostname) return null;
    const host = netBareHost(u.hostname);
    const port = Number(u.port) || 80;
    const auth = u.username
      ? "Basic " + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")
      : null;
    return { host, port, auth, label: `${host}:${port}` };
  } catch {
    return null;
  }
}

// NO_PROXY: comma-separated; "*" matches everything; an entry matches the
// host itself and its subdomains; an optional ":port" must match too.
export function noProxyMatch(hostname, port, noProxy) {
  if (typeof noProxy !== "string" || noProxy.trim() === "") return false;
  const host = netBareHost(hostname);
  for (const part of noProxy.split(",")) {
    let entry = part.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    let entryPort = "";
    const m = entry.match(/^([^:]*|\[.*\]):(\d+)$/);
    if (m) { entry = m[1]; entryPort = m[2]; }
    entry = netBareHost(entry).replace(/^\*?\./, "");
    if (!entry) continue;
    if (entryPort && entryPort !== String(port)) continue;
    if (host === entry || host.endsWith(`.${entry}`)) return true;
  }
  return false;
}

// ~/.acp/network.json -> { proxy, caFile }. Anything unexpected (missing,
// not a regular file, bad JSON, relative caFile) reads as "not configured".
export function readNetworkFile(dir) {
  try {
    const p = join(dir, "network.json");
    if (!lstatSync(p).isFile()) return { proxy: null, caFile: null };
    const j = JSON.parse(readFileSync(p, "utf8"));
    if (!j || typeof j !== "object" || Array.isArray(j)) return { proxy: null, caFile: null };
    return {
      proxy: typeof j.proxy === "string" && j.proxy.trim() ? j.proxy.trim() : null,
      caFile: typeof j.caFile === "string" && isAbsolute(j.caFile) ? j.caFile : null,
    };
  } catch {
    return { proxy: null, caFile: null };
  }
}

function netPickEnv(env, names) {
  for (const n of names) {
    const v = env?.[n];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

// -> { proxy: {host,port,auth,label} | null, noProxy, caFile, extraCaFile, dir }
export function resolveNetwork(env = process.env, dir = join(homedir(), ".acp")) {
  const file = readNetworkFile(dir);
  return {
    proxy: parseProxy(netPickEnv(env, ["HTTPS_PROXY", "https_proxy"])) ?? parseProxy(file.proxy ?? ""),
    noProxy: netPickEnv(env, ["NO_PROXY", "no_proxy"]),
    caFile: file.caFile,
    extraCaFile: netPickEnv(env, ["NODE_EXTRA_CA_CERTS"]) || null,
    dir,
  };
}

// null = use the platform fetch exactly as before. Otherwise the route for
// this URL: { proxy | null, caFile | null, extraCaFile, host, port, path, dir }.
export function routeFor(url, net) {
  let u;
  try { u = new URL(String(url)); } catch { return null; }
  if (u.protocol !== "https:" || !net) return null;
  const port = Number(u.port) || 443;
  const proxy = net.proxy && !noProxyMatch(u.hostname, port, net.noProxy) ? net.proxy : null;
  if (!proxy && !net.caFile) return null;
  return {
    proxy, caFile: net.caFile ?? null, extraCaFile: net.extraCaFile ?? null,
    host: netBareHost(u.hostname), port, path: `${u.pathname}${u.search}`,
    dir: net.dir ?? null,
  };
}

async function netLoadCa(route) {
  if (!route.caFile) return undefined; // Node's own trust list, NODE_EXTRA_CA_CERTS included
  const tls = await import("node:tls");
  const ca = [...tls.rootCertificates];
  for (const f of [route.extraCaFile, route.caFile]) {
    if (!f) continue;
    try {
      // Regular files of bundle size only (symlinks followed): never a FIFO or device.
      const st = statSync(f);
      if (!st.isFile() || st.size > NET_CA_MAX_BYTES) continue;
      ca.push(readFileSync(f, "utf8"));
    } catch { /* unreadable: keep the rest */ }
  }
  return ca;
}

// Identifies the network.json in force: a skip recorded under another one
// does not apply.
function netFileKey(dir) {
  try {
    const s = lstatSync(join(dir, "network.json"));
    return `${s.mtimeMs}:${s.size}:${s.ino}`;
  } catch {
    return "none";
  }
}

// True when the proxy-skip file says to go direct past `label` at time `now`.
// Only a small regular file is read (no symlink, FIFO or device). Never throws.
function netSkipActive(dir, label, now) {
  if (!dir) return false;
  let fd = null;
  try {
    const p = join(dir, NET_SKIP_FILE);
    if (!lstatSync(p).isFile()) return false;
    fd = openSync(p, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > NET_SKIP_MAX_BYTES) return false;
    const j = JSON.parse(readFileSync(fd, "utf8"));
    return !!j && j.proxy === label && j.network === netFileKey(dir) &&
      typeof j.until === "number" && now < j.until && j.until - now <= NET_PROXY_SKIP_MS;
  } catch {
    return false;
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
  }
}

// Records the skip, owner-only. Written to a new temp file in the same
// directory (O_EXCL, so nothing planted there is opened) and renamed over
// the target, so a link at the target is replaced, never written through.
// Best-effort: a failure leaves no skip and removes the temp file. Never throws.
function netSkipStart(dir, label, now) {
  if (!dir) return;
  let fd = null;
  let tmp = null;
  try {
    tmp = join(dir, `${NET_SKIP_FILE}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`);
    fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try { fchmodSync(fd, 0o600); } catch { /* best-effort */ }
    writeSync(fd, JSON.stringify({ proxy: label, until: now + NET_PROXY_SKIP_MS, network: netFileKey(dir) }));
    closeSync(fd);
    fd = null;
    renameSync(tmp, join(dir, NET_SKIP_FILE));
    tmp = null;
  } catch {
    /* best-effort */
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
    if (tmp !== null) try { unlinkSync(tmp); } catch { /* never created */ }
  }
}

function netSkipEnd(dir) {
  if (!dir) return;
  try { unlinkSync(join(dir, NET_SKIP_FILE)); } catch { /* none to end */ }
}

// True when a direct answer came from ACP: a 2xx, or a body that is a JSON
// object with `ok` false or a string `reason`, `error` or `code`. Reads at
// most NET_SHAPE_MAX_BYTES of a clone (more = not ACP's), so the caller
// still gets the whole body. Never throws.
async function netFromAcp(res) {
  if (res.ok) return true;
  let reader = null;
  try {
    if (Number(res.headers.get("content-length")) > NET_SHAPE_MAX_BYTES) return false;
    const body = res.clone().body;
    if (!body) return false;
    reader = body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > NET_SHAPE_MAX_BYTES) return false;
      chunks.push(value);
    }
    reader = null;
    const j = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return !!j && typeof j === "object" && !Array.isArray(j) &&
      (j.ok === false || ["reason", "error", "code"].some((k) => typeof j[k] === "string"));
  } catch {
    return false;
  } finally {
    // Stop reading the clone; the caller's copy is unaffected.
    if (reader) reader.cancel().catch(() => {});
  }
}

// Resolves to the tunnel socket once the proxy answers 2xx. `answerBy` is the
// clock time by which the CONNECT must be answered.
function netProxyConnect(http, route, signal, answerBy) {
  return new Promise((resolve, reject) => {
    const target = `${route.host.includes(":") ? `[${route.host}]` : route.host}:${route.port}`;
    const req = http.request({
      host: route.proxy.host, port: route.proxy.port, method: "CONNECT", path: target, agent: false,
      headers: { Host: target, ...(route.proxy.auth ? { "Proxy-Authorization": route.proxy.auth } : {}) },
    });
    let done = false;
    let timer = null;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    const giveUp = (what) => {
      req.destroy();
      const e = new Error(`proxy ${route.proxy.label} ${what}`);
      e.proxyUnreachable = true;
      finish(reject, e);
    };
    timer = setTimeout(() => giveUp("did not accept the connection"), Math.max(0, Math.min(NET_PROXY_CONNECT_MS, answerBy - Date.now())));
    req.once("socket", (s) => {
      s.once("connect", () => {
        if (done) return;
        clearTimeout(timer);
        timer = setTimeout(() => giveUp("did not answer"), Math.max(0, answerBy - Date.now()));
      });
    });
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("connect", (res, socket, head) => {
      if (res.statusCode < 200 || res.statusCode > 299) {
        socket.destroy();
        const e = new Error(`proxy ${route.proxy.label} refused the connection (HTTP ${res.statusCode})`);
        e.proxyRefused = true;
        finish(reject, e);
        return;
      }
      if (head && head.length) socket.unshift(head);
      finish(resolve, socket);
    });
    req.once("error", (err) => {
      const e = new Error(`proxy ${route.proxy.label} unreachable (${err?.code || err?.message || "error"})`);
      e.proxyUnreachable = true;
      finish(reject, e);
    });
    // The signal may have fired between steps, when no listener was attached.
    if (signal?.aborted) { onAbort(); return; }
    req.end();
  });
}

function netTlsConnect(tls, isIP, route, rawSocket, ca, signal) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: route.host, port: route.port,
      ...(isIP(route.host) ? {} : { servername: route.host }),
      ...(rawSocket ? { socket: rawSocket } : {}),
      ...(ca ? { ca } : {}),
      ALPNProtocols: ["http/1.1"],
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { socket.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("secureConnect", () => finish(resolve, socket));
    socket.once("error", (err) => {
      socket.destroy();
      finish(reject, new Error(`secure connection to ${route.host} failed (${err?.code || err?.message || "error"})`));
    });
    if (signal?.aborted) onAbort();
  });
}

function netRequest(http, socket, init, route, signal) {
  return new Promise((resolve, reject) => {
    const headers = {};
    const given = init.headers ?? {};
    const pairs = typeof given.entries === "function" && typeof given.get === "function" ? [...given.entries()] : Object.entries(given);
    for (const [k, v] of pairs) headers[k] = String(v);
    const body = init.body == null ? null : Buffer.from(String(init.body), "utf8");
    if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = String(body.length);
    const req = http.request({
      host: route.host, port: route.port, defaultPort: 443,
      method: init.method || "GET", path: route.path, headers,
      // No `agent` key here: Node uses createConnection only when no agent is
      // set (agent: false would make a new agent that dials the host itself).
      createConnection: () => socket,
    });
    let done = false;
    const finish = (fn, v) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("error", (err) => finish(reject, new Error(`request to ${route.host} failed (${err?.code || err?.message || "error"})`)));
    req.once("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.once("error", (err) => finish(reject, new Error(`response from ${route.host} failed (${err?.code || err?.message || "error"})`)));
      res.once("end", () => {
        const code = Number(res.statusCode);
        const status = code >= 200 && code <= 599 ? code : 502;
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          try { if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : String(v)); } catch { /* skip a header fetch would reject */ }
        }
        const payload = status === 204 || status === 205 || status === 304 ? null : Buffer.concat(chunks);
        let response;
        try { response = new Response(payload, { status, statusText: res.statusMessage || "", headers: h }); }
        catch { response = new Response(payload, { status, headers: h }); }
        finish(resolve, response);
      });
    });
    if (signal?.aborted) { onAbort(); return; }
    req.end(body ?? undefined);
  });
}

// fetch-shaped: resolves to a real Response; rejects with an Error whose
// message says which hop failed, or with name "AbortError" when init.signal fires.
// Supports what the hook uses: method, headers, a string body, signal.
// `opts.budgetMs` is the caller's total time limit for this request (its
// abort timer), which sets the proxy's answer window; `opts.now` is the
// clock for the proxy-skip memory (tests).
export async function tunnelFetch(url, init = {}, route, opts = {}) {
  const startedAt = Date.now();
  const budgetMs = Number(opts?.budgetMs) > 0 ? Number(opts.budgetMs) : NET_DEFAULT_BUDGET_MS;
  const now = typeof opts?.now === "function" ? opts.now : Date.now;
  const signal = init.signal;
  if (signal?.aborted) throw netAbortError();
  const [http, tls, net] = await Promise.all([import("node:http"), import("node:tls"), import("node:net")]);
  const ca = await netLoadCa(route);
  // Aborted while the modules or the CA file loaded: no listener saw it.
  if (signal?.aborted) throw netAbortError();
  let rawSocket = null;
  let proxyNote = "";
  let skipping = false;
  if (route.proxy) {
    if (netSkipActive(route.dir, route.proxy.label, now())) {
      skipping = true;
      proxyNote = `proxy ${route.proxy.label} failed recently and is skipped`;
    } else {
      try {
        const answerMs = Math.min(budgetMs, Math.max(NET_PROXY_CONNECT_MS, budgetMs * NET_PROXY_ANSWER_SHARE));
        rawSocket = await netProxyConnect(http, route, signal, startedAt + answerMs);
      } catch (err) {
        // The caller gave up: report that. The proxy could not be reached (off
        // the office network), did not answer in time, or refused the tunnel
        // (it does not carry this host): go direct once with what is left of
        // the budget. If that fails too, the error names both.
        if (!err?.proxyUnreachable && !err?.proxyRefused) throw err;
        proxyNote = err.message;
      }
    }
  }
  if (!proxyNote) {
    const socket = await netTlsConnect(tls, net.isIP, route, rawSocket, ca, signal);
    return await netRequest(http, socket, init, route, signal);
  }
  // One direct attempt after a proxy failure (or while the proxy is skipped).
  let res;
  try {
    res = route.caFile
      ? await netRequest(http, await netTlsConnect(tls, net.isIP, route, null, ca, signal), init, route, signal)
      : await fetch(url, init);
  } catch (direct) {
    netSkipEnd(route.dir);
    if (direct?.name === "AbortError" || direct?.name === "TimeoutError") throw direct;
    throw new Error(`${proxyNote}; direct connection also failed (${direct?.cause?.code || direct?.message || "error"})`);
  }
  // Skip the proxy only once ACP itself has answered directly; any other
  // answer ends a skip, so the next call tries the proxy again.
  const fromAcp = await netFromAcp(res);
  if (!fromAcp) netSkipEnd(route.dir);
  else if (!skipping) netSkipStart(route.dir, route.proxy.label, now());
  // Off the proxy, a 401/403 that is not ACP's may be a firewall's block
  // page, not ACP rejecting the key: report it as a failed connection.
  if ((res.status === 401 || res.status === 403) && !fromAcp) {
    throw new Error(`${proxyNote}; direct connection got HTTP ${res.status} that is not from ACP`);
  }
  return res;
}

// Drop-in for fetch(url, init) on every call to ACP. `opts.budgetMs` is the
// caller's time limit for the request (see tunnelFetch). `opts.env` /
// `opts.dir` are for callers that carry their own environment or ~/.acp
// location, and tests; `opts.now` is for tests.
let netCached;
export function acpFetch(url, init, opts) {
  let route = null;
  try {
    const own = opts && (opts.env !== undefined || opts.dir !== undefined);
    const net = own ? resolveNetwork(opts.env ?? process.env, opts.dir ?? join(homedir(), ".acp")) : (netCached ??= resolveNetwork());
    route = routeFor(url, net);
  } catch {
    route = null;
  }
  if (!route) return fetch(url, init);
  return tunnelFetch(url, init, route, opts);
}
// acp-net:end

export const HOOK_VERSION = '0.4.1'

/** 200 KB ceiling on payload content sent for post-hoc audit (matches the backend). */
const POST_HOOK_PAYLOAD_CEILING = 200 * 1024

/** Hook decision budget: control-plane calls answer fast or get out of the way.
 * Keep well under the registered hook timeout (30s in hooks/acp.json) so our
 * fail posture decides the outcome: on a timeout the harness runs the call. */
const CHECK_TIMEOUT_MS = 4000

const ACP_DIR = join(homedir(), '.acp')

function acpDir(env = process.env) {
  return env.HOME ? join(env.HOME, '.acp') : ACP_DIR
}

function readToken(env = process.env) {
  if (env.ACP_BEARER_TOKEN) return env.ACP_BEARER_TOKEN
  // Same order as the other harness plugins' credential lookup — keep in sync.
  for (const file of ['credentials', 'proxy-key']) {
    try {
      const value = readFileSync(join(acpDir(env), file), 'utf8').trim()
      if (value) return value
    } catch { /* absent or unreadable — try the next path */ }
  }
  return null
}

/** Appends a lapse line. True when it was written (and, with `requireWritable`,
 * the ~/.acp directory itself is writable). Never throws. */
function lapseLine(fields, env, { requireWritable = false } = {}) {
  const dir = env ? acpDir(env) : ACP_DIR
  try {
    mkdirSync(dir, { recursive: true })
    if (requireWritable) accessSync(dir, constants.W_OK)
    appendFileSync(
      join(dir, 'lapse.log'),
      JSON.stringify({ at: new Date().toISOString(), client: 'antigravity-hook', ...fields }) + '\n',
    )
    return true
  } catch { /* the lapse log is best-effort — never block a call on it */ }
  return false
}

// --- Never-connected posture. ~/.acp/first-contact is shared with the other
// ACP hooks on the machine: whichever reaches ACP first marks it. ---
const FIRST_CONTACT_FILE = 'first-contact'
const NOT_PROTECTED_NOTICE_MS = 10 * 60 * 1000

/** True only when <dir>/first-contact is cleanly absent. Any other error reads as "connected". */
export function neverConnected(dir) {
  try { lstatSync(join(dir, FIRST_CONTACT_FILE)); return false }
  catch (e) { return e?.code === 'ENOENT' }
}

/** Called when the policy check returns a verdict. Writes once; never throws; never rewrites. */
export function markFirstContact(dir, client) {
  try {
    lstatSync(join(dir, FIRST_CONTACT_FILE))
    return
  } catch (e) {
    if (e?.code !== 'ENOENT') return
  }
  try {
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, FIRST_CONTACT_FILE), JSON.stringify({ at: new Date().toISOString(), client }) + '\n', { flag: 'wx' })
  } catch { /* already there, or not writable: never touch the call path */ }
}

/** True when the notice should be shown now: at most once per 10 minutes per machine.
 * Fails toward showing: an unwritable marker repeats the notice, it never hides it. */
export function claimNotProtectedNotice(dir, now = Date.now()) {
  const marker = join(dir, 'notices', 'not-protected')
  try {
    let last = 0
    try { last = Date.parse(readFileSync(marker, 'utf8').trim()) || 0 } catch { /* absent */ }
    if (last <= now && now - last < NOT_PROTECTED_NOTICE_MS) return false
    mkdirSync(join(dir, 'notices'), { recursive: true })
    writeFileSync(marker, new Date(now).toISOString())
    return true
  } catch {
    return true
  }
}

/** Operator's explicit choice. Same read order as the other ACP hooks: env first, then the file.
 * A failmode file that exists but cannot be read keeps today's posture (closed), like neverConnected. */
export function operatorFailClosed(dir, env = process.env) {
  const v = String(env.ACP_FAIL_MODE || '').trim().toLowerCase()
  if (v === 'open' || v === 'closed') return v === 'closed'
  try { return readFileSync(join(dir, 'failmode'), 'utf8').trim().toLowerCase() === 'closed' }
  catch (e) { return e?.code !== 'ENOENT' }
}

export function notProtectedMessage(detail) {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail))
  return `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). `
    + 'This call was not checked by ACP; it is listed in ~/.acp/lapse.log. '
    + 'Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer.'
    + (cert ? " The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate." : '')
}

/** Reason text for a failed policy check: today's text, plus the system error code when there is one
 * ("fetch failed" alone tells the user nothing; "fetch failed: SELF_SIGNED_CERT_IN_CHAIN" does). */
export function failureDetail(err, timeoutText, fallback = 'network error') {
  if (err?.name === 'AbortError' || err?.name === 'TimeoutError') return timeoutText
  const msg = err?.message || fallback
  const code = err?.cause?.code
  return typeof code === 'string' && !msg.includes(code) ? `${msg}: ${code}` : msg
}

/**
 * Tier resolution, in trust order: explicit env, config file, CI markers.
 * Antigravity's payload has no permission-mode field and its hook env is
 * sanitized, so unattended fleets pin agent_tier in ~/.acp/config.json.
 * Default is interactive (fail-open-loud posture).
 */
function resolveTier(env = process.env, config = {}) {
  return resolveAttended(env, config).tier
}

/**
 * Attended claim: the tier, where it came from,
 * and whether a human will see a force_ask card. Antigravity's payload has
 * no permission mode and the hook env is sanitized, so the honest source is
 * the config file (`source: "config"`, the row the gateway allowlists for
 * this harness); an env override reports `source: "env"`, which the gateway
 * does not honour for Antigravity — the config file is the channel. The
 * default (nothing pinned) is interactive with `source: "default"`, so the
 * gateway can tell a guess from a deliberate setting and never verifies it:
 * Antigravity itself soft-denies a force_ask in headless `-p` runs, so the
 * empty chair never runs the call. `claim` is a positive statement either way.
 */
export function resolveAttended(env = process.env, config = {}) {
  let tier, source
  if (env.ACP_AGENT_TIER) { tier = env.ACP_AGENT_TIER; source = 'env' }
  else if (config.agent_tier) { tier = config.agent_tier; source = 'config' }
  else if (env.CI) { tier = 'background'; source = 'env' }
  else { tier = 'interactive'; source = 'default' }
  return { tier, claim: tier === 'interactive', source }
}

/**
 * Antigravity-native -> canonical tool names. The gateway's content floors
 * key on the canonical vocabulary — the canonical
 * name goes in `tool_name` and the native name rides along as
 * `client_tool_name` for audit fidelity. Unknown names (including MCP
 * tools) pass through unchanged.
 */
const CANONICAL_TOOL = {
  run_command: 'Bash',
  read_file: 'Read',
  write_file: 'Write',
  edit_file: 'Edit',
  // Retired names, still sent by older builds.
  view_file: 'Read',
  write_to_file: 'Write',
  replace_file_content: 'Edit',
  multi_replace_file_content: 'Edit',
  grep_search: 'Grep',
  find_by_name: 'Glob',
  list_dir: 'Glob',
  search_web: 'WebSearch',
  read_url_content: 'WebFetch',
  invoke_subagent: 'Task',
}

/**
 * Normalize run_command argument spellings to the canonical {command} shape
 * the floors expect. The exact arg key in agy's payload is unverified until
 * the live e2e — every plausible spelling maps, and the original args are
 * always preserved alongside. The file tools' `Path` maps to {file_path}, the
 * key the gateway's path rules (.env, credentials, ...) read.
 */
const PATH_ARG_TOOLS = new Set(['read_file', 'write_file', 'edit_file'])
function canonicalInput(nativeName, args) {
  if (nativeName === 'run_command' && args && typeof args === 'object' && !args.command) {
    const cmd = args.CommandLine ?? args.commandLine ?? args.cmd ?? args.Command
    if (typeof cmd === 'string') return { ...args, command: cmd }
  }
  // `Path` is what the tool acts on, so it replaces any `file_path` sent beside it.
  if (PATH_ARG_TOOLS.has(nativeName) && typeof args?.Path === 'string') {
    return { ...args, file_path: args.Path }
  }
  return args ?? {}
}

/** Canonicalize the event argument: "pre_tool_use" / "PreToolUse" / "preToolUse". */
function canonEvent(value) {
  const flat = String(value ?? '').replace(/[_-]/g, '').toLowerCase()
  const map = {
    pretooluse: 'PreToolUse',
    posttooluse: 'PostToolUse',
    preinvocation: 'PreInvocation',
    postinvocation: 'PostInvocation',
    stop: 'Stop',
  }
  return map[flat] ?? 'PreToolUse'
}

function normalize(payload, event) {
  const toolCall = payload?.toolCall ?? null
  return {
    event,
    toolCall,
    toolName: toolCall?.name ?? 'unknown',
    toolArgs: toolCall?.args ?? {},
    error: typeof payload?.error === 'string' ? payload.error : '',
    result: typeof payload?.result === 'string' ? payload.result : '',
    sessionId: payload?.conversationId,
    cwd: Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : undefined,
    modelName: payload?.modelName,
    stepIdx: payload?.stepIdx,
  }
}

const ALLOW = { decision: 'allow' }
/** Stop output: anything other than "continue" allows the stop. */
const ALLOW_STOP = { decision: 'stop' }

function encodeDeny(reason) {
  return { decision: 'deny', reason }
}

/** Lead-in the gateway puts on line 1 of a native-ask reason (the gateway's ask
 * prefix): already the whole human-facing text. */
export const ACP_ASK_PREFIX = 'ACP (Agentic Control Plane) asks: '

function encodeAsk(reason) {
  // force_ask: prompt the human, ignoring cached "Always Allow" grants —
  // an ACP ask must reach a person, not a remembered local rule. Headless
  // runs soft-deny this natively (the empty chair resolves to deny).
  return { decision: 'force_ask', reason }
}

/** The card's text: the gateway's branded reason verbatim, else our headline. */
export function askReason(reason) {
  const r = reason ?? 'approval required'
  return r.startsWith(ACP_ASK_PREFIX) ? r : `[ACP] Approval required: ${r}`
}

/**
 * Operational overrides live in ~/.acp/config.json (govern_base, console_base,
 * agent_tier, shadow, check_timeout_ms). Env wins when present, but note the
 * sanitized hook environment — the config file is the reliable channel.
 */
function readConfig(env = process.env) {
  try {
    return JSON.parse(readFileSync(join(acpDir(env), 'config.json'), 'utf8'))
  } catch { return {} }
}

/** An error response body that carries an ACP verdict: a JSON object whose
 * `decision` is "deny" or "ask". Anything else (HTML, empty, too large, other
 * JSON) is null. Never throws. */
const VERDICT_BODY_MAX_BYTES = 64 * 1024
export async function verdictBody(res) {
  try {
    if (Number(res.headers?.get?.('content-length')) > VERDICT_BODY_MAX_BYTES) return null
    const text = await res.text()
    if (text.length > VERDICT_BODY_MAX_BYTES) return null
    const j = JSON.parse(text)
    return j && typeof j === 'object' && !Array.isArray(j) && (j.decision === 'deny' || j.decision === 'ask') ? j : null
  } catch {
    return null
  }
}

async function post(base, headers, path, payload, timeoutMs, env = process.env) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    // Through the configured proxy / company CA when there is one (network.json
    // is the channel that survives Antigravity's sanitized hook env); otherwise
    // the same bare fetch as before.
    const res = await acpFetch(`${base}${path}`, {
      method: 'POST', headers, body: JSON.stringify(payload), signal: controller.signal,
    }, { env, dir: acpDir(env), budgetMs: timeoutMs })
    if (!res.ok) {
      // Tagged so the retry can tell "the server answered with a status" from
      // "the request never landed". Re-rolling a 429 would deepen the rate
      // limit it is reporting.
      const err = new Error(`HTTP ${res.status}${res.statusText ? ` ${res.statusText}` : ''}`)
      err.httpStatus = res.status
      // A 4xx whose body is an ACP verdict (deny or ask, e.g. a rate limit
      // with `decision`) is ACP answering: the caller applies it.
      if (res.status >= 400 && res.status <= 499) err.verdict = await verdictBody(res)
      throw err
    }
    return await res.json()
  } finally {
    clearTimeout(timer)
  }
}

// --- Session receipt bookkeeping. Each hook invocation is a fresh process,
// so counts live in a per-session file; a stats failure must never affect a
// call, so every touch is wrapped. ---
function statsPath(sessionId) {
  return join(ACP_DIR, 'antigravity-sessions', `${String(sessionId).replace(/[^\w-]/g, '_')}.json`)
}

function bump(sessionId, field) {
  if (!sessionId) return
  try {
    mkdirSync(join(ACP_DIR, 'antigravity-sessions'), { recursive: true })
    const p = statsPath(sessionId)
    let s = { calls: 0, denied: 0, asked: 0, notices: 0 }
    try { s = JSON.parse(readFileSync(p, 'utf8')) } catch { /* first call this session */ }
    s[field] = (s[field] ?? 0) + 1
    writeFileSync(p, JSON.stringify(s))
  } catch { /* bookkeeping only */ }
}

export function buildReceiptMessage(stats, sessionId, consoleBase = 'https://cloud.agenticcontrolplane.com') {
  if (!stats || !(stats.calls > 0)) return null
  const parts = [`${stats.calls} tool call${stats.calls === 1 ? '' : 's'} governed`]
  if (stats.denied > 0) parts.push(`${stats.denied} denied`)
  if (stats.asked > 0) parts.push(`${stats.asked} held for approval`)
  if (stats.notices > 0) parts.push(`${stats.notices} shadow notice${stats.notices === 1 ? '' : 's'}`)
  const url = `${consoleBase}/sessions/${encodeURIComponent(String(sessionId))}`
  return `[ACP] Session receipt: ${parts.join(' · ')} — review this session: ${url}`
}

export async function decide(payload, event, env = process.env) {
  const call = normalize(payload, canonEvent(event))
  const config = readConfig(env)
  const attended = resolveAttended(env, config)
  const tier = attended.tier
  const token = readToken(env)

  if (call.event === 'Stop') {
    // Session end: emit the receipt to stderr (scrollback) and clear the
    // counter file. Never emit "continue" — a receipt must not be able to
    // keep the agent running.
    try {
      const p = statsPath(call.sessionId)
      const s = JSON.parse(readFileSync(p, 'utf8'))
      unlinkSync(p)
      const line = buildReceiptMessage(s, call.sessionId, env.ACP_CONSOLE_BASE ?? config.console_base)
      return line ? { out: ALLOW_STOP, warn: line } : { out: ALLOW_STOP }
    } catch { return { out: ALLOW_STOP } }
  }

  // PostToolUse fires on non-tool steps with a null toolCall (observed in
  // the field) — filter the noise before it reaches the audit trail.
  if (call.event === 'PostToolUse' && !call.toolCall) return { out: {} }

  if (!token) {
    // Loud, once per invocation, plus a durable lapse line — an uncredentialed
    // control plane must never be mistaken for a live one.
    lapseLine({ kind: 'UNGOVERNED', reason: 'no-credentials', tool: call.toolName, session: call.sessionId })
    const warn = '[ACP] ⚠ UNGOVERNED: no credential (ACP_BEARER_TOKEN or ~/.acp/credentials) — '
      + 'tool calls run WITHOUT policy checks and ACP has no record of them. '
      + 'Connect at https://cloud.agenticcontrolplane.com'
    return { out: call.event === 'PostToolUse' ? {} : ALLOW, warn }
  }

  const govern = (env.ACP_GOVERN_BASE ?? env.ACP_API_BASE ?? config.govern_base ?? 'https://govern.agenticcontrolplane.com').replace(/\/$/, '')
  const headers = {
    'Authorization': `Bearer ${token}`,
    'Content-Type': 'application/json',
    'X-GS-Client': `antigravity-hook/${HOOK_VERSION}`,
  }
  const timeoutMs = Number(env.ACP_CHECK_TIMEOUT_MS) || Number(config.check_timeout_ms) || CHECK_TIMEOUT_MS
  const base = {
    tool_name: CANONICAL_TOOL[call.toolName] ?? call.toolName,
    client_tool_name: call.toolName,
    tool_input: canonicalInput(call.toolName, call.toolArgs),
    session_id: call.sessionId,
    cwd: call.cwd,
    hook_event_name: call.event,
    agent_tier: tier,
    // the attended claim and the native_ask
    // capability ride PreToolUse only. native_ask is honest: an "ask" maps to
    // force_ask, Antigravity's own prompt card, and headless soft-denies it.
    ...(call.event === 'PreToolUse'
      ? { attended: { claim: attended.claim, source: attended.source }, capabilities: ['native_ask'] }
      : {}),
  }

  if (call.event === 'PostToolUse') {
    // The error goes first so the ceiling can never cut it off. Builds that
    // send no `result` leave just the error string, or nothing.
    let outputStr = [call.error, call.result].filter(Boolean).join('\n')
    if (Buffer.byteLength(outputStr, 'utf8') > POST_HOOK_PAYLOAD_CEILING) {
      // Cut by bytes, dropping a character split by the cut.
      outputStr = Buffer.from(outputStr, 'utf8').subarray(0, POST_HOOK_PAYLOAD_CEILING).toString('utf8').replace(/\uFFFD$/, '')
    }
    let data
    try {
      data = await post(govern, headers, '/govern/tool-output', { ...base, tool_output: outputStr, tool_errored: Boolean(call.error) }, timeoutMs, env)
    } catch {
      // Post-hoc audit is observability: silent pass-through, the call
      // already ran. The pre-call check is where unreachability gets loud.
      return { out: {} }
    }
    if (data.action === 'block') {
      // PostToolUse output is {} by contract — a post-hoc block can't stop
      // anything here, so it degrades to a loud audit line. The gateway
      // still has the full record.
      bump(call.sessionId, 'denied')
      return { out: {}, warn: `[ACP] Flagged after the fact: ${data.reason ?? 'policy'} — recorded in the audit log.` }
    }
    if (typeof data.notice === 'string' && data.notice.trim() && !/^(off|0|false)$/i.test(env.ACP_SHADOW ?? config.shadow ?? '')) {
      // Shadow-mode counterfactual: advisory, arrives with action "pass".
      bump(call.sessionId, 'notices')
      return { out: {}, warn: data.notice }
    }
    return { out: {} }
  }

  // PreToolUse resolves against the pre-call policy.
  let data
  let failure
  try {
    try {
      data = await post(govern, headers, '/govern/tool-use', base, timeoutMs, env)
    } catch (first) {
      // Retry once before applying the fail posture:
      // slow answers are cold starts, so the retry lands on a warm instance.
      // Retry only a transport failure — an HTTP status is the server answering.
      // A proxy refusal already went direct inside acpFetch; if that failed
      // too it is a transport failure like any other.
      if (first?.httpStatus !== undefined) throw first
      data = await post(govern, headers, '/govern/tool-use', base, timeoutMs, env)
    }
  } catch (error) {
    failure = error
  }
  // A 4xx carrying an ACP verdict is ACP answering: applied below like any verdict.
  if (failure?.verdict) data = failure.verdict
  else if (failure !== undefined) {
    const error = failure
    const detail = failureDetail(error, 'request timed out')
    // Never-connected machine: proceed loudly on every tier unless the key was
    // rejected (401/403) or the operator chose to fail closed; those keep the
    // posture below. Any other failure, including an HTTP status such as 404
    // or 429 from whatever answered, counts as ACP not reached.
    // The call must be recorded and ~/.acp writable, so the first verdict can
    // ever mark the machine; otherwise it could stay "never connected" for
    // good, so the posture below applies instead.
    const keyRejected = error?.httpStatus === 401 || error?.httpStatus === 403
    if (!keyRejected && !operatorFailClosed(acpDir(env), env) && neverConnected(acpDir(env))
      && lapseLine({ kind: 'UNGOVERNED', tool: call.toolName, tier, detail, posture: 'never-connected' }, env, { requireWritable: true })) {
      return claimNotProtectedNotice(acpDir(env))
        ? { out: ALLOW, warn: notProtectedMessage(detail) }
        : { out: ALLOW }
    }
    if (tier === 'interactive') {
      lapseLine({ kind: 'UNGOVERNED', tool: call.toolName, tier, detail }, env)
      const warn = `[ACP] ⚠ UNGOVERNED: gateway unreachable (${detail}) — ${call.toolName} proceeded WITHOUT policy check. Lapse logged to ~/.acp/lapse.log.`
      return { out: ALLOW, warn }
    }
    return {
      out: encodeDeny(
        `[ACP] Gateway unreachable (${detail}) — ${tier} tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`),
      deny: true,
    }
  }

  // A verdict is ACP answering: mark the machine as connected (written once).
  if (['allow', 'deny', 'ask'].includes(data?.decision)) {
    markFirstContact(acpDir(env), `antigravity-hook/${HOOK_VERSION}`)
  }
  bump(call.sessionId, 'calls')
  if (data.decision === 'deny') {
    bump(call.sessionId, 'denied')
    return { out: encodeDeny(`[ACP] Denied by policy: ${data.reason ?? 'policy did not return a reason'}`), deny: true }
  }
  if (data.decision === 'ask') {
    bump(call.sessionId, 'asked')
    // Native force_ask: the human answers at Antigravity's own prompt card,
    // cached "Always Allow" grants notwithstanding. Headless soft-denies.
    return { out: encodeAsk(askReason(data.reason)) }
  }
  if (data.warning) return { out: ALLOW, warn: String(data.warning) }
  return { out: ALLOW }
}

export async function runHook(eventArg) {
  let raw = ''
  // Tool output can span many chunks: decode across them, not one by one.
  process.stdin.setEncoding('utf8')
  for await (const chunk of process.stdin) raw += chunk
  let payload = {}
  try { payload = JSON.parse(raw) } catch { /* empty or non-JSON stdin — still answer */ }

  let result
  try {
    result = await decide(payload, eventArg)
  } catch (error) {
    // The harness ignores a failing hook and runs the call, so a crash must
    // carry our own posture: interactive proceeds with a loud trace,
    // unattended tiers get an explicit deny. A machine that has never reached
    // ACP proceeds on every tier unless the operator chose to fail closed.
    // Only PreToolUse can block; the other events answer in their own shape.
    lapseLine({ kind: 'HOOK_ERROR', detail: error?.message })
    const detail = error?.message ?? 'unknown'
    // readConfig can return null (a config.json holding `null`), which may be the crash itself.
    const { tier } = resolveAttended(process.env, readConfig() ?? {})
    const event = canonEvent(eventArg)
    const dir = acpDir(process.env)
    if (event === 'Stop') {
      result = { out: ALLOW_STOP, warn: `[ACP] hook error (${detail}) — no session receipt` }
    } else if (event === 'PostToolUse') {
      result = { out: {}, warn: `[ACP] hook error (${detail}) — the call's audit record may be missing` }
    } else if (tier === 'interactive' || (neverConnected(dir) && !operatorFailClosed(dir, process.env))) {
      result = { out: ALLOW, warn: `[ACP] hook error (${detail}) — call proceeded WITHOUT policy check` }
    } else {
      const reason = `[ACP] Hook error (${detail}) — ${tier} tier stays blocked when policy can't be consulted (fail-closed for unattended agents; interactive sessions fail open).`
      result = { out: encodeDeny(reason), warn: reason }
    }
  }
  if (result.warn) process.stderr.write(result.warn + '\n')
  process.stdout.write(JSON.stringify(result.out) + '\n')
  // ALWAYS exit 0: Antigravity treats any non-zero exit as a hook failure
  // and ignores the output, a deny included. Decisions travel in JSON only.
}

/**
 * True when `argvPath` (process.argv[1]) names this module. Compares file
 * paths, never URL text: a URL percent-encodes spaces, and argv keeps a
 * symlinked folder that import.meta.url has resolved. A false "no" is silent
 * and lets the call run unchecked, so a path that cannot be resolved is still
 * compared as written. `toPath` and `realpath` are replaceable for tests.
 */
export function isEntryPoint(moduleUrl, argvPath, { toPath = fileURLToPath, realpath = realpathSync } = {}) {
  if (!argvPath) return false
  const real = (p) => {
    try { return realpath(p) } catch { return p }
  }
  return real(toPath(moduleUrl)) === real(argvPath)
}

// Only run the CLI when invoked directly — tests import decide() without I/O.
if (isEntryPoint(import.meta.url, process.argv[1])) {
  runHook(process.argv[2])
}
