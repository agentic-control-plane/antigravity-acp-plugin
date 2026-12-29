# @agenticcontrolplane/antigravity

![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen) ![license](https://img.shields.io/badge/license-MIT-blue)

[Agentic Control Plane](https://agenticcontrolplane.com) hook for **Google Antigravity** (`agy`; the CLI, the IDE and the app share one hook registration). Every tool call is checked against your workspace policy before it runs. How an `ask` reaches you is covered under [The ask decision](#the-ask-decision).

**Known limit:** `--dangerously-skip-permissions` bypasses Antigravity's hook layer entirely, so no hook, this one included, is consulted under that flag. If you run `agy` unattended with that flag, ACP checks nothing and logs nothing for those runs. Run without it if you want calls checked.

Before any tool runs, ACP is consulted via `/govern/tool-use`; after it runs, the tool's text output and error status go to `/govern/tool-output`. Session end emits a receipt with a review link.

## Install

~~~bash
curl -fsSL https://agenticcontrolplane.com/install.sh | bash -s -- --only=agy
~~~

The installer detects Antigravity, places the hook at `~/.acp/hooks/antigravity/hook.mjs`, and **merges** the registration into `~/.gemini/config/hooks.json` under its own `acp` key. The CLI, IDE and app share this file.

**Verify it:** Start Antigravity without `--dangerously-skip-permissions`. Check `/hooks`, then ask the agent to run `pwd` using `run_command`. Look for the decision in [Activity → Calls](https://cloud.agenticcontrolplane.com/activity). That entry shows the hook ran.

**Upgrade from 0.4.0 or earlier** if the path to `hook.mjs` contains a space or goes through a symlinked folder (for example, a home folder with a space in its name). Those versions exit without an answer there, so calls run unchecked and no warning appears. Re-run the installer to update.

### Manual install

~~~bash
mkdir -p ~/.acp/hooks/antigravity ~/.gemini/config
curl -fsSL https://raw.githubusercontent.com/agentic-control-plane/antigravity-acp-plugin/main/hook.mjs \
  -o ~/.acp/hooks/antigravity/hook.mjs
curl -fsSL https://raw.githubusercontent.com/agentic-control-plane/antigravity-acp-plugin/main/hooks/acp.json \
  -o ~/.acp/hooks/antigravity/acp.json
node -e 'const fs=require("fs");const p=process.env.HOME+"/.gemini/config/hooks.json";let cur={};try{cur=JSON.parse(fs.readFileSync(p,"utf8"))}catch{};const add=JSON.parse(fs.readFileSync(process.env.HOME+"/.acp/hooks/antigravity/acp.json","utf8"));fs.writeFileSync(p,JSON.stringify({...cur,...add},null,2))'
~~~

Credentials live at `~/.acp/credentials` (the installer provisions them; or paste a workspace key from [cloud.agenticcontrolplane.com](https://cloud.agenticcontrolplane.com)). Verify with `/hooks` inside Antigravity.

## What it does

| Antigravity event | ACP call | Effect |
|---|---|---|
| `PreToolUse` (matcher `*`) | `POST /govern/tool-use` | `deny` blocks; `ask` is handed to Antigravity (below); `allow` proceeds |
| `PostToolUse` | `POST /govern/tool-output` | Audit record and after-the-fact content scan. **The tool's text output (`result`) is sent to ACP**, with any error, capped at 200 KB. This is on by default and includes the contents of files the agent reads. A flagged output is reported on stderr, not redacted. Older Antigravity builds send no `result`; there only the call and error status are recorded |
| `Stop` | none | Session receipt in the scrollback with a console review link |

**Tool-name mapping.** Antigravity's native names (`run_command`, `read_file`, `write_file`, `edit_file`, …, plus the retired `view_file`, `write_to_file` and `replace_file_content` from older builds) map to the canonical vocabulary before the policy check so content floors fire; the native name is preserved as `client_tool_name` in the audit record. Unknown and MCP tool names pass through.

## The ask decision

An ACP `ask` is sent to Antigravity as **`force_ask`**, which is meant to show a native prompt card that cached "Always Allow" grants do not pre-empt. Whether the card renders in the interactive TUI is not yet verified. Until it is, expect to approve from the [console](https://cloud.agenticcontrolplane.com/approvals) and ask the agent to retry. In headless mode (`-p`), Antigravity soft-denies approvals nobody can give: the run continues, exit 0, with a stderr notice.

## Failure posture

Antigravity documents user and workspace hooks as **fail-open**: a crashed, timed-out, or non-zero-exiting hook is logged and ignored, and the tool call runs. (Only `PreToolUse` hooks required by an organization's administrators fail closed.) If this hook can't start at all, for example because `node` is missing, calls run unchecked. Once running, it always answers in JSON with exit 0 and carries its own posture for gateway trouble. An internal hook error before a tool call follows the same split: interactive sessions proceed with a warning, unattended tiers are blocked. On a machine that has never reached ACP, every tier proceeds with a warning unless fail-closed was chosen (`ACP_FAIL_MODE=closed` or `~/.acp/failmode`).

- **Interactive sessions**: if the gateway is unreachable, it fails **open**, loudly: `[ACP] ⚠ UNGOVERNED` on stderr and a durable line in `~/.acp/lapse.log`. The session keeps running. On a machine that has never reached ACP (see below), the warning is the "not protected yet" notice instead, shown at most once every 10 minutes; every unchecked call still gets its `lapse.log` line.
- **Unattended tiers**: fail **closed**. With nobody watching, a call that can't be checked is blocked. The exception is a machine that has never reached ACP (no `~/.acp/first-contact`): there every tier proceeds with a "not protected yet" notice and a `lapse.log` line, unless `ACP_FAIL_MODE=closed` or `~/.acp/failmode` says `closed`, or `~/.acp` can't be written. A rejected key (HTTP 401/403) is not covered by this exception and keeps the fail-closed posture. A 4xx response whose body is an ACP verdict (`decision` deny or ask, such as a rate limit) is ACP answering: it is applied like any verdict and marks the machine as connected. Ephemeral unattended machines (CI runners, fresh containers) start without `first-contact` every time, so provision `~/.acp/failmode` containing `closed` there to keep them fail-closed from the first call.
- One retry on transport failure; HTTP error statuses are the server answering and are never retried.
- The internal decision budget is 4s, well under the registered 30s timeout, so the hook always answers before the harness's error path.

Antigravity runs hooks with a **sanitized environment**, so configuration rides in `~/.acp/config.json` (snake_case keys), not env vars. Unattended fleets should pin `"agent_tier": "background"` there.

An install with no tier set runs as interactive but reports its attended source as `"default"`, which the gateway never treats as verified. To have the tier count as a deliberate setting, pin it in `~/.acp/config.json`, for example `"agent_tier": "interactive"`, and the hook reports `"config"` instead.

## Configuration

| Env (when it reaches the hook) | Config key | Default |
|---|---|---|
| `ACP_BEARER_TOKEN` | none | `~/.acp/credentials` |
| `ACP_GOVERN_BASE` | `govern_base` | `https://govern.agenticcontrolplane.com` |
| `ACP_CONSOLE_BASE` | `console_base` | `https://cloud.agenticcontrolplane.com` |
| `ACP_AGENT_TIER` | `agent_tier` | `interactive` |
| `ACP_CHECK_TIMEOUT_MS` | `check_timeout_ms` | `4000` |
| `ACP_SHADOW` | `shadow` | shadow-mode notices on |

## Verified vs. pending

Live-verified end to end (agy 1.1.21, 2026-08-26): the hook fires in real turns **before** the native permission layer; `run_command`'s arg key is **`CommandLine`** (normalized to the canonical `{command}` shape, and the production hardline floor denied `rm -rf /` under the native tool name); headless soft-deny and session receipts behave as documented. The `--dangerously-skip-permissions` limit above was verified by A/B. Still pending: `force_ask` rendering in the interactive TUI (offline-verified against the documented contract). Also pending, taken from the docs as of 2026-12-28 and not yet checked on a live build: the `read_file`/`write_file`/`edit_file` names and their `Path` argument, the `PostToolUse` `result` field, and the fail-open behavior.

## Tests

~~~bash
node --test test/*.test.mjs
~~~

117 offline tests against a mock gateway: entry from paths with spaces and symlinks, payload parsing, canonical mapping, deny/force_ask/allow, both fail postures, crash handling, config-file tier resolution, retry discipline, PostToolUse noise filtering, receipts. The network tests run against a local CONNECT proxy and TLS stub, using a throwaway localhost certificate made with `openssl` at run time; they are skipped when `openssl` is not installed.

## Proxies and company certificates

If your network sends HTTPS through a proxy, ACP uses it. Antigravity starts hooks with a reduced environment, so the reliable source is the proxy the installer saved in `~/.acp/network.json`; `HTTPS_PROXY` (and `NO_PROXY`) is used when it reaches the hook. If your company inspects HTTPS with its own certificate, let the installer save it. With none of these set, nothing changes.

## License

MIT
