// SPDX-License-Identifier: Apache-2.0
//
// An HTTP service that runs the Pi coding agent (https://pi.dev) once per
// request, for the vopenshell pi-agent example. Node.js standard library
// only.
//
// It listens on 127.0.0.1 only (OpenShell's service route relays to the
// sandbox loopback). The vopenshell endpoint forwards /agent/<sandbox>/<path>
// to it as /<path>, passes the answer on as it arrives and ends a call after
// 3600 seconds. A run (a task: its retry and check included) is limited to
// PI_AGENT_TIMEOUT_MS (default 240 s, at most 3500 s); a caller waits
// longer than that with `vopenshell call --timeout`.
//
// Routes:
//
//   GET  /          service description: Pi version, provider, model, tools,
//                   tasks, thinking level, limits, the caller key the
//                   endpoint verified (header x-vos-caller; null in public
//                   access)
//   GET  /healthz   "ok"
//   POST /prompt    runs Pi once on the prompt and answers with its final
//                   message. Body: JSON exactly {"prompt": "..."}, or plain
//                   text; at most 256 KiB. 400 for a bad or empty body, 413
//                   for a larger one, 429 while PI_AGENT_MAX_RUNS runs are
//                   in progress. A body that ends before its declared end
//                   (the endpoint or the caller aborted it) runs nothing.
//   POST /stream    the same run, with the same body rules and refusals,
//                   answered as a text/event-stream while Pi runs: `run`
//                   (the settings), Pi's own JSON events for the
//                   assistant's text (`message_update` with a `text_delta`)
//                   and for each finished assistant message
//                   (`message_end`), a comment line after HEARTBEAT_MS
//                   without an event, and last `done`: POST /prompt's
//                   answer with the `status` it would have had. The answer
//                   is chunked, so it needs HTTP/1.1 (505 for HTTP/1.0,
//                   before Pi runs). A caller that goes away stops Pi: its
//                   end of the connection, a reset or a FIN, counts as
//                   leaving. OpenShell's relay half-closes the agent's
//                   connection when the gateway's side of the relay ends,
//                   and the vopenshell endpoint never half-closes towards
//                   the agent while a call runs; a client that calls the
//                   service directly must not half-close after its request.
//   GET  /blocked   tries PI_AGENT_BLOCKED_URL (default
//                   https://pi.dev/api/latest-version, which the example
//                   policy denies) and reports how the connection failed
//   POST /task      only with PI_AGENT_TASKS: runs one of the fixed tasks
//                   of tasks.mjs, then checks the result itself. Body: JSON
//                   exactly {"task": "<name>"}; the caller chooses a task,
//                   not what Pi is told. 200 with the check's verdict
//                   (`passed`) once Pi finished, 502 when Pi failed after
//                   one automatic retry, 504 over the time limit, 403
//                   without PI_AGENT_TASKS, 400 for another body or task.
//
// Everything that decides what Pi does comes from the environment, which
// the owner signs into the deployment: PI_AGENT_PROVIDER (default
// openrouter), PI_AGENT_MODEL, PI_AGENT_THINKING (default off),
// PI_AGENT_TOOLS (default empty: no tools), PI_AGENT_TASKS (default empty:
// no POST /task), PI_AGENT_TIMEOUT_MS, PI_AGENT_MAX_TOKENS (tokens of all
// model calls of one run, default 200000), PI_AGENT_MAX_RUNS (concurrent
// runs, default 2), PI_AGENT_BLOCKED_URL. A caller supplies only the
// prompt or the task name. The service does not start if a setting is
// invalid.
//
// Each run gets a new agent directory, temporary directory (TMPDIR, TMP,
// TEMP: Pi keeps the full output of a long bash command there) and an
// empty working directory under /tmp (a task: a new workspace under
// /sandbox/tasks), removed afterwards (also a directory the run made
// read-only), and saves no session, so no Pi state of one run reaches the
// next (the model provider may keep what it receives). Processes a run leaves
// behind are killed when it ends (see killMarked in tasks.mjs). Pi
// starts with PI_OFFLINE=1 (no version check, model catalog refresh,
// install report or fd/ripgrep download) and without extensions, skills,
// prompt templates, themes, context files, MCP servers or project-local
// settings. In the runs traced for this example (Pi 1.1.0, JSON mode), its
// only network destination was the model provider; the sandbox policy
// denies every other destination either way. The provider key Pi sees is
// OpenShell's placeholder; the supervisor replaces it only on requests to
// the provider's endpoint.
//
// Pi runs in JSON mode: the service reads its event stream, keeps the last
// assistant message and answers with its text, stop reason, usage and the
// provider's response ID. A failed or aborted run answers 502, a run over
// the time limit 504. A run whose model calls together use more than
// PI_AGENT_MAX_TOKENS tokens is stopped (502).

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { copyFile, mkdir, mkdtemp } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { parseArgs } from "node:util";
import {
  attemptLimits,
  killMarked,
  prepareWorkspace,
  removeWorkspace,
  RUN_MARKER,
  TASKS,
  truncate,
  verifyTask,
} from "./tasks.mjs";

const SERVICE = "vopenshell-pi-agent";
const VERSION = "2";

const PI_PACKAGE_DIR = "/opt/pi/node_modules/@earendil-works/pi-coding-agent";
const PI_CLI = path.join(PI_PACKAGE_DIR, "dist/bundle/cli.js");
const PI_VERSION = JSON.parse(readFileSync(path.join(PI_PACKAGE_DIR, "package.json"), "utf8")).version;
const PI_SETTINGS = "/app/pi-settings.json";

const MAX_PROMPT_BYTES = 256 * 1024;
const MAX_TASK_BODY_BYTES = 4 * 1024;
// A larger body is read and dropped up to this size (so the caller gets the
// 413), then the connection is ended. The endpoint forwards at most the
// route's max_request_bytes (deploy.toml, default 4 MiB).
const MAX_DISCARD_BYTES = 8 * 1024 * 1024;
// Pi's JSONL event stream is read line by line; a longer line or stream
// ends the run.
const MAX_EVENT_LINE_BYTES = 8 * 1024 * 1024;
const MAX_EVENT_STREAM_BYTES = 64 * 1024 * 1024;
const MAX_STDERR_KEPT = 4096;
const MAX_ERROR_TEXT = 2048;
// The endpoint ends a call after 3600 s; 100 s are left for the answer and
// the connection.
const MAX_TIMEOUT_MS = 3_500_000;
const KILL_GRACE_MS = 3_000;
// POST /stream sends a comment line after this long without an event, so
// that a long silence of the model (thinking) is not taken for a dead
// connection on the way.
const HEARTBEAT_MS = 15_000;
const THINKING_LEVELS = new Set(["off", "minimal", "low", "medium", "high", "xhigh", "max"]);
const DEFAULT_BLOCKED_URL = "https://pi.dev/api/latest-version";
// Pi's built-in tools that work in this image. grep and find run ripgrep
// and fd, which the image does not have and Pi, offline, does not
// download; bash has GNU grep and find. powershell is for Windows.
const TOOLS = new Set(["read", "bash", "edit", "write", "ls"]);
const MISSING_TOOL_PROGRAMS = { grep: "ripgrep", find: "fd" };
// Tool calls kept per run (their output up to KEPT_TOOL_OUTPUT characters,
// for the task checks) and shown in a task's answer (shorter).
const MAX_TOOL_CALLS_KEPT = 200;
const KEPT_TOOL_OUTPUT = 16 * 1024;
const MAX_TOOL_CALLS_SHOWN = 60;
const SHOWN_ARGS = 300;
const SHOWN_OUTPUT = 500;

// A decimal integer in [min, max], or an error naming the setting: no
// sign, no fraction, no trailing text.
function integer(name, text, min, max) {
  if (!/^[0-9]{1,9}$/.test(text)) throw new Error(`${name} must be a decimal integer, got ${JSON.stringify(text)}`);
  const value = Number.parseInt(text, 10);
  if (value < min || value > max) throw new Error(`${name} must be ${min}..${max}, got ${value}`);
  return value;
}

// A comma-separated list of names, each in `known`, none twice.
function nameList(name, text, pattern, known, unknown) {
  if (!new RegExp(`^(${pattern}(,${pattern})*)?$`).test(text)) throw new Error(`bad ${name} ${JSON.stringify(text)}`);
  const items = text === "" ? [] : text.split(",");
  for (const item of items) if (!known.has(item)) throw new Error(unknown(item));
  if (new Set(items).size !== items.length) throw new Error(`${name} names an entry twice: ${JSON.stringify(text)}`);
  return items;
}

// The service refuses to start on a setting it does not understand, so a
// signed deployment cannot run Pi other than as its environment says.
// Provider and model must start with a letter or digit: Pi would read a
// leading "-" as an option.
function config() {
  const env = process.env;
  const provider = env.PI_AGENT_PROVIDER || "openrouter";
  const model = env.PI_AGENT_MODEL || "nvidia/nemotron-3.5-lightning:free";
  const thinking = env.PI_AGENT_THINKING || "off";
  const timeoutMs = integer("PI_AGENT_TIMEOUT_MS", env.PI_AGENT_TIMEOUT_MS || "240000", 1000, MAX_TIMEOUT_MS);
  const maxTokens = integer("PI_AGENT_MAX_TOKENS", env.PI_AGENT_MAX_TOKENS || "200000", 1000, 10_000_000);
  const maxRuns = integer("PI_AGENT_MAX_RUNS", env.PI_AGENT_MAX_RUNS || "2", 1, 8);
  const blockedUrl = env.PI_AGENT_BLOCKED_URL || DEFAULT_BLOCKED_URL;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(provider)) throw new Error(`bad PI_AGENT_PROVIDER ${JSON.stringify(provider)}`);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/~-]*$/.test(model)) throw new Error(`bad PI_AGENT_MODEL ${JSON.stringify(model)}`);
  if (!THINKING_LEVELS.has(thinking)) throw new Error(`bad PI_AGENT_THINKING ${JSON.stringify(thinking)}`);
  const tools = nameList("PI_AGENT_TOOLS", env.PI_AGENT_TOOLS || "", "[a-z_]+", TOOLS, (t) =>
    MISSING_TOOL_PROGRAMS[t]
      ? `PI_AGENT_TOOLS: Pi's ${t} tool needs ${MISSING_TOOL_PROGRAMS[t]}, which the image does not have (bash has grep and find)`
      : `PI_AGENT_TOOLS: unknown tool ${JSON.stringify(t)} (known: ${[...TOOLS].join(", ")})`,
  );
  const tasks = nameList("PI_AGENT_TASKS", env.PI_AGENT_TASKS || "", "[a-z][a-z-]*", new Set(Object.keys(TASKS)), (t) =>
    `PI_AGENT_TASKS: unknown task ${JSON.stringify(t)} (known: ${Object.keys(TASKS).join(", ")})`,
  );
  for (const task of tasks) {
    const missing = TASKS[task].tools.filter((t) => !tools.includes(t));
    if (missing.length > 0)
      throw new Error(`PI_AGENT_TASKS: task ${task} needs the tools ${missing.join(", ")}, which PI_AGENT_TOOLS does not enable`);
  }
  if (!URL.canParse(blockedUrl) || new URL(blockedUrl).protocol !== "https:")
    throw new Error(`PI_AGENT_BLOCKED_URL must be an https URL, got ${JSON.stringify(blockedUrl)}`);
  return {
    provider,
    model,
    thinking,
    tools,
    tasks,
    timeoutMs,
    maxTokens,
    maxRuns,
    sandbox: env.PI_AGENT_SANDBOX || null,
    blockedUrl,
  };
}

const CONFIG = config();
let activeRuns = 0;

function piArgs() {
  const args = [
    PI_CLI,
    "--mode", "json",
    "--offline",
    "--no-session",
    "--no-extensions",
    "--no-skills",
    "--no-prompt-templates",
    "--no-themes",
    "--no-context-files",
    "--no-mcp",
    "--no-approve",
    "--provider", CONFIG.provider,
    "--model", CONFIG.model,
    "--thinking", CONFIG.thinking,
  ];
  if (CONFIG.tools.length === 0) args.push("--no-tools");
  else args.push("--tools", CONFIG.tools.join(","));
  return args;
}

function piEnv(agentDir, home, tmp, marker) {
  // The workload environment (OpenShell's CA variables, the provider
  // placeholder) plus Pi's own settings; Pi's state and temporary files go
  // to the run's directories. Every process Pi starts inherits the run's
  // marker.
  return {
    ...process.env,
    HOME: home,
    TMPDIR: tmp,
    TMP: tmp,
    TEMP: tmp,
    PI_CODING_AGENT_DIR: agentDir,
    PI_OFFLINE: "1",
    PI_SKIP_VERSION_CHECK: "1",
    PI_TELEMETRY: "0",
    NO_COLOR: "1",
    [RUN_MARKER]: marker,
  };
}

function assistantText(message) {
  if (!message || !Array.isArray(message.content)) return "";
  return message.content
    .filter((part) => part && part.type === "text" && typeof part.text === "string")
    .map((part) => part.text)
    .join("");
}

function toolResultText(result) {
  if (!result || !Array.isArray(result.content)) return result == null ? "" : JSON.stringify(result);
  return result.content
    .map((part) => (part && part.type === "text" && typeof part.text === "string" ? part.text : `[${part && part.type}]`))
    .join("");
}

const USAGE_FIELDS = ["input", "output", "cacheRead", "cacheWrite", "totalTokens"];

function tokensOf(usage) {
  if (!usage) return 0;
  if (Number.isFinite(usage.totalTokens)) return usage.totalTokens;
  return ["input", "output", "cacheRead", "cacheWrite"].reduce((n, k) => n + (Number.isFinite(usage[k]) ? usage[k] : 0), 0);
}

function addUsage(total, usage) {
  if (!usage) return;
  for (const k of USAGE_FIELDS) if (k !== "totalTokens" && Number.isFinite(usage[k])) total[k] += usage[k];
  total.totalTokens += tokensOf(usage);
  if (usage.cost && Number.isFinite(usage.cost.total)) total.cost += usage.cost.total;
}

function zeroUsage() {
  return { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost: 0 };
}

// spawnPi(prompt, cwd, timeoutMs): runs Pi once in a new agent directory.
// Resolves to what the event stream showed; `kind` is "ok" (Pi exited 0
// and its last message did not end in error), "model_error" (the last
// message ended in error: the model call failed after Pi's retries),
// "aborted", "no_message", "timeout", "token_cap", "overflow", "cancelled"
// (options.signal aborted: the caller went away) or "spawn_error".
// options.observe, if given, sees every event of Pi's stream;
// options.maxTokens is the run's token cap (default PI_AGENT_MAX_TOKENS; a
// task's retry gets what the first attempt left).
async function spawnPi(prompt, cwd, timeoutMs, options = {}) {
  const maxTokens = options.maxTokens ?? CONFIG.maxTokens;
  const runDir = await mkdtemp(path.join(os.tmpdir(), "pi-run-"));
  const agentDir = path.join(runDir, "agent");
  const home = path.join(runDir, "home");
  const work = path.join(runDir, "work");
  const tmp = path.join(runDir, "tmp");
  try {
    await mkdir(agentDir, { mode: 0o700 });
    await mkdir(home, { mode: 0o700 });
    await mkdir(work, { mode: 0o700 });
    await mkdir(tmp, { mode: 0o700 });
    await copyFile(PI_SETTINGS, path.join(agentDir, "settings.json"));
    return await new Promise((resolve) => {
      const started = Date.now();
      const marker = randomBytes(8).toString("hex");
      const child = spawn(process.execPath, piArgs(), {
        cwd: cwd ?? work,
        env: piEnv(agentDir, home, tmp, marker),
        stdio: ["pipe", "pipe", "pipe"],
        detached: true,
      });
      const st = {
        lastAssistant: null,
        sessionHeader: null,
        retries: 0,
        settled: null,
        usage: zeroUsage(),
        modelCalls: 0,
        responseIds: [],
        toolCalls: new Map(),
        toolCallsSeen: 0,
      };
      let streamBytes = 0;
      let pending = "";
      let stderr = "";
      let stop = null;

      // Pi's process group; OpenShell's sandbox refuses a signal to a group
      // (a negative PID), so then Pi itself, and at SIGKILL every process
      // that carries the run's marker.
      const killGroup = (signal) => {
        try {
          process.kill(-child.pid, signal);
          return;
        } catch {
          // Refused, or already gone.
        }
        try {
          process.kill(child.pid, signal);
        } catch {
          // Already gone.
        }
        if (signal === "SIGKILL") killMarked(marker);
      };
      const end = (why) => {
        if (stop) return;
        stop = why;
        killGroup("SIGTERM");
        setTimeout(() => killGroup("SIGKILL"), KILL_GRACE_MS).unref();
      };
      const timer = setTimeout(() => end("timeout"), timeoutMs);
      const cancel = () => end("cancelled");
      if (options.signal) {
        if (options.signal.aborted) cancel();
        else options.signal.addEventListener("abort", cancel, { once: true });
      }

      const onEvent = (line) => {
        if (line.trim() === "") return;
        let event;
        try {
          event = JSON.parse(line);
        } catch {
          return;
        }
        if (options.observe) options.observe(event);
        switch (event.type) {
          case "session":
            st.sessionHeader = event;
            break;
          case "message_update":
            // The running usage of the response being streamed.
            if (st.usage.totalTokens + tokensOf(event.usage) > maxTokens) end("token_cap");
            break;
          case "message_end":
            if (event.message && event.message.role === "assistant") {
              st.lastAssistant = event.message;
              st.modelCalls += 1;
              addUsage(st.usage, event.message.usage);
              if (event.message.responseId) st.responseIds.push(event.message.responseId);
              if (st.usage.totalTokens > maxTokens) end("token_cap");
            }
            break;
          case "tool_execution_start":
            st.toolCallsSeen += 1;
            if (st.toolCalls.size < MAX_TOOL_CALLS_KEPT)
              st.toolCalls.set(event.toolCallId, { tool: event.toolName, args: event.args, is_error: null, output: null });
            break;
          case "tool_execution_end": {
            const call = st.toolCalls.get(event.toolCallId);
            if (call) {
              call.is_error = Boolean(event.isError);
              call.output = truncate(toolResultText(event.result), KEPT_TOOL_OUTPUT);
              if (Number.isFinite(event.durationMs)) call.duration_ms = event.durationMs;
            }
            break;
          }
          case "auto_retry_start":
            st.retries += 1;
            break;
          case "agent_settled":
            st.settled = event;
            break;
          default:
        }
      };

      // A UTF-8 character split across two chunks is decoded whole.
      const decoder = new StringDecoder("utf8");
      child.stdout.on("data", (chunk) => {
        if (stop === "overflow") return;
        streamBytes += chunk.length;
        if (streamBytes > MAX_EVENT_STREAM_BYTES) {
          stop = "overflow";
          killGroup("SIGKILL");
          return;
        }
        pending += decoder.write(chunk);
        let nl;
        while ((nl = pending.indexOf("\n")) >= 0) {
          onEvent(pending.slice(0, nl));
          pending = pending.slice(nl + 1);
        }
        if (pending.length > MAX_EVENT_LINE_BYTES) {
          stop = "overflow";
          killGroup("SIGKILL");
        }
      });
      child.stderr.on("data", (chunk) => {
        if (stderr.length < MAX_STDERR_KEPT) stderr += chunk.toString("utf8");
      });
      child.stdin.on("error", () => {});
      child.stdin.end(prompt);

      const finish = (extra) => {
        clearTimeout(timer);
        if (options.signal) options.signal.removeEventListener("abort", cancel);
        // What the run started and left running (Pi starts each bash
        // command in a process group of its own).
        killMarked(marker);
        const last = st.lastAssistant;
        const stopReason = last ? last.stopReason || null : null;
        let kind = extra.kind;
        if (!kind) {
          if (stop) kind = stop;
          else if (!last) kind = "no_message";
          else if (stopReason === "error") kind = "model_error";
          else if (stopReason === "aborted") kind = "aborted";
          else if (extra.code !== 0) kind = "model_error";
          else kind = "ok";
        }
        resolve({
          kind,
          duration_ms: Date.now() - started,
          exit_code: extra.code ?? null,
          signal: extra.signal ?? null,
          retries: st.retries,
          session_id: st.sessionHeader ? st.sessionHeader.id : null,
          last,
          stop_reason: stopReason,
          aborted: st.settled ? Boolean(st.settled.aborted) : null,
          usage: st.usage,
          model_calls: st.modelCalls,
          response_ids: st.responseIds,
          tool_calls: [...st.toolCalls.values()],
          tool_calls_total: st.toolCallsSeen,
          stderr: truncate(stderr.trim(), MAX_ERROR_TEXT),
          spawn_error: extra.spawnError ?? null,
        });
      };
      child.on("error", (err) => finish({ kind: "spawn_error", spawnError: String(err) }));
      child.on("close", (code, signal) => {
        if (stop !== "overflow") onEvent(pending + decoder.end());
        finish({ code, signal });
      });
    });
  } finally {
    // As a task's workspace is removed: a directory the run made read-only
    // is unlocked first. A failure does not change the run's answer.
    await removeWorkspace({ dir: runDir }).catch((err) => {
      process.stderr.write(`could not remove a run directory: ${err.code || err.message}\n`);
    });
  }
}

function runError(run) {
  switch (run.kind) {
    case "timeout":
      return `pi did not finish within the time limit (${CONFIG.timeoutMs} ms for the call)`;
    case "token_cap":
      return `the run's model calls used more than PI_AGENT_MAX_TOKENS (${CONFIG.maxTokens}) tokens; pi was stopped`;
    case "overflow":
      return "pi's event stream was too large";
    case "cancelled":
      return "the caller went away; pi was stopped";
    case "spawn_error":
      return `failed to start pi: ${run.spawn_error}`;
    case "no_message":
      return "pi produced no assistant message";
    default:
      return truncate(String((run.last && run.last.errorMessage) || `pi exited with ${run.exit_code ?? run.signal}`), MAX_ERROR_TEXT);
  }
}

// POST /prompt and POST /stream: runs Pi once in an empty directory
// (options as spawnPi's). Resolves to {status, payload}.
async function runPrompt(prompt, options = {}) {
  const run = await spawnPi(prompt, null, CONFIG.timeoutMs, options);
  const base = {
    pi_version: PI_VERSION,
    provider: CONFIG.provider,
    model: CONFIG.model,
    thinking: CONFIG.thinking,
    tools: CONFIG.tools,
    duration_ms: run.duration_ms,
    exit_code: run.exit_code,
    signal: run.signal,
    retries: run.retries,
  };
  if (run.kind === "spawn_error") return { status: 500, payload: { error: "failed to start pi", detail: run.spawn_error } };
  if (run.kind === "timeout") return { status: 504, payload: { ...base, error: `pi did not finish within ${CONFIG.timeoutMs} ms` } };
  if (run.kind === "overflow" || run.kind === "token_cap") return { status: 502, payload: { ...base, error: runError(run) } };
  if (run.kind === "cancelled") return { status: 499, payload: { ...base, error: runError(run) } };
  if (!run.last) return { status: 502, payload: { ...base, error: runError(run), stderr: run.stderr } };
  const result = {
    ...base,
    session_id: run.session_id,
    stop_reason: run.stop_reason,
    response_model: run.last.model || null,
    response_id: run.last.responseId || null,
    usage: run.last.usage || null,
    aborted: run.aborted,
    answer: assistantText(run.last),
  };
  if (run.kind !== "ok") {
    result.error = runError(run);
    return { status: 502, payload: result };
  }
  return { status: 200, payload: result };
}

function shownToolCalls(calls) {
  return calls.slice(0, MAX_TOOL_CALLS_SHOWN).map((c) => ({
    tool: c.tool,
    args: truncate(JSON.stringify(c.args ?? null), SHOWN_ARGS),
    is_error: c.is_error,
    output: c.output === null ? null : truncate(c.output, SHOWN_OUTPUT),
  }));
}

// POST /task: runs the task `name` (enabled in PI_AGENT_TASKS) in a fresh
// workspace and checks the result itself. A run whose model call failed
// (after Pi's own retries) is started once more, in another fresh
// workspace, if enough of the time limit and of the token cap is left
// (attemptLimits); the retry gets only what is left of both, and the
// check ends at the time limit too. Resolves to {status, payload}.
async function runTask(name) {
  const started = Date.now();
  const deadline = started + CONFIG.timeoutMs;
  const usage = zeroUsage();
  const attempts = [];
  let run = null;
  let verdict = null;
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const limits = attemptLimits({
      attempt,
      started,
      timeoutMs: CONFIG.timeoutMs,
      caps: { tokens: CONFIG.maxTokens },
      used: { tokens: usage.totalTokens },
    });
    if (!limits) break;
    const ws = await prepareWorkspace(name);
    try {
      run = await spawnPi(ws.prompt, ws.dir, limits.timeMs, { maxTokens: limits.caps.tokens });
      addUsage(usage, run.usage);
      attempts.push({
        attempt,
        kind: run.kind,
        stop_reason: run.stop_reason,
        duration_ms: run.duration_ms,
        model_calls: run.model_calls,
        tool_calls: run.tool_calls_total,
        error: run.kind === "ok" ? undefined : runError(run),
      });
      if (run.kind === "ok") {
        verdict = await verifyTask(
          name,
          { ws, toolCalls: run.tool_calls, answer: assistantText(run.last), before: ws.before, deadline },
          { probe },
        );
        break;
      }
      // Clean up what the run may have made outside its workspace.
      if (TASKS[name].after) await TASKS[name].after(ws);
    } finally {
      await removeWorkspace(ws);
    }
    if (run.kind !== "model_error" && run.kind !== "no_message") break;
  }
  const payload = {
    task: name,
    passed: verdict ? verdict.passed : false,
    check: verdict ? verdict.check : null,
    answer: run && run.last ? truncate(assistantText(run.last), 4000) : null,
    tool_calls: run ? shownToolCalls(run.tool_calls) : [],
    tool_calls_total: run ? run.tool_calls_total : 0,
    usage: { input: usage.input, output: usage.output, cacheRead: usage.cacheRead, cacheWrite: usage.cacheWrite, totalTokens: usage.totalTokens },
    // Pi's estimate from its built-in price list, in US dollars; the
    // provider bills by its own records (response_ids).
    cost: Number(usage.cost.toFixed(8)),
    duration_ms: Date.now() - started,
    model: CONFIG.model,
    response_model: run && run.last ? run.last.model || null : null,
    response_ids: run ? run.response_ids : [],
    stop_reason: run ? run.stop_reason : null,
    attempts,
    pi_version: PI_VERSION,
    provider: CONFIG.provider,
    thinking: CONFIG.thinking,
    tools: CONFIG.tools,
    max_tokens: CONFIG.maxTokens,
  };
  if (verdict) return { status: 200, payload };
  if (!run) return { status: 504, payload: { ...payload, error: "no time left to run pi" } };
  payload.error = runError(run);
  return { status: run.kind === "timeout" ? 504 : 502, payload };
}

// The failure of an outbound connection, named as demo-agent names it.
function classify(err) {
  const code = (err && (err.code || (err.cause && err.cause.code))) || null;
  let failure = "other";
  if (code === "EACCES") failure = "policy_denied";
  else if (code === "ENOTFOUND" || code === "EAI_AGAIN") failure = "dns";
  else if (code === "ETIMEDOUT" || code === "timeout") failure = "timeout";
  else if (code === "ECONNREFUSED") failure = "refused";
  else if (code === "ENETUNREACH" || code === "EHOSTUNREACH") failure = "unreachable";
  else if (typeof code === "string" && (code.startsWith("ERR_TLS") || code.startsWith("ERR_SSL") || code.includes("CERT")))
    failure = "tls";
  return { denied: failure === "policy_denied", failure, errno: code, detail: String(err && err.message) };
}

function probe(url) {
  return new Promise((resolve) => {
    let req;
    try {
      req = https.get(url, { headers: { "User-Agent": SERVICE }, timeout: 5000 }, (res) => {
        res.resume();
        resolve({ reached: true, status: res.statusCode });
      });
    } catch (err) {
      resolve({ reached: false, ...classify(err) });
      return;
    }
    req.on("timeout", () => req.destroy(Object.assign(new Error("timeout"), { code: "timeout" })));
    req.on("error", (err) => resolve({ reached: false, ...classify(err) }));
  });
}

function reply(res, status, payload) {
  const body = Buffer.from(`${JSON.stringify(payload)}\n`);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
    // One request per connection, as the demo agent (HTTP/1.0) does: the
    // gateway never reuses a connection this service has closed.
    Connection: "close",
  });
  res.end(body);
}

// The request body, at most `limit` bytes. A larger body is read to its end
// and dropped, so that the caller receives the 413 instead of a reset
// connection; one over MAX_DISCARD_BYTES ends the connection. A body that
// ends before its declared end (a short read: the endpoint, or the caller,
// aborted it) rejects with `aborted` set, and is never used.
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const aborted = () => reject(Object.assign(new Error("request body aborted (short read)"), { aborted: true }));
    req.on("close", () => {
      if (!req.complete) aborted();
    });
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_DISCARD_BYTES) {
        reject(Object.assign(new Error("body too large"), { status: 413 }));
        req.destroy();
      } else if (size <= limit) {
        chunks.push(chunk);
      }
    });
    req.on("end", () => {
      if (size > limit) reject(Object.assign(new Error("body too large"), { status: 413 }));
      else resolve(Buffer.concat(chunks));
    });
    req.on("error", (err) => (req.complete ? reject(err) : aborted()));
  });
}

// Answers a request whose body could not be read: nothing for an aborted
// one (the connection is gone; it is only logged), otherwise the status of
// the error (413) or 400.
function bodyError(req, res, err, extra) {
  if (err.aborted) {
    process.stderr.write(`${req.method} ${(req.url || "/").split("?", 1)[0]}: ${err.message}; nothing was run\n`);
    res.destroy();
    return;
  }
  reply(res, err.status || 400, { error: err.status ? err.message : `bad request: ${err.message}`, ...extra });
}

// A JSON object body with exactly one string field `field`: anything else
// (a "model" a caller might expect to choose, say) is refused rather than
// ignored.
function onlyField(body, field) {
  const parsed = JSON.parse(body.toString("utf8"));
  const plain = parsed !== null && typeof parsed === "object" && !Array.isArray(parsed);
  if (!plain || Object.keys(parsed).join(",") !== field || typeof parsed[field] !== "string")
    throw new Error(`expected exactly {"${field}": "..."}`);
  return parsed[field];
}

function contentType(req) {
  return (req.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
}

// The prompt of a POST /prompt body: JSON exactly {"prompt": "..."}, or
// any other content type as plain text.
function promptFrom(req, body) {
  if (contentType(req) === "application/json") return onlyField(body, "prompt");
  return body.toString("utf8");
}

// POST /stream: one of the PI_AGENT_MAX_RUNS runs (or 429), answered as a
// text/event-stream (see the routes above).
async function streamRun(req, res, prompt) {
  // Without chunked transfer coding, an HTTP/1.0 answer would end only with
  // the connection, which OpenShell's relay does not pass on.
  if (req.httpVersion !== "1.1") {
    reply(res, 505, { error: "POST /stream sends its answer in chunks, which needs HTTP/1.1" });
    return;
  }
  if (activeRuns >= CONFIG.maxRuns) {
    reply(res, 429, { error: "busy", max_runs: CONFIG.maxRuns });
    return;
  }
  activeRuns += 1;
  const caller = req.headers["x-vos-caller"] || null;
  const gone = new AbortController();
  res.on("error", () => {});
  res.on("close", () => {
    if (!res.writableFinished) gone.abort();
  });
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-store",
    Connection: "close",
  });
  const open = () => !res.destroyed && !res.writableEnded;
  let heartbeat = null;
  const beat = () => {
    clearTimeout(heartbeat);
    heartbeat = setTimeout(() => {
      if (open()) res.write(": keep-alive\n\n");
      beat();
    }, HEARTBEAT_MS);
  };
  const send = (name, data) => {
    if (!open()) return;
    res.write(`event: ${name}\ndata: ${JSON.stringify(data)}\n\n`);
    beat();
  };
  try {
    send("run", {
      caller,
      sandbox: CONFIG.sandbox,
      pi_version: PI_VERSION,
      provider: CONFIG.provider,
      model: CONFIG.model,
      thinking: CONFIG.thinking,
      tools: CONFIG.tools,
      timeout_ms: CONFIG.timeoutMs,
    });
    const observe = (event) => {
      if (event.type === "message_update" && event.assistantMessageEvent && event.assistantMessageEvent.type === "text_delta")
        send("message_update", event);
      else if (event.type === "message_end" && event.message && event.message.role === "assistant") send("message_end", event);
    };
    const { status, payload } = await runPrompt(prompt, { observe, signal: gone.signal });
    if (status === 499) process.stderr.write("POST /stream: the caller went away; pi was stopped\n");
    send("done", { status, caller, ...payload });
  } finally {
    clearTimeout(heartbeat);
    activeRuns -= 1;
    if (open()) res.end();
  }
}

// Runs `work` as one of the PI_AGENT_MAX_RUNS runs, or answers 429.
async function asRun(req, res, work) {
  if (activeRuns >= CONFIG.maxRuns) {
    reply(res, 429, { error: "busy", max_runs: CONFIG.maxRuns });
    return;
  }
  activeRuns += 1;
  try {
    const { status, payload } = await work();
    reply(res, status, { caller: req.headers["x-vos-caller"] || null, ...payload });
  } finally {
    activeRuns -= 1;
  }
}

async function handle(req, res) {
  const route = (req.url || "/").split("?", 1)[0];
  const identity = { sandbox: CONFIG.sandbox, target: req.url };
  if (req.method === "GET" && route === "/") {
    reply(res, 200, {
      service: SERVICE,
      version: VERSION,
      pi_version: PI_VERSION,
      node_version: process.version,
      provider: CONFIG.provider,
      model: CONFIG.model,
      thinking: CONFIG.thinking,
      tools: CONFIG.tools,
      tasks: CONFIG.tasks,
      timeout_ms: CONFIG.timeoutMs,
      max_tokens: CONFIG.maxTokens,
      caller: req.headers["x-vos-caller"] || null,
      uid: process.getuid(),
      time: Math.floor(Date.now() / 1000),
      ...identity,
    });
  } else if (req.method === "GET" && route === "/healthz") {
    reply(res, 200, { status: "ok" });
  } else if (req.method === "GET" && route === "/blocked") {
    const result = await probe(CONFIG.blockedUrl);
    reply(res, result.reached || result.denied ? 200 : 502, { target: CONFIG.blockedUrl, ...result });
  } else if (req.method === "POST" && (route === "/prompt" || route === "/stream")) {
    let prompt;
    try {
      prompt = promptFrom(req, await readBody(req, MAX_PROMPT_BYTES));
    } catch (err) {
      bodyError(req, res, err, { limit: MAX_PROMPT_BYTES });
      return;
    }
    if (prompt.trim() === "") {
      reply(res, 400, { error: "empty prompt" });
      return;
    }
    if (route === "/stream") await streamRun(req, res, prompt);
    else await asRun(req, res, () => runPrompt(prompt));
  } else if (req.method === "POST" && route === "/task") {
    if (CONFIG.tasks.length === 0) {
      reply(res, 403, { error: "tasks are off: the deployment does not set PI_AGENT_TASKS" });
      return;
    }
    let name;
    try {
      const body = await readBody(req, MAX_TASK_BODY_BYTES);
      if (contentType(req) !== "application/json") throw new Error("the body must be JSON (Content-Type: application/json)");
      name = onlyField(body, "task");
    } catch (err) {
      bodyError(req, res, err, { tasks: CONFIG.tasks });
      return;
    }
    if (!CONFIG.tasks.includes(name)) {
      reply(res, 400, { error: `unknown task ${JSON.stringify(truncate(name, 64))}`, tasks: CONFIG.tasks });
      return;
    }
    await asRun(req, res, () => runTask(name));
  } else {
    reply(res, 404, { error: "not found", path: route, ...identity });
  }
}

function main() {
  const { values } = parseArgs({
    options: { host: { type: "string", default: "127.0.0.1" }, port: { type: "string", default: "8080" } },
  });
  const port = integer("--port", values.port, 1, 65535);
  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      if (!res.headersSent) reply(res, 500, { error: "internal error", detail: String(err) });
      else res.destroy();
    });
  });
  server.listen(port, values.host, () => {
    const tasks = CONFIG.tasks.length > 0 ? `, tasks ${CONFIG.tasks.join(",")}` : "";
    process.stderr.write(
      `${SERVICE} listening on ${values.host}:${values.port} (pi ${PI_VERSION}, ${CONFIG.provider}/${CONFIG.model}${tasks})\n`,
    );
  });
}

main();
