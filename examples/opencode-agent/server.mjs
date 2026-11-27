// SPDX-License-Identifier: Apache-2.0
//
// An HTTP service that runs the opencode coding agent (https://opencode.ai)
// once per request, for the vopenshell opencode-agent example. Node.js
// standard library only; opencode itself is the executable
// /usr/local/bin/opencode.
//
// It listens on 127.0.0.1 only (OpenShell's service route relays to the
// sandbox loopback). The vopenshell endpoint forwards /agent/<sandbox>/<path>
// to it as /<path>, passes the answer on as it arrives and ends a call after
// 3600 seconds. A run (a task: its retry and check included) is limited to
// OPENCODE_AGENT_TIMEOUT_MS (default 240 s, at most 3500 s); a caller waits
// longer than that with `vopenshell call --timeout`.
//
// Routes (the same as the pi-agent example's, but its POST /stream):
//
//   GET  /          service description: opencode version, provider, model,
//                   tools, tasks, limits, the caller key the endpoint
//                   verified (header x-vos-caller; null in public access)
//   GET  /healthz   "ok"
//   POST /prompt    runs opencode once on the prompt and answers with its
//                   final text. Body: JSON exactly {"prompt": "..."}, or
//                   plain text; at most 256 KiB. 400 for a bad or empty
//                   body, 413 for a larger one, 429 while
//                   OPENCODE_AGENT_MAX_RUNS runs are in progress. A body
//                   that ends before its declared end (the endpoint or the
//                   caller aborted it) runs nothing.
//   GET  /blocked   tries OPENCODE_AGENT_BLOCKED_URL (default
//                   https://models.opencode.ai/api.json, opencode's model
//                   catalog, which the example policy denies) and reports
//                   how the connection failed
//   POST /task      only with OPENCODE_AGENT_TASKS: runs one of the fixed
//                   tasks of tasks.mjs, then checks the result itself.
//                   Body: JSON exactly {"task": "<name>"}; the caller
//                   chooses a task, not what opencode is told. 200 with the
//                   check's verdict (`passed`) once opencode finished, 502
//                   when opencode failed after one automatic retry, 504 over
//                   the time limit, 403 without OPENCODE_AGENT_TASKS, 400
//                   for another body or task.
//
// Everything that decides what opencode does comes from the environment,
// which the owner signs into the deployment: OPENCODE_AGENT_MODEL (an
// OpenRouter model ID), OPENCODE_AGENT_TOOLS (default empty: no tools),
// OPENCODE_AGENT_TASKS (default empty: no POST /task),
// OPENCODE_AGENT_TIMEOUT_MS, OPENCODE_AGENT_MAX_TOKENS (tokens of all model
// calls of one run, default 200000), OPENCODE_AGENT_MAX_STEPS (steps, that
// is model calls, of one run, default 30), OPENCODE_AGENT_MAX_RUNS
// (concurrent runs, default 1: one run of opencode took up to about 670
// MiB of memory in our tests), OPENCODE_AGENT_BLOCKED_URL. A caller
// supplies only the prompt or the task name. The service does not start if
// a setting is invalid. The provider is always OpenRouter: opencode's
// configuration (/opt/opencode/config/opencode/opencode.json, read-only)
// enables no other.
//
// Each run gets new data, state, cache, home and temporary directories and
// an empty working directory under /tmp (a task: a new workspace under
// /sandbox/tasks), removed afterwards (also a directory the run made
// read-only), so no opencode state of one run (its session database, logs)
// reaches the next (the model provider may keep what it receives).
// Processes a run leaves behind are killed when it ends (see killMarked in
// tasks.mjs). opencode starts with its configuration
// directory read-only (so it does not install its plugin package from the
// npm registry), without its model catalog download, update check,
// sharing, default or external plugins, LSP servers, formatters, project
// configuration, Claude Code files or external skills, without title,
// summary or compaction requests, and with at most MAX_OUTPUT_TOKENS output
// tokens per model call. Its configuration's limit of 30 steps is only
// advice to the model (opencode keeps running the tools the model calls),
// so the service enforces OPENCODE_AGENT_MAX_STEPS itself, besides the
// time limit and the token cap. In the
// runs traced for this example (opencode 1.18.35), its only network
// destination was the model provider; the sandbox policy denies every
// other destination either way. The provider key opencode sees is
// OpenShell's placeholder; the supervisor replaces it only on requests to
// the provider's endpoint.
//
// opencode runs with --format json: the service reads its event stream
// (step_start, text, tool_use, step_finish, error) and answers with the
// text of the last step, the stop reason, the token usage and opencode's
// cost estimate. A failed run (an error event, or a nonzero exit) answers
// 502, a run over the time limit 504. A run whose model calls together
// use more than OPENCODE_AGENT_MAX_TOKENS tokens is stopped (502), and so
// is one whose OPENCODE_AGENT_MAX_STEPS-th step ended without a final
// answer (the model asked for more tools): the service counts opencode's
// step_finish events and stops opencode at once, so at most the request of
// one more step may have started.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdir, mkdtemp } from "node:fs/promises";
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

const SERVICE = "vopenshell-opencode-agent";
const VERSION = "2";

const OPENCODE = "/usr/local/bin/opencode";
const OPENCODE_PACKAGE = "opencode-linux-x64-baseline";
// The version package-lock.json pinned (the build checks that the binary
// reports it).
const OPENCODE_VERSION = JSON.parse(readFileSync("/opt/opencode/package-lock.json", "utf8")).packages[
  `node_modules/${OPENCODE_PACKAGE}`
].version;
// XDG_CONFIG_HOME of every run: holds opencode/opencode.json, read-only.
const OPENCODE_CONFIG_HOME = "/opt/opencode/config";
const PROVIDER = "openrouter";

const MAX_PROMPT_BYTES = 256 * 1024;
const MAX_TASK_BODY_BYTES = 4 * 1024;
// A larger body is read and dropped up to this size (so the caller gets the
// 413), then the connection is ended. The endpoint forwards at most the
// route's max_request_bytes (deploy.toml, default 4 MiB).
const MAX_DISCARD_BYTES = 8 * 1024 * 1024;
// opencode's JSONL event stream is read line by line; a longer line or
// stream ends the run.
const MAX_EVENT_LINE_BYTES = 8 * 1024 * 1024;
const MAX_EVENT_STREAM_BYTES = 64 * 1024 * 1024;
const MAX_STDERR_KEPT = 4096;
const MAX_ERROR_TEXT = 2048;
// Output tokens of one model call (opencode's own default is 32000).
const MAX_OUTPUT_TOKENS = 8192;
// The step_finish reason of a step that ended with the model's final
// answer (opencode's own name, as in its event stream); any other reason
// means the model asked for tools, and opencode would call it again.
const FINAL_STEP_REASON = "stop";
// The endpoint ends a call after 3600 s; 100 s are left for the answer and
// the connection.
const MAX_TIMEOUT_MS = 3_500_000;
const KILL_GRACE_MS = 3_000;
const DEFAULT_MODEL = "nvidia/nemotron-3.5-lightning:free";
const DEFAULT_BLOCKED_URL = "https://models.opencode.ai/api.json";
// opencode's built-in tools that this service can enable, with the
// permission that controls each. opencode has one permission, edit, for
// its edit and write tools, so a deployment names both or neither. Its
// other tools (task: subagents; todowrite; skill; question) stay off.
const TOOL_PERMISSIONS = {
  bash: "bash",
  read: "read",
  edit: "edit",
  write: "edit",
  glob: "glob",
  grep: "grep",
  webfetch: "webfetch",
};
const TOOLS = new Set(Object.keys(TOOL_PERMISSIONS));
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
// signed deployment cannot run opencode other than as its environment
// says. The model must start with a letter or digit: opencode would read
// a leading "-" as an option.
function config() {
  const env = process.env;
  const model = env.OPENCODE_AGENT_MODEL || DEFAULT_MODEL;
  const timeoutMs = integer("OPENCODE_AGENT_TIMEOUT_MS", env.OPENCODE_AGENT_TIMEOUT_MS || "240000", 1000, MAX_TIMEOUT_MS);
  const maxTokens = integer("OPENCODE_AGENT_MAX_TOKENS", env.OPENCODE_AGENT_MAX_TOKENS || "200000", 1000, 10_000_000);
  const maxSteps = integer("OPENCODE_AGENT_MAX_STEPS", env.OPENCODE_AGENT_MAX_STEPS || "30", 1, 1000);
  const maxRuns = integer("OPENCODE_AGENT_MAX_RUNS", env.OPENCODE_AGENT_MAX_RUNS || "1", 1, 8);
  const blockedUrl = env.OPENCODE_AGENT_BLOCKED_URL || DEFAULT_BLOCKED_URL;
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/~-]*$/.test(model)) throw new Error(`bad OPENCODE_AGENT_MODEL ${JSON.stringify(model)}`);
  const tools = nameList(
    "OPENCODE_AGENT_TOOLS",
    env.OPENCODE_AGENT_TOOLS || "",
    "[a-z]+",
    TOOLS,
    (t) => `OPENCODE_AGENT_TOOLS: unknown tool ${JSON.stringify(t)} (known: ${[...TOOLS].join(", ")})`,
  );
  if (tools.includes("edit") !== tools.includes("write"))
    throw new Error("OPENCODE_AGENT_TOOLS: opencode's edit and write tools share one permission; name both or neither");
  const tasks = nameList("OPENCODE_AGENT_TASKS", env.OPENCODE_AGENT_TASKS || "", "[a-z][a-z-]*", new Set(Object.keys(TASKS)), (t) =>
    `OPENCODE_AGENT_TASKS: unknown task ${JSON.stringify(t)} (known: ${Object.keys(TASKS).join(", ")})`,
  );
  for (const task of tasks) {
    const missing = TASKS[task].tools.filter((t) => !tools.includes(t));
    if (missing.length > 0)
      throw new Error(
        `OPENCODE_AGENT_TASKS: task ${task} needs the tools ${missing.join(", ")}, which OPENCODE_AGENT_TOOLS does not enable`,
      );
  }
  if (!URL.canParse(blockedUrl) || new URL(blockedUrl).protocol !== "https:")
    throw new Error(`OPENCODE_AGENT_BLOCKED_URL must be an https URL, got ${JSON.stringify(blockedUrl)}`);
  return {
    model,
    tools,
    tasks,
    timeoutMs,
    maxTokens,
    maxSteps,
    maxRuns,
    sandbox: env.OPENCODE_AGENT_SANDBOX || null,
    blockedUrl,
  };
}

const CONFIG = config();
let activeRuns = 0;

// The run's permissions, on top of the image's configuration (which
// denies everything): the enabled tools, and paths outside the working
// directory (opencode would otherwise ask, and `opencode run` turns every
// question into a refusal). What a tool may reach is the sandbox's
// business: its filesystem and network policy apply to opencode and every
// process it starts.
function permissionConfig() {
  const permission = {};
  for (const tool of CONFIG.tools) permission[TOOL_PERMISSIONS[tool]] = "allow";
  if (CONFIG.tools.length > 0) permission.external_directory = "allow";
  return JSON.stringify({ permission });
}

function opencodeArgs() {
  return ["run", "--format", "json", "--model", `${PROVIDER}/${CONFIG.model}`];
}

function opencodeEnv(runDir, cwd, marker) {
  // The workload environment (OpenShell's CA variables, the provider
  // placeholder) without any opencode or XDG setting of its own, plus the
  // run's: opencode's state goes to the run's directories. Every process
  // opencode starts inherits the run's marker.
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("OPENCODE_") && !k.startsWith("XDG_")) env[k] = v;
  return {
    ...env,
    HOME: path.join(runDir, "home"),
    // opencode takes its project directory from PWD before the working
    // directory.
    PWD: cwd,
    TMPDIR: path.join(runDir, "tmp"),
    XDG_CONFIG_HOME: OPENCODE_CONFIG_HOME,
    XDG_DATA_HOME: path.join(runDir, "data"),
    XDG_STATE_HOME: path.join(runDir, "state"),
    XDG_CACHE_HOME: path.join(runDir, "cache"),
    OPENCODE_CONFIG_CONTENT: permissionConfig(),
    OPENCODE_DISABLE_AUTOUPDATE: "1",
    OPENCODE_DISABLE_MODELS_FETCH: "1",
    OPENCODE_DISABLE_SHARE: "1",
    OPENCODE_DISABLE_DEFAULT_PLUGINS: "1",
    OPENCODE_PURE: "1",
    OPENCODE_DISABLE_LSP_DOWNLOAD: "1",
    OPENCODE_DISABLE_CLAUDE_CODE: "1",
    OPENCODE_DISABLE_EXTERNAL_SKILLS: "1",
    OPENCODE_DISABLE_PROJECT_CONFIG: "1",
    OPENCODE_EXPERIMENTAL_OUTPUT_TOKEN_MAX: String(MAX_OUTPUT_TOKENS),
    BUN_RUNTIME_TRANSPILER_CACHE_PATH: "0",
    NO_COLOR: "1",
    [RUN_MARKER]: marker,
  };
}

function zeroUsage() {
  return { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost: 0 };
}

// Adds the tokens and cost of one opencode step_finish part. opencode
// counts reasoning tokens apart from output tokens; they are output here,
// as the provider bills them.
function addStep(total, part) {
  const t = part && part.tokens;
  const n = (v) => (Number.isFinite(v) ? v : 0);
  if (t) {
    const cache = t.cache || {};
    total.input += n(t.input);
    total.output += n(t.output) + n(t.reasoning);
    total.cacheRead += n(cache.read);
    total.cacheWrite += n(cache.write);
    total.totalTokens += Number.isFinite(t.total)
      ? t.total
      : n(t.input) + n(t.output) + n(t.reasoning) + n(cache.read) + n(cache.write);
  }
  if (part && Number.isFinite(part.cost)) total.cost += part.cost;
}

function errorText(error) {
  if (!error) return "unknown error";
  if (error.data && typeof error.data.message === "string") return error.data.message;
  return String(error.message || error.name || JSON.stringify(error));
}

// spawnOpencode(prompt, cwd, timeoutMs): runs `opencode run` once in new
// run directories. Resolves to what the event stream showed; `kind` is
// "ok" (opencode exited 0 and reported no error), "model_error" (an error
// event, or a nonzero exit: the model call failed after opencode's
// retries, say), "no_message" (no step finished), "timeout", "token_cap",
// "step_cap", "overflow" or "spawn_error". options.maxTokens and
// options.maxSteps are the run's caps (default OPENCODE_AGENT_MAX_TOKENS and
// OPENCODE_AGENT_MAX_STEPS; a task's retry gets what the first attempt
// left).
async function spawnOpencode(prompt, cwd, timeoutMs, options = {}) {
  const maxTokens = options.maxTokens ?? CONFIG.maxTokens;
  const maxSteps = options.maxSteps ?? CONFIG.maxSteps;
  const runDir = await mkdtemp(path.join(os.tmpdir(), "opencode-run-"));
  try {
    for (const d of ["home", "tmp", "data", "state", "cache", "work"]) await mkdir(path.join(runDir, d), { mode: 0o700 });
    const dir = cwd ?? path.join(runDir, "work");
    return await new Promise((resolve) => {
      const started = Date.now();
      const marker = randomBytes(8).toString("hex");
      const child = spawn(OPENCODE, opencodeArgs(), {
        cwd: dir,
        env: opencodeEnv(runDir, dir, marker),
        stdio: ["pipe", "pipe", "pipe"],
        detached: true,
      });
      const st = {
        sessionId: null,
        steps: 0,
        lastReason: null,
        stepText: [],
        lastText: null,
        errors: [],
        usage: zeroUsage(),
        toolCalls: [],
        toolCallsSeen: 0,
      };
      let streamBytes = 0;
      let pending = "";
      let stderr = "";
      let stop = null;

      // opencode's process group; OpenShell's sandbox refuses a signal to a
      // group (a negative PID), so then opencode itself, and at SIGKILL
      // every process that carries the run's marker.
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

      const onEvent = (line) => {
        if (line.trim() === "") return;
        let event;
        try {
          event = JSON.parse(line);
        } catch {
          return;
        }
        if (typeof event.sessionID === "string" && !st.sessionId) st.sessionId = event.sessionID;
        const part = event.part || {};
        switch (event.type) {
          case "step_start":
            st.stepText = [];
            break;
          case "text":
            if (typeof part.text === "string") {
              st.stepText.push(part.text);
              st.lastText = st.stepText.join("\n");
            }
            break;
          case "tool_use": {
            st.toolCallsSeen += 1;
            if (st.toolCalls.length >= MAX_TOOL_CALLS_KEPT) break;
            const state = part.state || {};
            const time = state.time || {};
            const call = {
              tool: part.tool,
              args: state.input ?? null,
              is_error: state.status === "error",
              output: truncate(String(state.status === "error" ? state.error ?? "" : state.output ?? ""), KEPT_TOOL_OUTPUT),
            };
            if (Number.isFinite(time.start) && Number.isFinite(time.end)) call.duration_ms = time.end - time.start;
            st.toolCalls.push(call);
            break;
          }
          case "step_finish":
            st.steps += 1;
            st.lastReason = part.reason ?? null;
            addStep(st.usage, part);
            if (st.usage.totalTokens > maxTokens) end("token_cap");
            // The last step allowed, and the model wants another one.
            else if (st.steps >= maxSteps && st.lastReason !== FINAL_STEP_REASON) end("step_cap");
            break;
          case "error":
            st.errors.push(errorText(event.error));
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
        // What the run started and left running.
        killMarked(marker);
        let kind = extra.kind;
        if (!kind) {
          if (stop) kind = stop;
          else if (st.errors.length > 0 || extra.code !== 0) kind = "model_error";
          else if (st.steps === 0) kind = "no_message";
          else kind = "ok";
        }
        resolve({
          kind,
          duration_ms: Date.now() - started,
          exit_code: extra.code ?? null,
          signal: extra.signal ?? null,
          session_id: st.sessionId,
          steps: st.steps,
          stop_reason: st.lastReason,
          answer: st.lastText ?? "",
          errors: st.errors,
          usage: st.usage,
          tool_calls: st.toolCalls,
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
      return `opencode did not finish within the time limit (${CONFIG.timeoutMs} ms for the call)`;
    case "token_cap":
      return `the run's model calls used more than OPENCODE_AGENT_MAX_TOKENS (${CONFIG.maxTokens}) tokens; opencode was stopped`;
    case "step_cap":
      return `the run reached OPENCODE_AGENT_MAX_STEPS (${CONFIG.maxSteps}) steps without a final answer; opencode was stopped`;
    case "overflow":
      return "opencode's event stream was too large";
    case "spawn_error":
      return `failed to start opencode: ${run.spawn_error}`;
    case "no_message":
      return "opencode finished no step";
    default:
      if (run.errors.length > 0) return truncate(run.errors.join("\n"), MAX_ERROR_TEXT);
      return truncate(`opencode exited with ${run.exit_code ?? run.signal}${run.stderr ? `: ${run.stderr}` : ""}`, MAX_ERROR_TEXT);
  }
}

function usageOf(usage) {
  return {
    input: usage.input,
    output: usage.output,
    cacheRead: usage.cacheRead,
    cacheWrite: usage.cacheWrite,
    totalTokens: usage.totalTokens,
  };
}

// POST /prompt: runs opencode once in an empty directory. Resolves to
// {status, payload}.
async function runPrompt(prompt) {
  const run = await spawnOpencode(prompt, null, CONFIG.timeoutMs);
  const base = {
    opencode_version: OPENCODE_VERSION,
    provider: PROVIDER,
    model: CONFIG.model,
    tools: CONFIG.tools,
    duration_ms: run.duration_ms,
    exit_code: run.exit_code,
    signal: run.signal,
  };
  if (run.kind === "spawn_error") return { status: 500, payload: { error: "failed to start opencode", detail: run.spawn_error } };
  if (run.kind === "timeout")
    return { status: 504, payload: { ...base, error: `opencode did not finish within ${CONFIG.timeoutMs} ms` } };
  if (run.kind === "overflow" || run.kind === "token_cap" || run.kind === "step_cap")
    return { status: 502, payload: { ...base, steps: run.steps, error: runError(run) } };
  const result = {
    ...base,
    session_id: run.session_id,
    stop_reason: run.stop_reason,
    steps: run.steps,
    usage: usageOf(run.usage),
    // opencode's estimate from its built-in price list, in US dollars.
    cost: Number(run.usage.cost.toFixed(8)),
    tool_calls_total: run.tool_calls_total,
    answer: run.answer,
  };
  if (run.kind !== "ok") {
    result.error = runError(run);
    if (run.kind === "no_message") result.stderr = run.stderr;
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

// POST /task: runs the task `name` (enabled in OPENCODE_AGENT_TASKS) in a
// fresh workspace and checks the result itself. A run whose model call
// failed (after opencode's own retries) is started once more, in another
// fresh workspace, if enough of the time limit, the token cap and the step
// cap is left (attemptLimits); the retry gets only what is left of each,
// and the check ends at the time limit too. Resolves to {status,
// payload}, shaped as the pi-agent example's.
async function runTask(name) {
  const started = Date.now();
  const deadline = started + CONFIG.timeoutMs;
  const usage = zeroUsage();
  let steps = 0;
  const attempts = [];
  let run = null;
  let verdict = null;
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const limits = attemptLimits({
      attempt,
      started,
      timeoutMs: CONFIG.timeoutMs,
      caps: { tokens: CONFIG.maxTokens, steps: CONFIG.maxSteps },
      used: { tokens: usage.totalTokens, steps },
    });
    if (!limits) break;
    const ws = await prepareWorkspace(name);
    try {
      run = await spawnOpencode(ws.prompt, ws.dir, limits.timeMs, {
        maxTokens: limits.caps.tokens,
        maxSteps: limits.caps.steps,
      });
      for (const k of Object.keys(usage)) usage[k] += run.usage[k];
      steps += run.steps;
      attempts.push({
        attempt,
        kind: run.kind,
        stop_reason: run.stop_reason,
        duration_ms: run.duration_ms,
        model_calls: run.steps,
        tool_calls: run.tool_calls_total,
        error: run.kind === "ok" ? undefined : runError(run),
      });
      if (run.kind === "ok") {
        verdict = await verifyTask(
          name,
          { ws, toolCalls: run.tool_calls, answer: run.answer, before: ws.before, deadline },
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
    answer: run ? truncate(run.answer, 4000) : null,
    tool_calls: run ? shownToolCalls(run.tool_calls) : [],
    tool_calls_total: run ? run.tool_calls_total : 0,
    usage: usageOf(usage),
    // opencode's estimate from its built-in price list, in US dollars; the
    // provider bills by its own records. opencode does not report the
    // provider's generation IDs (response_ids stays empty).
    cost: Number(usage.cost.toFixed(8)),
    duration_ms: Date.now() - started,
    model: CONFIG.model,
    response_model: null,
    response_ids: [],
    stop_reason: run ? run.stop_reason : null,
    attempts,
    opencode_version: OPENCODE_VERSION,
    provider: PROVIDER,
    tools: CONFIG.tools,
    max_tokens: CONFIG.maxTokens,
    max_steps: CONFIG.maxSteps,
  };
  if (verdict) return { status: 200, payload };
  if (!run) return { status: 504, payload: { ...payload, error: "no time left to run opencode" } };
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

// Runs `work` as one of the OPENCODE_AGENT_MAX_RUNS runs, or answers 429.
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
      opencode_version: OPENCODE_VERSION,
      node_version: process.version,
      provider: PROVIDER,
      model: CONFIG.model,
      tools: CONFIG.tools,
      tasks: CONFIG.tasks,
      timeout_ms: CONFIG.timeoutMs,
      max_tokens: CONFIG.maxTokens,
      max_steps: CONFIG.maxSteps,
      max_runs: CONFIG.maxRuns,
      max_output_tokens: MAX_OUTPUT_TOKENS,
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
  } else if (req.method === "POST" && route === "/prompt") {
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
    await asRun(req, res, () => runPrompt(prompt));
  } else if (req.method === "POST" && route === "/task") {
    if (CONFIG.tasks.length === 0) {
      reply(res, 403, { error: "tasks are off: the deployment does not set OPENCODE_AGENT_TASKS" });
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
      `${SERVICE} listening on ${values.host}:${values.port} (opencode ${OPENCODE_VERSION}, ${PROVIDER}/${CONFIG.model}${tasks})\n`,
    );
  });
}

main();
