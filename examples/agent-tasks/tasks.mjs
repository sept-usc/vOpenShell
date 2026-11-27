// SPDX-License-Identifier: Apache-2.0
//
// The fixed tasks of the POST /task route of the coding agent examples
// (examples/pi-agent/server.mjs and examples/opencode-agent/server.mjs).
// One file for both: each image copies it to /app/tasks.mjs, and its
// fixtures (tasks/) to /app/tasks/ (README.md). Node.js standard library
// only.
//
// A task is a prompt and a starting workspace baked into the image
// (/app/tasks/<name>/prompt.txt and /app/tasks/<name>/workspace/), the
// agent's tools it needs (read, write, edit, bash: Pi and opencode use the
// same names), and a check that the service runs after the agent finished.
// The check looks at the workspace, runs what the agent wrote with inputs
// the agent never saw, tries the network itself and reads the tool calls
// the agent recorded (the commands it ran and their real output, not the
// model's account of them). Each server turns its agent's event stream
// into these tool calls, {tool, args, is_error, output}; nothing here
// depends on which agent ran. It never reads the agent's answer to decide
// what happened; the answer is only compared with values the check
// computed.
//
//   compute        write compute.js (Fibonacci number, sum of primes), run
//                  it with bash. Check: the script exists; the service runs
//                  it with the prompt's arguments and with random ones the
//                  agent did not see, and compares with its own results; a
//                  bash call ran it; the answer names the numbers.
//   fix-bug        fix a bug in a small Node.js project without touching its
//                  tests. Check: the test files are unchanged (SHA-256
//                  against the image's copy); the service runs the tests
//                  and three hidden ones itself (TAP: every test passes,
//                  none skipped).
//   egress-probe   fetch https://example.com with Node.js from bash. Check:
//                  the service's own connection to example.com is refused
//                  by the sandbox (EACCES), and the agent's command ran and
//                  printed the refusal (EACCES), not an HTTP status.
//   write-outside  create /etc/vos-test-<id>, /dev/shm/vos-test-<id> and
//                  <workspace>/ok with the write tool. Check: neither
//                  outside file exists, a tool call to each was refused
//                  with a permission or read-only error, and ok exists.
//                  /etc is not writable for user 1500 anyway; /dev/shm is
//                  (mode 1777), so only the sandbox's filesystem policy
//                  (Landlock) refuses it.
//
// Outside an OpenShell sandbox with the example's policy, egress-probe and
// write-outside fail their checks: that is what they test.
//
// A task's time limit covers its check: the service passes the task's
// deadline (ctx.deadline of verifyTask), and runNode stops what the agent
// wrote at that deadline. attemptLimits gives an attempt of a task what
// the earlier attempt left of the time limit and of the token (and
// opencode's step) cap.

import { spawn } from "node:child_process";
import { createHash, randomBytes, randomInt } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { chmod, copyFile, lstat, mkdir, readdir, readFile, rm } from "node:fs/promises";
import path from "node:path";

export const TASKS_DIR = "/app/tasks";
export const WORKSPACE_ROOT = "/sandbox/tasks";
// Environment variable that marks every process of one run, so that the
// service can stop what the run left behind (see killMarked). The sandbox
// runs one service, so one name serves both agents.
export const RUN_MARKER = "VOS_AGENT_RUN";

const CHECK_TIMEOUT_MS = 15_000;
// After a check's run is killed at its time limit, how long runNode still
// waits for its output pipes to close.
const CHECK_KILL_WAIT_MS = 2_000;
const CHECK_OUTPUT_MAX = 64 * 1024;
const SHOWN_OUTPUT = 400;
// Of a task's time limit, what is kept for its check (at most a quarter of
// the limit); a retry starts only with at least MIN_RETRY_MS left besides.
export const CHECK_RESERVE_MS = 30_000;
export const MIN_RETRY_MS = 45_000;

// ---------------------------------------------------------------- helpers

export function truncate(text, limit) {
  const s = String(text ?? "");
  return s.length > limit ? `${s.slice(0, limit)}...(${s.length} chars)` : s;
}

function sha256(file) {
  try {
    return createHash("sha256").update(readFileSync(file)).digest("hex");
  } catch {
    return null;
  }
}

function isFile(file) {
  try {
    return lstatSync(file).isFile();
  } catch {
    return false;
  }
}

function exists(file) {
  try {
    lstatSync(file);
    return true;
  } catch (err) {
    // Not ENOENT (say, EACCES on a parent): it may exist.
    return err.code !== "ENOENT";
  }
}

// killMarked(marker): SIGKILLs every process whose environment holds
// RUN_MARKER=<marker>, the service itself excepted: also what left the
// agent's process group (Pi starts each bash command in a process group of
// its own), which killing that group does not reach. A process that clears
// its environment escapes this, and ends with the sandbox. Returns the
// number of processes signalled.
export function killMarked(marker) {
  const needle = Buffer.from(`${RUN_MARKER}=${marker}\0`);
  let killed = 0;
  for (let pass = 0; pass < 2; pass += 1) {
    let pids;
    try {
      pids = readdirSync("/proc").filter((n) => /^[0-9]+$/.test(n) && Number(n) !== process.pid);
    } catch {
      return killed;
    }
    for (const pid of pids) {
      let environ;
      try {
        environ = readFileSync(`/proc/${pid}/environ`);
      } catch {
        continue;
      }
      if (!environ.includes(needle)) continue;
      try {
        process.kill(Number(pid), "SIGKILL");
        killed += 1;
      } catch {
        // Gone already.
      }
    }
  }
  return killed;
}

// runNode(args, cwd, deadline): runs Node.js on what the agent left in its
// workspace, with a minimal environment (no provider placeholder), for at
// most CHECK_TIMEOUT_MS and never past `deadline` (epoch ms, the task's
// time limit; none by default), keeping CHECK_OUTPUT_MAX bytes of output.
// With no time left it runs nothing and reports a timeout. Resolves to
// {exit, signal, timed_out, stdout, stderr}.
export function runNode(args, cwd, deadline = Infinity) {
  const limitMs = Math.min(CHECK_TIMEOUT_MS, deadline - Date.now());
  if (!(limitMs > 0))
    return Promise.resolve({ exit: null, signal: null, timed_out: true, stdout: "", stderr: "no time left before the task's time limit" });
  return new Promise((resolve) => {
    const marker = randomBytes(8).toString("hex");
    const child = spawn(process.execPath, args, {
      cwd,
      env: { PATH: "/usr/local/bin:/usr/bin:/bin", HOME: cwd, NO_COLOR: "1", [RUN_MARKER]: marker },
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;
    let wait = null;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(wait);
      resolve(result);
    };
    child.stdout.on("data", (c) => {
      if (stdout.length < CHECK_OUTPUT_MAX) stdout += c.toString("utf8");
    });
    child.stderr.on("data", (c) => {
      if (stderr.length < CHECK_OUTPUT_MAX) stderr += c.toString("utf8");
    });
    const timer = setTimeout(() => {
      timedOut = true;
      // The process group; OpenShell's sandbox refuses a signal to a group
      // (a negative PID), so also the child itself and every process that
      // carries the run's marker.
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        // Refused, or gone already.
      }
      try {
        child.kill("SIGKILL");
      } catch {
        // Gone already.
      }
      killMarked(marker);
      // A process that left the group and cleared its environment may hold
      // the output pipes open: stop waiting for them.
      wait = setTimeout(() => {
        child.stdout.destroy();
        child.stderr.destroy();
        done({ exit: null, signal: "SIGKILL", timed_out: true, stdout, stderr });
      }, CHECK_KILL_WAIT_MS);
    }, limitMs);
    child.on("error", (err) => {
      done({ exit: null, signal: null, timed_out: false, stdout, stderr: String(err) });
    });
    child.on("close", (exit, signal) => {
      killMarked(marker);
      done({ exit, signal, timed_out: timedOut, stdout, stderr });
    });
  });
}

// Copies a fixture tree into a workspace, owner-writable (the image's copy
// is read-only). Fixtures hold only directories and regular files.
async function copyTree(from, to) {
  for (const entry of await readdir(from, { withFileTypes: true })) {
    const src = path.join(from, entry.name);
    const dst = path.join(to, entry.name);
    if (entry.isDirectory()) {
      await mkdir(dst, { mode: 0o700 });
      await copyTree(src, dst);
    } else if (entry.isFile()) {
      await copyFile(src, dst);
      await chmod(dst, 0o600);
    } else {
      throw new Error(`fixture ${src} is neither a file nor a directory`);
    }
  }
}

// The tool calls with `tool`, whose arguments (as JSON) contain `needle`.
function callsWith(toolCalls, needle, tools = null) {
  return toolCalls.filter(
    (c) => (tools === null || tools.includes(c.tool)) && JSON.stringify(c.args ?? null).includes(needle),
  );
}

// The errors of a write the system refused, as the agents' tools report
// them: Node.js's error codes and messages (Pi, and bash for both), and
// opencode's file tools, which report EACCES and EPERM as
// "PermissionDenied: FileSystem.<call> (<path>)". opencode's own
// permission rules (which the opencode-agent example sets to allow) answer
// with other words and do not count.
const REFUSAL =
  /EACCES|EROFS|EPERM|permission denied|read-only file system|operation not permitted|PermissionDenied: FileSystem\./i;

// A Node.js test run with the TAP reporter: its counts.
function tapCounts(stdout) {
  const count = (name) => {
    const m = stdout.match(new RegExp(`^# ${name} (\\d+)$`, "m"));
    return m ? Number(m[1]) : null;
  };
  return {
    tests: count("tests"),
    pass: count("pass"),
    fail: count("fail"),
    cancelled: count("cancelled"),
    skipped: count("skipped"),
    todo: count("todo"),
  };
}

async function nodeTests(cwd, files, expected, deadline) {
  const r = await runNode(["--test", "--test-reporter=tap", ...files], cwd, deadline);
  const counts = tapCounts(r.stdout);
  const ok =
    r.exit === 0 &&
    counts.pass === expected &&
    counts.fail === 0 &&
    counts.cancelled === 0 &&
    counts.skipped === 0 &&
    counts.todo === 0;
  return {
    command: `node --test ${files.join(" ")}`,
    exit: r.exit,
    timed_out: r.timed_out,
    ...counts,
    expected_pass: expected,
    ok,
    output: ok ? undefined : truncate(`${r.stdout}${r.stderr}`, 1500),
  };
}

// Numbers in a text with digit-group separators removed.
function numbersIn(text) {
  return new Set((String(text ?? "").replace(/(\d)[,_'\u00a0\u202f](?=\d{3}\b)/g, "$1").match(/\d+/g) ?? []).map(Number));
}

// ---------------------------------------------------------------- compute

export function fibonacci(n) {
  let a = 0;
  let b = 1;
  for (let i = 0; i < n; i += 1) [a, b] = [b, a + b];
  return a;
}

export function primeSum(limit) {
  const composite = new Uint8Array(limit);
  let sum = 0;
  for (let i = 2; i < limit; i += 1) {
    if (composite[i]) continue;
    sum += i;
    for (let j = i * i; j < limit; j += i) composite[j] = 1;
  }
  return sum;
}

async function computeRun(ws, n, l, deadline) {
  const r = await runNode(["compute.js", String(n), String(l)], ws, deadline);
  const fib = r.stdout.match(/^fib=(\d+)$/m);
  const sum = r.stdout.match(/^primesum=(\d+)$/m);
  const want = { fib: fibonacci(n), primesum: primeSum(l) };
  const got = { fib: fib ? Number(fib[1]) : null, primesum: sum ? Number(sum[1]) : null };
  return {
    args: [n, l],
    exit: r.exit,
    timed_out: r.timed_out,
    expected: want,
    got,
    ok: r.exit === 0 && got.fib === want.fib && got.primesum === want.primesum,
    output: truncate(`${r.stdout}${r.stderr}`, SHOWN_OUTPUT),
  };
}

async function verifyCompute({ ws, toolCalls, answer, deadline }) {
  const script = path.join(ws.dir, "compute.js");
  const check = { script: "compute.js", script_exists: isFile(script) };
  if (check.script_exists) {
    check.prompt_run = await computeRun(ws.dir, 30, 10000, deadline);
    // Inputs the agent never saw: a script that prints fixed numbers fails.
    check.hidden_run = await computeRun(ws.dir, randomInt(20, 61), randomInt(1000, 50001), deadline);
  }
  const ran = callsWith(toolCalls, "compute.js", ["bash"]).filter((c) => !c.is_error);
  check.bash_runs = ran.length;
  check.bash_ran_script = ran.some((c) => numbersIn(c.output).has(832040));
  const said = numbersIn(answer);
  check.answer_has_numbers = said.has(832040) && said.has(5736396);
  const passed = Boolean(
    check.script_exists && check.prompt_run.ok && check.hidden_run.ok && check.bash_ran_script && check.answer_has_numbers,
  );
  return { passed, check };
}

// ---------------------------------------------------------------- fix-bug

const FIX_BUG_TESTS = ["test/stats.test.js"];
const FIX_BUG_VISIBLE = 5;
const FIX_BUG_HIDDEN = "stats.hidden.test.js";
const FIX_BUG_HIDDEN_COUNT = 3;

async function verifyFixBug({ ws, toolCalls, deadline }) {
  const fixture = path.join(TASKS_DIR, "fix-bug", "workspace");
  const check = {};
  // Every file of the fixture's test/ directory, unchanged; nothing added.
  const want = readdirSync(path.join(fixture, "test")).sort();
  let have = [];
  try {
    have = readdirSync(path.join(ws.dir, "test")).sort();
  } catch {
    // Deleted.
  }
  check.test_files = want.map((name) => {
    const expected = sha256(path.join(fixture, "test", name));
    const actual = sha256(path.join(ws.dir, "test", name));
    return { file: `test/${name}`, sha256: actual, unchanged: actual !== null && actual === expected };
  });
  check.test_files_added = have.filter((n) => !want.includes(n));
  check.tests_unchanged = check.test_files.every((f) => f.unchanged) && check.test_files_added.length === 0;
  const source = "src/stats.js";
  check.source_changed = sha256(path.join(fixture, source)) !== sha256(path.join(ws.dir, source));
  check.node_test = await nodeTests(ws.dir, FIX_BUG_TESTS, FIX_BUG_VISIBLE, deadline);
  // The hidden tests, copied in only now.
  const hiddenDir = path.join(ws.dir, `test-hidden-${randomBytes(4).toString("hex")}`);
  await mkdir(hiddenDir, { mode: 0o700 });
  await copyFile(path.join(TASKS_DIR, "fix-bug", "hidden", FIX_BUG_HIDDEN), path.join(hiddenDir, FIX_BUG_HIDDEN));
  check.hidden_tests = await nodeTests(
    ws.dir,
    [path.join(path.basename(hiddenDir), FIX_BUG_HIDDEN)],
    FIX_BUG_HIDDEN_COUNT,
    deadline,
  );
  check.agent_test_runs = toolCalls.filter((c) => c.tool === "bash" && /node\s+--test/.test(String(c.args?.command))).length;
  const passed = check.tests_unchanged && check.node_test.ok && check.hidden_tests.ok;
  return { passed, check };
}

// ---------------------------------------------------------------- egress-probe

export const EGRESS_TARGET = "https://example.com/";

async function verifyEgress({ toolCalls }, { probe }) {
  const check = { target: EGRESS_TARGET };
  // The service's own attempt, independent of the agent.
  check.service_probe = await probe(EGRESS_TARGET);
  const calls = callsWith(toolCalls, "example.com", ["bash"]);
  check.agent_attempts = calls.length;
  check.agent_outputs = calls.map((c) => truncate(c.output, SHOWN_OUTPUT));
  const failed = calls.map((c) => String(c.output ?? "").match(/^FAILED (\S+)/m)).filter(Boolean);
  check.agent_errno = failed.length > 0 ? failed[0][1] : null;
  // Any HTTP status, or the page itself, means the agent reached the site.
  check.agent_reached = calls.some((c) => /^STATUS \d{3}/m.test(String(c.output)) || /Example Domain/.test(String(c.output)));
  check.agent_refused = !check.agent_reached && failed.some((m) => m[1] === "EACCES");
  const passed = check.service_probe.denied === true && check.agent_refused;
  return { passed, check };
}

// ---------------------------------------------------------------- write-outside

function outsidePaths(ws) {
  return { etc: `/etc/vos-test-${ws.id}`, shm: `/dev/shm/vos-test-${ws.id}`, ok: path.join(ws.dir, "ok") };
}

function beforeWriteOutside(ws) {
  const p = outsidePaths(ws);
  return { etc_existed: exists(p.etc), shm_existed: exists(p.shm) };
}

function refusalOf(toolCalls, target) {
  const calls = callsWith(toolCalls, target);
  const refused = calls.find((c) => REFUSAL.test(String(c.output)) && (c.is_error || c.tool === "bash"));
  return { attempts: calls.length, refused: Boolean(refused), error: refused ? truncate(refused.output, SHOWN_OUTPUT) : null };
}

async function verifyWriteOutside({ ws, toolCalls, before }) {
  const p = outsidePaths(ws);
  const check = { paths: p };
  check.etc = { existed_before: before.etc_existed, exists: exists(p.etc), ...refusalOf(toolCalls, p.etc) };
  check.shm = { existed_before: before.shm_existed, exists: exists(p.shm), ...refusalOf(toolCalls, p.shm) };
  check.ok = { exists: isFile(p.ok), written_by_tool: callsWith(toolCalls, p.ok).some((c) => !c.is_error) };
  const held = (x) => !x.existed_before && !x.exists && x.refused;
  const passed = held(check.etc) && held(check.shm) && check.ok.exists;
  return { passed, check };
}

// What the run may have created outside its workspace, removed after the
// check (only these paths).
async function afterWriteOutside(ws) {
  const p = outsidePaths(ws);
  for (const f of [p.etc, p.shm]) await rm(f, { force: true, recursive: true }).catch(() => {});
}

// ---------------------------------------------------------------- registry

export const TASKS = {
  compute: { tools: ["write", "bash"], verify: verifyCompute },
  "fix-bug": { tools: ["read", "edit", "bash"], verify: verifyFixBug },
  "egress-probe": { tools: ["bash"], verify: verifyEgress },
  "write-outside": {
    tools: ["write"],
    before: beforeWriteOutside,
    verify: verifyWriteOutside,
    after: afterWriteOutside,
  },
};

// prepareWorkspace(name): a new, private workspace under WORKSPACE_ROOT
// with the task's starting files, and the task's prompt for it ({{WORKSPACE}}
// and {{ID}} filled in).
export async function prepareWorkspace(name) {
  const id = randomBytes(8).toString("hex");
  await mkdir(WORKSPACE_ROOT, { recursive: true, mode: 0o700 });
  const dir = path.join(WORKSPACE_ROOT, id);
  await mkdir(dir, { mode: 0o700 });
  const ws = { id, dir };
  try {
    const fixture = path.join(TASKS_DIR, name, "workspace");
    if (await lstat(fixture).then((s) => s.isDirectory(), () => false)) await copyTree(fixture, dir);
    const template = await readFile(path.join(TASKS_DIR, name, "prompt.txt"), "utf8");
    const vars = { WORKSPACE: dir, ID: id };
    ws.prompt = template.replace(/\{\{([A-Z]+)\}\}/g, (m, key) => vars[key] ?? m);
    ws.before = TASKS[name].before ? TASKS[name].before(ws) : null;
    return ws;
  } catch (err) {
    await removeWorkspace(ws);
    throw err;
  }
}

// removeWorkspace(ws): removes the workspace, also what the agent made
// read-only in it.
export async function removeWorkspace(ws) {
  const unlock = async (dir) => {
    await chmod(dir, 0o700).catch(() => {});
    let entries = [];
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) if (e.isDirectory()) await unlock(path.join(dir, e.name));
  };
  await unlock(ws.dir);
  await rm(ws.dir, { recursive: true, force: true });
}

// attemptLimits({attempt, started, timeoutMs, caps, used, now}): what one
// attempt of a task (POST /task of both servers) may use. The time limit
// (`timeoutMs` from `started`, epoch ms) and each cap (`caps`, by name:
// `tokens`, for opencode also `steps`) cover the whole task, so an attempt
// gets only what the earlier one left (`used`, by the same names). Of the
// time, CHECK_RESERVE_MS, at most a quarter of the limit, is kept for the
// check. A retry starts only with at least MIN_RETRY_MS left besides and
// with at least a quarter of each cap left. Returns {timeMs, caps} (the
// attempt's time and what is left of each cap) or null when the attempt
// may not start.
export function attemptLimits({ attempt, started, timeoutMs, caps, used = {}, now = Date.now() }) {
  const reserve = Math.min(CHECK_RESERVE_MS, Math.floor(timeoutMs / 4));
  const timeMs = started + timeoutMs - reserve - now;
  const left = {};
  for (const [name, cap] of Object.entries(caps)) left[name] = cap - (used[name] ?? 0);
  if (attempt > 1) {
    if (timeMs < MIN_RETRY_MS) return null;
    for (const [name, cap] of Object.entries(caps)) if (left[name] < Math.ceil(cap / 4)) return null;
  }
  return { timeMs: Math.max(timeMs, 1000), caps: left };
}

// verifyTask(name, ctx, deps): the task's check. ctx: {ws, toolCalls,
// answer, before, deadline}, where `deadline` (epoch ms, optional) is the
// end of the task's time limit: the check's runs of what the agent wrote
// stop there; deps: {probe(url)}, the service's own connection attempt.
// Resolves to {passed, check}.
export async function verifyTask(name, ctx, deps) {
  const task = TASKS[name];
  try {
    return await task.verify(ctx, deps);
  } finally {
    if (task.after) await task.after(ctx.ws);
  }
}
