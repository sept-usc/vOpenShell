// SPDX-License-Identifier: Apache-2.0
//
// Tests of the pi-terminal example's terminal server
// (examples/pi-terminal/terminal.mjs), Node.js standard library only. They
// run inside the built image, which has Pi, `script` and `stty`, without a
// network:
//
//   docker run --rm --network none \
//       -v "$PWD/tests/e2e-local/pi_terminal_test.mjs:/test/pi_terminal_test.mjs:ro" \
//       --entrypoint /usr/local/bin/node vopenshell/pi-terminal:vos1 /test/pi_terminal_test.mjs
//
// scripts/build-pi-terminal.sh runs them that way. No model is called: Pi's
// terminal UI starts and draws without one. Inside OpenShell, Landlock and
// seccomp apply too; the end-to-end tests check the terminal there.
//
// What they pin:
//   - the server does not start on a setting it does not understand (a
//     provider or model Pi would read as an option, an unknown or repeated
//     tool, limits out of range);
//   - GET / reports the configuration and the verified caller and no
//     secret; every answer is framed (Content-Length) and closes the
//     connection; an upgrade to another path is 404, another WebSocket
//     version 426, a bad key 400;
//   - a session: the 101 handshake; Pi's terminal UI at the size of the
//     first resize (the pty's size, read with stty), a later resize,
//     a command run through Pi's `!` (so the terminal runs commands in the
//     sandbox), one session at a time (503), and the session's state in
//     GET /;
//   - every way a session ends (the client's Close, the client's
//     disconnect, the time limit, Pi's exit, a protocol error) sends a
//     Close and leaves no live process of the session and no session
//     directory behind, and the next session starts;
//   - nothing a session leaves outlives it: the file in which Pi keeps a
//     long `!` command's output (in the session's TMPDIR), a directory
//     the session made read-only (the server keeps serving), processes
//     that left the session or cleared their environment;
//   - a session directory that cannot be made is a 503 before the 101,
//     and the server keeps serving;
//   - every Close code a client may send is answered with that code, any
//     other with 1002.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readdirSync, readFileSync, readlinkSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { test } from "node:test";

const SERVER = "/app/terminal.mjs";
const PI_VERSION = JSON.parse(
  readFileSync("/opt/pi/node_modules/@earendil-works/pi-coding-agent/package.json", "utf8"),
).version;
// A placeholder like OpenShell's: Pi only needs a non-empty key to start
// with the OpenRouter models. Nothing can be reached with it here.
const DUMMY_KEY = "vos-test-not-a-key-2b7e1516";

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

async function start(env = {}) {
  const port = await freePort();
  const child = spawn(process.execPath, [SERVER, "--host", "127.0.0.1", "--port", String(port)], {
    env: { PATH: process.env.PATH, OPENROUTER_API_KEY: DUMMY_KEY, ...env },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (c) => {
    stderr += c.toString("utf8");
  });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`server did not start: ${stderr}`)), 10_000);
    child.stderr.on("data", () => {
      if (stderr.includes("listening on")) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`server exited with ${code}: ${stderr}`));
    });
  });
  return { port, child, stderr: () => stderr };
}

function stop(server) {
  server.child.kill("SIGKILL");
}

function exitOf(env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SERVER, "--host", "127.0.0.1", "--port", "1"], {
      env: { PATH: process.env.PATH, ...env },
      stdio: ["ignore", "ignore", "pipe"],
    });
    let stderr = "";
    child.stderr.on("data", (c) => {
      stderr += c.toString("utf8");
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`server started with ${JSON.stringify(env)}`));
    }, 10_000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, stderr });
    });
  });
}

// raw(port, text): sends raw request bytes; resolves to everything the
// server sent until it closed the connection.
function raw(port, text) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const s = net.connect(port, "127.0.0.1", () => s.write(text));
    s.on("data", (c) => chunks.push(c));
    s.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    s.on("error", reject);
  });
}

// An answer must be framed by Content-Length and close the connection.
function framed(text) {
  const [head, body] = text.split("\r\n\r\n", 2);
  const lines = head.split("\r\n");
  const headers = Object.fromEntries(lines.slice(1).map((l) => [l.slice(0, l.indexOf(":")).toLowerCase(), l.slice(l.indexOf(":") + 1).trim()]));
  assert.equal(headers.connection, "close", head);
  assert.equal(Number(headers["content-length"]), Buffer.byteLength(body), head);
  return { status: Number(lines[0].split(" ")[1]), headers, json: JSON.parse(body) };
}

function get(port, path, headers = {}) {
  return raw(port, `GET ${path} HTTP/1.1\r\nHost: a\r\n${Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join("")}\r\n`).then(framed);
}

const upgradeRequest = (path, { key = randomBytes(16).toString("base64"), version = "13", extra = "" } = {}) =>
  `GET ${path} HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: ${version}\r\n${extra}\r\n`;

// A minimal RFC 6455 client: masks its frames, collects the server's.
class Ws {
  static open(port, path = "/", extra = "") {
    return new Promise((resolve, reject) => {
      const ws = new Ws();
      const key = randomBytes(16).toString("base64");
      ws.socket = net.connect(port, "127.0.0.1", () => ws.socket.write(upgradeRequest(path, { key, extra })));
      ws.socket.on("error", reject);
      let buf = Buffer.alloc(0);
      const onHead = (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const end = buf.indexOf("\r\n\r\n");
        if (end < 0) return;
        ws.socket.off("data", onHead);
        ws.head = buf.subarray(0, end).toString("utf8");
        ws.status = Number(ws.head.split(" ")[1]);
        const accept = /sec-websocket-accept: (\S+)/i.exec(ws.head);
        ws.acceptOk = accept !== null && accept[1] === createHash("sha1").update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
        ws.socket.on("data", (c) => ws.push(c));
        ws.socket.on("end", () => {
          ws.ended = true;
          ws.wake();
        });
        ws.push(buf.subarray(end + 4));
        resolve(ws);
      };
      ws.socket.on("data", onHead);
    });
  }

  constructor() {
    this.buf = Buffer.alloc(0);
    this.output = Buffer.alloc(0);
    this.closes = [];
    this.ended = false;
    this.waiters = [];
  }

  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      if (this.buf.length < 2) break;
      assert.equal(this.buf[1] & 0x80, 0, "the server masked a frame");
      let n = this.buf[1] & 0x7f;
      let at = 2;
      if (n === 126) {
        if (this.buf.length < 4) break;
        n = this.buf.readUInt16BE(2);
        at = 4;
      } else if (n === 127) {
        if (this.buf.length < 10) break;
        n = Number(this.buf.readBigUInt64BE(2));
        at = 10;
      }
      if (this.buf.length < at + n) break;
      const opcode = this.buf[0] & 0x0f;
      const payload = this.buf.subarray(at, at + n);
      this.buf = this.buf.subarray(at + n);
      if (opcode === 0x2) this.output = Buffer.concat([this.output, payload]);
      else if (opcode === 0x8) this.closes.push({ code: payload.readUInt16BE(0), reason: payload.subarray(2).toString("utf8") });
    }
    this.wake();
  }

  wake() {
    for (const w of this.waiters.splice(0)) w();
  }

  // The output as text without escape sequences.
  text() {
    return this.output
      .toString("utf8")
      .replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)/g, "")
      .replace(/\x1b\[[0-9;?<>=]*[ -/]*[@-~]/g, "")
      .replace(/\x1b[()][0-9A-Za-z]/g, "");
  }

  async until(condition, what, ms = 20_000) {
    const deadline = Date.now() + ms;
    while (!condition()) {
      if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}; output: ${JSON.stringify(this.text().slice(-2000))}`);
      await new Promise((resolve) => {
        this.waiters.push(resolve);
        setTimeout(resolve, 200);
      });
    }
  }

  send(opcode, payload, { mask = true } = {}) {
    const p = Buffer.from(payload);
    const key = randomBytes(4);
    if (mask) for (let i = 0; i < p.length; i += 1) p[i] ^= key[i & 3];
    const n = p.length;
    let head;
    if (n < 126) head = Buffer.from([0x80 | opcode, (mask ? 0x80 : 0) | n]);
    else {
      head = Buffer.from([0x80 | opcode, (mask ? 0x80 : 0) | 126, 0, 0]);
      head.writeUInt16BE(n, 2);
    }
    this.socket.write(Buffer.concat(mask ? [head, key, p] : [head, p]));
  }

  input(text) {
    this.send(0x2, Buffer.from(text, "utf8"));
  }

  resize(cols, rows) {
    this.send(0x1, JSON.stringify({ type: "resize", cols, rows }));
  }

  close(code = 1000) {
    const p = Buffer.alloc(2);
    p.writeUInt16BE(code, 0);
    this.send(0x8, p);
  }
}

// The processes of terminal sessions: script, and what runs on its pty.
function stat(pid) {
  try {
    const s = readFileSync(`/proc/${pid}/stat`, "utf8");
    const f = s.slice(s.lastIndexOf(")") + 2).split(" ");
    return { state: f[0], ppid: Number(f[1]), cmdline: readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0") };
  } catch {
    return null;
  }
}

function live(filter) {
  return readdirSync("/proc")
    .filter((n) => /^[0-9]+$/.test(n))
    .map((pid) => ({ pid: Number(pid), ...stat(pid) }))
    .filter((p) => p.state && p.state !== "Z" && filter(p));
}

const scripts = () => live((p) => p.cmdline[0] === "/usr/bin/script");
const sleeps = (...secs) => live((p) => p.cmdline[0].endsWith("sleep") && secs.includes(p.cmdline[1]));
const pis = () => live((p) => p.cmdline.some((a) => a.endsWith("pi-coding-agent/dist/bundle/cli.js")));
const sessionDirs = () => readdirSync("/tmp").filter((n) => n.startsWith("pi-term-"));

// The window size of the pty the session's script runs Pi on.
function ptySize() {
  for (const s of scripts()) {
    for (const p of live((q) => q.ppid === s.pid)) {
      try {
        const tty = readlinkSync(`/proc/${p.pid}/fd/0`);
        if (/^\/dev\/pts\/[0-9]+$/.test(tty)) return execFileSync("/usr/bin/stty", ["-F", tty, "size"], { encoding: "utf8" }).trim();
      } catch {
        // Not started yet.
      }
    }
  }
  return null;
}

async function waitFor(condition, what, ms = 15_000) {
  const deadline = Date.now() + ms;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

async function assertSessionGone(server) {
  await waitFor(() => scripts().length === 0 && pis().length === 0, "the session's processes to end");
  await waitFor(() => sessionDirs().length === 0, "the session directory to go");
  await waitFor(() => server.stderr().includes("session end:"), "the session's end in the log");
}

test("refuses to start on settings it does not understand", async () => {
  const bad = [
    [{ PI_TERMINAL_PROVIDER: "--help" }, "PI_TERMINAL_PROVIDER"],
    [{ PI_TERMINAL_MODEL: "-x" }, "PI_TERMINAL_MODEL"],
    [{ PI_TERMINAL_MODEL: "a b" }, "PI_TERMINAL_MODEL"],
    [{ PI_TERMINAL_THINKING: "huge" }, "PI_TERMINAL_THINKING"],
    [{ PI_TERMINAL_TOOLS: "read,nosuch" }, "unknown tool"],
    [{ PI_TERMINAL_TOOLS: "read,read" }, "twice"],
    [{ PI_TERMINAL_TOOLS: ",read" }, "PI_TERMINAL_TOOLS"],
    [{ PI_TERMINAL_IDLE_SECS: "0" }, "PI_TERMINAL_IDLE_SECS"],
    [{ PI_TERMINAL_IDLE_SECS: "14401" }, "PI_TERMINAL_IDLE_SECS"],
    [{ PI_TERMINAL_MAX_SECS: "1e3" }, "PI_TERMINAL_MAX_SECS"],
  ];
  for (const [env, name] of bad) {
    const { code, stderr } = await exitOf(env);
    assert.notEqual(code, 0, JSON.stringify(env));
    assert.match(stderr, new RegExp(name), JSON.stringify(env));
  }
});

test("GET / reports the configuration and no secret; answers are framed; bad upgrades are refused", async () => {
  const s = await start({ PI_TERMINAL_SANDBOX: "pi-term", PI_TERMINAL_TOOLS: "read" });
  try {
    const r = await get(s.port, "/?x=1", { "x-vos-caller": "Zm9v" });
    assert.equal(r.status, 200);
    assert.equal(r.json.pi_version, PI_VERSION);
    assert.equal(r.json.provider, "openrouter");
    assert.equal(r.json.model, "nvidia/nemotron-3.5-lightning:free");
    assert.deepEqual(r.json.tools, ["read"]);
    assert.equal(r.json.idle_secs, 900);
    assert.equal(r.json.max_secs, 3600);
    assert.equal(r.json.max_sessions, 1);
    assert.equal(r.json.session_running, false);
    assert.equal(r.json.caller, "Zm9v");
    assert.equal(r.json.sandbox, "pi-term");
    assert.equal(r.json.target, "/?x=1");
    assert.ok(!JSON.stringify(r.json).includes(DUMMY_KEY));
    assert.deepEqual((await get(s.port, "/healthz")).json, { status: "ok" });
    assert.equal((await get(s.port, "/nosuch")).status, 404);
    assert.equal(framed(await raw(s.port, upgradeRequest("/other"))).status, 404);
    const version = framed(await raw(s.port, upgradeRequest("/", { version: "8" })));
    assert.equal(version.status, 426);
    assert.equal(version.headers["sec-websocket-version"], "13");
    assert.equal(framed(await raw(s.port, upgradeRequest("/", { key: "short" }))).status, 400);
    assert.equal(sessionDirs().length, 0);
  } finally {
    stop(s);
  }
});

test("a session: Pi at the first resize's size, resize, a command, one session at a time, the client's Close", async () => {
  const s = await start({ PI_TERMINAL_SANDBOX: "pi-term" });
  try {
    const ws = await Ws.open(s.port, "/", "x-vos-caller: Y2FsbGVy\r\n");
    assert.equal(ws.status, 101);
    assert.ok(ws.acceptOk, ws.head);
    ws.resize(100, 30);
    await ws.until(() => ws.text().includes(`v${PI_VERSION}`), "Pi's first screen");
    assert.ok(ws.text().includes("nvidia/nemotron-3.5-lightning:free"));
    assert.equal(ptySize(), "30 100");
    ws.resize(120, 40);
    await waitFor(() => ptySize() === "40 120", "the resize");
    const busy = framed(await raw(s.port, upgradeRequest("/")));
    assert.equal(busy.status, 503);
    const r = await get(s.port, "/");
    assert.equal(r.json.session_running, true);
    assert.equal(r.json.sessions_started, 1);
    ws.input("!echo MARK$((6*7))\r");
    await ws.until(() => ws.text().includes("MARK42"), "the command's output");
    ws.close(1000);
    await ws.until(() => ws.closes.length > 0 && ws.ended, "the server's Close and the end of the connection");
    // The server answers with the client's code.
    assert.deepEqual(ws.closes, [{ code: 1000, reason: "" }]);
    await assertSessionGone(s);
    assert.match(s.stderr(), /session start: sandbox=pi-term caller=Y2FsbGVy pid=[0-9]+ size=100x30/);
    assert.match(s.stderr(), /session end: .*reason="client sent Close 1000"/);
    assert.ok(!s.stderr().includes("MARK"), "terminal content in the log");
    assert.equal((await get(s.port, "/")).json.session_running, false);
  } finally {
    stop(s);
  }
});

test("a client that disconnects, the time limit, Pi's exit and a protocol error each end the session", async () => {
  const s = await start({ PI_TERMINAL_MAX_SECS: "4" });
  try {
    // The client goes away without a Close.
    let ws = await Ws.open(s.port);
    await ws.until(() => ws.text().includes(`v${PI_VERSION}`), "Pi's first screen");
    ws.socket.destroy();
    await assertSessionGone(s);
    // The time limit.
    ws = await Ws.open(s.port);
    assert.equal(ws.status, 101);
    await ws.until(() => ws.closes.length > 0, "the server's Close", 15_000);
    assert.deepEqual(ws.closes[0], { code: 1000, reason: "session time limit (4 s)" });
    ws.close(1000);
    await ws.until(() => ws.ended, "the end of the connection");
    await waitFor(() => scripts().length === 0 && pis().length === 0, "the session's processes to end");
    await waitFor(() => sessionDirs().length === 0, "the session directory to go");
  } finally {
    stop(s);
  }
  const t = await start();
  try {
    // Pi exits (ctrl+d on an empty editor).
    let ws = await Ws.open(t.port);
    ws.resize(80, 24);
    await ws.until(() => ws.text().includes(`v${PI_VERSION}`), "Pi's first screen");
    ws.input("\x04");
    await ws.until(() => ws.closes.length > 0, "the server's Close after Pi's exit");
    assert.deepEqual(ws.closes[0], { code: 1000, reason: "terminal exited" });
    ws.close(1000);
    await assertSessionGone(t);
    // An unmasked frame.
    ws = await Ws.open(t.port);
    ws.send(0x1, "{}", { mask: false });
    await ws.until(() => ws.closes.length > 0 && ws.ended, "the server's Close");
    assert.equal(ws.closes[0].code, 1002);
    await waitFor(() => scripts().length === 0 && pis().length === 0, "the session's processes to end");
    await waitFor(() => sessionDirs().length === 0, "the session directory to go");
    ws = await Ws.open(t.port);
    assert.equal(ws.status, 101);
    ws.socket.destroy();
    await waitFor(() => sessionDirs().length === 0, "the session directory to go");
  } finally {
    stop(t);
  }
});

test("nothing a session leaves outlives it: a long command's output, a read-only directory, processes outside its environment", async () => {
  const s = await start();
  try {
    const ws = await Ws.open(s.port);
    ws.resize(100, 30);
    await ws.until(() => ws.text().includes(`v${PI_VERSION}`), "Pi's first screen");
    const [dir] = sessionDirs();
    // Over 50 KiB of output: Pi keeps all of it in a file in TMPDIR.
    ws.input("!yes | head -c 60000; echo LONG$((6*7))\r");
    await ws.until(() => ws.text().includes("LONG42"), "the long command's end");
    await waitFor(() => readdirSync(`/tmp/${dir}/tmp`).some((n) => n.startsWith("pi-bash-")), "Pi's output file in the session's TMPDIR");
    assert.ok(!readdirSync("/tmp").some((n) => n.startsWith("pi-bash-")));
    ws.input("!mkdir -p ro/sub && touch ro/sub/f && chmod 500 ro/sub && echo RO$((6*7))\r");
    await ws.until(() => ws.text().includes("RO42"), "the read-only directory");
    ws.input("!(setsid sleep 1201 >/dev/null 2>&1 &); (env -i /bin/sleep 1202 >/dev/null 2>&1 &); echo BG$((6*7))\r");
    await ws.until(() => ws.text().includes("BG42"), "the background processes");
    await waitFor(() => sleeps("1201", "1202").length === 2, "both background processes");
    ws.close(1000);
    await ws.until(() => ws.closes.length > 0 && ws.ended, "the server's Close and the end of the connection");
    await assertSessionGone(s);
    await waitFor(() => sleeps("1201", "1202").length === 0, "the background processes to be killed");
    assert.ok(!readdirSync("/tmp").some((n) => n.startsWith("pi-bash-")));
    assert.match(s.stderr(), /session end: .*killed=[1-9]/);
    assert.ok(!s.stderr().includes("dir_not_removed"), s.stderr());
    // The server still serves, and the next session starts.
    assert.equal((await get(s.port, "/")).json.session_running, false);
    const next = await Ws.open(s.port);
    assert.equal(next.status, 101);
    next.socket.destroy();
    await assertSessionGone(s);
  } finally {
    stop(s);
  }
});

test("a session directory that cannot be made is a 503 before the upgrade, and the server keeps serving", async () => {
  const s = await start({ TMPDIR: "/nonexistent-pi-terminal-test" });
  try {
    const r = framed(await raw(s.port, upgradeRequest("/")));
    assert.equal(r.status, 503);
    assert.equal(r.json.code, "ENOENT");
    assert.match(s.stderr(), /session refused: cannot make its directory \(ENOENT\)/);
    const status = await get(s.port, "/");
    assert.equal(status.status, 200);
    assert.equal(status.json.session_running, false);
    assert.equal(status.json.sessions_started, 0);
  } finally {
    stop(s);
  }
});

test("every Close code a client may send is answered with that code, any other with 1002", async () => {
  const s = await start();
  try {
    for (const [code, answer] of [[1001, 1001], [1012, 1012], [1013, 1013], [1014, 1014], [4000, 4000], [1005, 1002], [1015, 1002], [2999, 1002]]) {
      const ws = await Ws.open(s.port);
      assert.equal(ws.status, 101);
      ws.close(code);
      await ws.until(() => ws.closes.length > 0 && ws.ended, `the server's Close for ${code}`);
      assert.equal(ws.closes[0].code, answer, String(code));
      // The slot is free once the session's directory is gone.
      while ((await get(s.port, "/")).json.session_running) await new Promise((resolve) => setTimeout(resolve, 100));
      assert.equal(sessionDirs().length, 0);
    }
  } finally {
    stop(s);
  }
});
