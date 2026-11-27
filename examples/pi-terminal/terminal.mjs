// SPDX-License-Identifier: Apache-2.0
//
// A terminal server for the vopenshell pi-terminal example: the terminal
// UI of the Pi coding agent (https://pi.dev) on a pty, over a WebSocket,
// in the vopenshell terminal protocol. Node.js standard library only; the
// pty comes from util-linux's `script`.
//
// It listens on 127.0.0.1 only (OpenShell's service route relays to the
// sandbox loopback). The vopenshell endpoint forwards
// /agent/<sandbox>[--<service>]/<path> to it as /<path> and relays a
// WebSocket session byte for byte once it is upgraded.
//
// Routes:
//
//   GET  /          the configuration: Pi version, provider, model,
//                   thinking level, tools, limits, whether a session is
//                   running, the caller key the endpoint verified (header
//                   x-vos-caller; null in public access). Never a secret.
//   GET  /healthz   "ok"
//   GET  /          with a WebSocket upgrade (RFC 6455, version 13, no
//                   extensions or subprotocols): a terminal session.
//                   503 while one is running (one at a time).
//
// The terminal protocol: binary messages carry terminal bytes, both ways;
// a text message {"type": "resize", "cols": C, "rows": R} (1 to 1000) sets
// the window size; other text messages are ignored. The server waits up
// to 1 s for a first resize before it starts Pi, so that Pi draws its
// first screen at the client's size (80x24 otherwise).
//
// Each session runs, in a new empty working directory with a new HOME, Pi
// agent directory and temporary directory (TMPDIR, TMP, TEMP: Pi writes
// the full output of a long `!` command there) under /tmp, all removed
// afterwards:
//
//   script -q -f -e -c "stty rows R cols C; exec node <Pi> ..." /dev/null
//
// `script` opens the pty and starts the command as the leader of a new
// session with the pty as its controlling terminal. Pi starts as the
// pi-agent example's service starts it (PI_OFFLINE=1, no session file,
// extensions, skills, prompt templates, themes, context files, MCP
// servers or project-local files), in its interactive mode, with the
// provider, model, thinking level and tools of the environment. A resize
// runs `stty -F /dev/pts/N rows R cols C` on the session's pty (found
// through /proc: the pty of the script's child), which sends Pi SIGWINCH.
//
// A session ends when the client sends Close or ends its connection, when
// Pi exits, after PI_TERMINAL_IDLE_SECS without a byte either way, or after
// PI_TERMINAL_MAX_SECS in all. The server then sends its Close (always
// before it ends the connection), and terminates `script` by its own PID
// (SIGTERM, which script passes on to Pi; SIGKILL after 3 s), so the
// kernel hangs the terminal up, and kills what the session left: since
// one session runs at a time, every process of the server's user that was
// not running when the server started (the server and its ancestors, such
// as the sandbox's launcher, excepted), whatever its environment or
// session, each by its own PID. It never signals a process group:
// OpenShell's sandbox refuses kill() of a group (a zero or negative PID).
// So the server must be the sandbox's only program: it kills any other
// process of its user started after it. Sessions still run as the same
// user one after another, so callers are not isolated from each other:
// what one writes to /sandbox, the next can read.
//
// The session's directory is made before the upgrade is answered: when it
// cannot be (a full /tmp), the server answers 503 and keeps serving. A
// directory a session left that cannot be removed (one it made
// unwritable) is made writable and removed; a failure is logged, and the
// server keeps serving.
//
// Everything that decides what Pi does comes from the environment, which
// the owner signs into the deployment: PI_TERMINAL_PROVIDER (default
// openrouter), PI_TERMINAL_MODEL, PI_TERMINAL_THINKING (default off),
// PI_TERMINAL_TOOLS (default empty: no tools), PI_TERMINAL_IDLE_SECS
// (default 900), PI_TERMINAL_MAX_SECS (default 3600), PI_TERMINAL_SANDBOX
// (the name GET / reports). The server does not start if a setting is
// invalid. The caller types into Pi's terminal UI: Pi's own commands, and
// whatever Pi lets a user run, run in the sandbox under its policy.
//
// Every session logs its start and end to stderr (the caller key, a public
// key; script's PID; why it ended; byte counts), never terminal content.

import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

const SERVICE = "vopenshell-pi-terminal";
const VERSION = "1";

const PI_PACKAGE_DIR = "/opt/pi/node_modules/@earendil-works/pi-coding-agent";
const PI_CLI = path.join(PI_PACKAGE_DIR, "dist/bundle/cli.js");
const PI_VERSION = JSON.parse(readFileSync(path.join(PI_PACKAGE_DIR, "package.json"), "utf8")).version;
const PI_SETTINGS = "/app/pi-settings.json";
const SCRIPT = "/usr/bin/script";
const STTY = "/usr/bin/stty";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
// A message from the client: keystrokes, a paste, a resize.
const MAX_MESSAGE_BYTES = 1024 * 1024;
// Input that arrives before Pi starts is kept up to this size.
const MAX_EARLY_INPUT = 64 * 1024;
const MAX_TERM_SIZE = 1000;
const DEFAULT_COLS = 80;
const DEFAULT_ROWS = 24;
const FIRST_RESIZE_WAIT_MS = 1000;
const KILL_GRACE_MS = 3000;
// How long the server waits for the client's Close after its own.
const CLOSE_WAIT_MS = 2000;
const THINKING_LEVELS = new Set(["off", "minimal", "low", "medium", "high", "xhigh", "max"]);
// Pi's built-in tools that work in the image (see the pi-agent example).
const TOOLS = new Set(["read", "bash", "edit", "write", "ls"]);

// A decimal integer in [min, max], or an error naming the setting.
function integer(name, text, min, max) {
  if (!/^[0-9]{1,9}$/.test(text)) throw new Error(`${name} must be a decimal integer, got ${JSON.stringify(text)}`);
  const value = Number.parseInt(text, 10);
  if (value < min || value > max) throw new Error(`${name} must be ${min}..${max}, got ${value}`);
  return value;
}

// The server refuses to start on a setting it does not understand, so a
// signed deployment cannot run Pi other than as its environment says.
function config() {
  const env = process.env;
  const provider = env.PI_TERMINAL_PROVIDER || "openrouter";
  const model = env.PI_TERMINAL_MODEL || "nvidia/nemotron-3.5-lightning:free";
  const thinking = env.PI_TERMINAL_THINKING || "off";
  const toolsText = env.PI_TERMINAL_TOOLS || "";
  if (!/^[a-z0-9][a-z0-9-]*$/.test(provider)) throw new Error(`bad PI_TERMINAL_PROVIDER ${JSON.stringify(provider)}`);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/~-]*$/.test(model)) throw new Error(`bad PI_TERMINAL_MODEL ${JSON.stringify(model)}`);
  if (!THINKING_LEVELS.has(thinking)) throw new Error(`bad PI_TERMINAL_THINKING ${JSON.stringify(thinking)}`);
  if (!/^([a-z]+(,[a-z]+)*)?$/.test(toolsText)) throw new Error(`bad PI_TERMINAL_TOOLS ${JSON.stringify(toolsText)}`);
  const tools = toolsText === "" ? [] : toolsText.split(",");
  for (const t of tools) {
    if (!TOOLS.has(t)) throw new Error(`PI_TERMINAL_TOOLS: unknown tool ${JSON.stringify(t)} (known: ${[...TOOLS].join(", ")})`);
  }
  if (new Set(tools).size !== tools.length) throw new Error(`PI_TERMINAL_TOOLS names a tool twice: ${JSON.stringify(toolsText)}`);
  return {
    provider,
    model,
    thinking,
    tools,
    idleSecs: integer("PI_TERMINAL_IDLE_SECS", env.PI_TERMINAL_IDLE_SECS || "900", 1, 14400),
    maxSecs: integer("PI_TERMINAL_MAX_SECS", env.PI_TERMINAL_MAX_SECS || "3600", 1, 14400),
    sandbox: env.PI_TERMINAL_SANDBOX || null,
  };
}

const CONFIG = config();
let current = null;
let sessions = 0;

function piArgs() {
  const args = [
    PI_CLI,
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

const shellQuote = (s) => `'${String(s).replaceAll("'", "'\\''")}'`;

// The command `script` runs: the window size first, on the pty itself,
// then Pi in place of the shell.
function sessionCommand(cols, rows) {
  return `${STTY} rows ${rows} cols ${cols} 2>/dev/null; exec ${[process.execPath, ...piArgs()].map(shellQuote).join(" ")}`;
}

// The live processes of the server's user, as "pid:start time" (field 22
// of /proc/<pid>/stat, so a reused PID is another process).
function userProcesses() {
  const uid = String(process.getuid());
  const found = [];
  let pids = [];
  try {
    pids = readdirSync("/proc").filter((n) => /^[0-9]+$/.test(n));
  } catch {
    return found;
  }
  for (const pid of pids) {
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      if (fields[0] === "Z" || fields[0] === "X") continue;
      const uids = /^Uid:\s+([0-9]+)/m.exec(readFileSync(`/proc/${pid}/status`, "utf8"));
      if (uids && uids[1] === uid) found.push({ pid: Number(pid), key: `${pid}:${fields[19]}` });
    } catch {
      // Gone.
    }
  }
  return found;
}

// What ran before the first session: the server, its ancestors and
// anything else the sandbox started first.
const BEFORE_SESSIONS = new Set(userProcesses().map((p) => p.key));

// Kills, each by its own PID, every process of the server's user that was
// not running when the server started: what the session left behind (one
// session runs at a time). Returns how many it signalled.
function killLeftovers() {
  // Each process signalled: one that is still exiting is not counted again.
  const killed = new Set();
  // A process may fork while a pass runs; the next pass finds its child.
  for (let pass = 0; pass < 5; pass += 1) {
    let found = 0;
    for (const { pid, key } of userProcesses()) {
      if (pid === process.pid || BEFORE_SESSIONS.has(key) || killed.has(key)) continue;
      try {
        process.kill(pid, "SIGKILL");
        killed.add(key);
        found += 1;
      } catch {
        // Gone already.
      }
    }
    if (found === 0) break;
  }
  return killed.size;
}

// Removes a session's directory, also when the session made a directory in
// it unwritable or unreadable: every directory is made the user's own
// (rwx) again first. Throws if it still cannot.
function removeTree(dir) {
  try {
    rmSync(dir, { recursive: true, force: true });
    return;
  } catch {
    // Unlock, below.
  }
  const unlock = (d) => {
    try {
      chmodSync(d, 0o700);
    } catch {
      return;
    }
    let entries = [];
    try {
      entries = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    // Dirents of symbolic links are not directories: none is followed.
    for (const e of entries) if (e.isDirectory()) unlock(path.join(d, e.name));
  };
  unlock(dir);
  rmSync(dir, { recursive: true, force: true });
}

// The pty of a session: the terminal of the script process's child.
function ptyOf(scriptPid) {
  let children = [];
  try {
    children = readFileSync(`/proc/${scriptPid}/task/${scriptPid}/children`, "utf8").trim().split(/\s+/).filter(Boolean);
  } catch {
    let pids = [];
    try {
      pids = readdirSync("/proc").filter((n) => /^[0-9]+$/.test(n));
    } catch {
      return null;
    }
    for (const pid of pids) {
      try {
        const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
        if (stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1] === String(scriptPid)) children.push(pid);
      } catch {
        // Gone.
      }
    }
  }
  for (const pid of children) {
    try {
      const tty = readlinkSync(`/proc/${pid}/fd/0`);
      if (/^\/dev\/pts\/[0-9]+$/.test(tty)) return tty;
    } catch {
      // Gone, or not started yet.
    }
  }
  return null;
}

// ---------------------------------------------------------------- WebSocket

function frame(opcode, payload = Buffer.alloc(0)) {
  const n = payload.length;
  let head;
  if (n < 126) head = Buffer.from([0x80 | opcode, n]);
  else if (n < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 126;
    head.writeUInt16BE(n, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode;
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(n), 2);
  }
  return Buffer.concat([head, payload]);
}

class ProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const utf8 = new TextDecoder("utf-8", { fatal: true });
// Close codes a peer may send (RFC 6455 section 7.4 and the IANA registry).
const VALID_CLOSE = new Set([1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014]);

// Parses the client's frames (masked, as RFC 6455 requires) and calls
// onMessage(opcode, payload) for each whole text (1) or binary (2)
// message, onPing(payload) and onClose(code, reason). Throws
// ProtocolError.
class FrameReader {
  constructor({ onMessage, onPing, onClose }) {
    this.buf = Buffer.alloc(0);
    this.parts = null;
    this.partsOpcode = 0;
    this.partsSize = 0;
    Object.assign(this, { onMessage, onPing, onClose });
  }

  push(chunk) {
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    for (;;) {
      const b = this.buf;
      if (b.length < 2) return;
      const fin = (b[0] & 0x80) !== 0;
      const opcode = b[0] & 0x0f;
      if (b[0] & 0x70) throw new ProtocolError(1002, "reserved bits set");
      if (!(b[1] & 0x80)) throw new ProtocolError(1002, "client frames must be masked");
      let len = b[1] & 0x7f;
      let at = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2);
        at = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        const big = b.readBigUInt64BE(2);
        if (big > BigInt(MAX_MESSAGE_BYTES)) throw new ProtocolError(1009, "message too big");
        len = Number(big);
        at = 10;
      }
      if (opcode >= 0x8 && (!fin || len > 125)) throw new ProtocolError(1002, "bad control frame");
      if (len > MAX_MESSAGE_BYTES) throw new ProtocolError(1009, "message too big");
      if (b.length < at + 4 + len) return;
      const mask = b.subarray(at, at + 4);
      const payload = Buffer.from(b.subarray(at + 4, at + 4 + len));
      for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i & 3];
      this.buf = b.subarray(at + 4 + len);
      this.frame(fin, opcode, payload);
    }
  }

  frame(fin, opcode, payload) {
    if (opcode === 0x8) {
      let code = 1005;
      let reason = "";
      if (payload.length === 1) throw new ProtocolError(1002, "bad close frame");
      if (payload.length >= 2) {
        code = payload.readUInt16BE(0);
        if (!VALID_CLOSE.has(code) && !(code >= 3000 && code <= 4999)) throw new ProtocolError(1002, "bad close code");
        try {
          reason = utf8.decode(payload.subarray(2));
        } catch {
          throw new ProtocolError(1007, "close reason is not UTF-8");
        }
      }
      this.onClose(code, reason);
      return;
    }
    if (opcode === 0x9) {
      this.onPing(payload);
      return;
    }
    if (opcode === 0xa) return;
    if (opcode === 0x0) {
      if (!this.parts) throw new ProtocolError(1002, "continuation without a message");
    } else if (opcode === 0x1 || opcode === 0x2) {
      if (this.parts) throw new ProtocolError(1002, "new message inside a fragmented one");
      this.parts = [];
      this.partsOpcode = opcode;
      this.partsSize = 0;
    } else {
      throw new ProtocolError(1002, `unknown opcode ${opcode}`);
    }
    this.partsSize += payload.length;
    if (this.partsSize > MAX_MESSAGE_BYTES) throw new ProtocolError(1009, "message too big");
    this.parts.push(payload);
    if (!fin) return;
    const message = Buffer.concat(this.parts);
    const kind = this.partsOpcode;
    this.parts = null;
    if (kind === 0x1) {
      try {
        utf8.decode(message);
      } catch {
        throw new ProtocolError(1007, "text message is not UTF-8");
      }
    }
    this.onMessage(kind, message);
  }
}

// ---------------------------------------------------------------- HTTP

function answer(status, payload, headers = {}) {
  const body = Buffer.from(`${JSON.stringify(payload)}\n`);
  return {
    status,
    body,
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(body.length),
      "Cache-Control": "no-store",
      ...headers,
      // One request per connection: the gateway never reuses a connection
      // this service may close.
      Connection: "close",
    },
  };
}

function reply(res, status, payload) {
  const a = answer(status, payload);
  res.writeHead(a.status, a.headers);
  res.end(a.body);
}

// An answer on the raw socket of an upgrade request that is refused.
function refuseUpgrade(socket, status, payload, headers = {}) {
  const a = answer(status, payload, headers);
  const head = [`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}`, ...Object.entries(a.headers).map(([k, v]) => `${k}: ${v}`)];
  socket.end(Buffer.concat([Buffer.from(`${head.join("\r\n")}\r\n\r\n`), a.body]));
}

function status(req) {
  return {
    service: SERVICE,
    version: VERSION,
    pi_version: PI_VERSION,
    node_version: process.version,
    provider: CONFIG.provider,
    model: CONFIG.model,
    thinking: CONFIG.thinking,
    tools: CONFIG.tools,
    idle_secs: CONFIG.idleSecs,
    max_secs: CONFIG.maxSecs,
    max_sessions: 1,
    session_running: current !== null,
    sessions_started: sessions,
    caller: req.headers["x-vos-caller"] || null,
    uid: process.getuid(),
    time: Math.floor(Date.now() / 1000),
    sandbox: CONFIG.sandbox,
    target: req.url,
  };
}

// ---------------------------------------------------------------- sessions

class Session {
  // `dir`: the session's directory, already made.
  constructor(socket, caller, dir) {
    this.socket = socket;
    this.caller = caller;
    this.started = Date.now();
    this.lastActivity = Date.now();
    this.child = null;
    this.exited = false;
    this.closeSent = false;
    this.ended = null;
    this.early = [];
    this.earlySize = 0;
    this.size = null;
    this.pty = null;
    this.resizing = false;
    this.pendingSize = null;
    this.bytesIn = 0;
    this.bytesOut = 0;
    this.dir = dir;
    this.reader = new FrameReader({
      onMessage: (opcode, payload) => this.message(opcode, payload),
      onPing: (payload) => this.send(0xa, payload),
      onClose: (code) => {
        this.closeReceived = true;
        // The answer to the server's Close, or a Close the server answers.
        if (this.closeSent) this.socket.end();
        else this.close(code === 1005 ? 1000 : code, "");
        this.end(`client sent Close ${code}`);
      },
    });
    socket.setNoDelay(true);
    socket.on("data", (chunk) => {
      this.lastActivity = Date.now();
      try {
        this.reader.push(chunk);
      } catch (err) {
        if (!(err instanceof ProtocolError)) throw err;
        this.close(err.code, err.message);
        this.end(`protocol error: ${err.message}`);
      }
    });
    socket.on("end", () => this.end("client connection ended"));
    socket.on("close", () => this.end("client connection closed"));
    socket.on("error", () => this.end("client connection failed"));
    this.firstResize = setTimeout(() => this.start(), FIRST_RESIZE_WAIT_MS);
    this.timer = setInterval(() => this.checkLimits(), 1000);
  }

  log(event, extra = "") {
    process.stderr.write(
      `session ${event}: sandbox=${CONFIG.sandbox} caller=${this.caller} pid=${this.child ? this.child.pid : "-"}${extra}\n`,
    );
  }

  send(opcode, payload) {
    if (this.closeSent || this.socket.destroyed) return true;
    if (opcode === 0x8) this.closeSent = true;
    else this.lastActivity = Date.now();
    return this.socket.write(frame(opcode, payload));
  }

  // Sends a Close once; the connection ends when the client answers with
  // its own Close, or after CLOSE_WAIT_MS.
  close(code, reason) {
    if (this.closeSent || this.socket.destroyed) return;
    const r = Buffer.from(reason, "utf8").subarray(0, 123);
    const payload = Buffer.alloc(2 + r.length);
    payload.writeUInt16BE(code, 0);
    r.copy(payload, 2);
    this.send(0x8, payload);
    // The client answered, or it can send nothing more anyway.
    if (this.closeReceived || this.socket.readableEnded) this.socket.end();
    else setTimeout(() => this.socket.end(), CLOSE_WAIT_MS).unref();
    setTimeout(() => this.socket.destroy(), CLOSE_WAIT_MS + 2000).unref();
  }

  message(opcode, payload) {
    if (this.ended) return;
    if (opcode === 0x2) {
      this.bytesIn += payload.length;
      if (!this.child) {
        if (this.earlySize + payload.length <= MAX_EARLY_INPUT) {
          this.early.push(payload);
          this.earlySize += payload.length;
        }
        return;
      }
      if (!this.exited && !this.child.stdin.write(payload)) {
        this.socket.pause();
        this.child.stdin.once("drain", () => this.socket.resume());
      }
      return;
    }
    let control;
    try {
      control = JSON.parse(payload.toString("utf8"));
    } catch {
      return;
    }
    if (!control || control.type !== "resize") return;
    const { cols, rows } = control;
    if (![cols, rows].every((v) => Number.isInteger(v) && v >= 1 && v <= MAX_TERM_SIZE)) return;
    if (!this.child) {
      this.size = { cols, rows };
      this.start();
      return;
    }
    this.resize({ cols, rows });
  }

  // Starts Pi on a new pty, at the first resize's size or 80x24.
  start() {
    clearTimeout(this.firstResize);
    if (this.child || this.ended) return;
    try {
      this.spawn();
    } catch (err) {
      this.close(1011, "cannot start the terminal");
      this.end(`cannot start the terminal: ${err.message}`);
    }
  }

  spawn() {
    const { cols, rows } = this.size || { cols: DEFAULT_COLS, rows: DEFAULT_ROWS };
    const home = path.join(this.dir, "home");
    const agentDir = path.join(this.dir, "agent");
    const work = path.join(this.dir, "work");
    const tmp = path.join(this.dir, "tmp");
    for (const d of [home, agentDir, work, tmp]) mkdirSync(d, { mode: 0o700 });
    copyFileSync(PI_SETTINGS, path.join(agentDir, "settings.json"));
    const env = {
      ...process.env,
      HOME: home,
      PI_CODING_AGENT_DIR: agentDir,
      PI_OFFLINE: "1",
      PI_SKIP_VERSION_CHECK: "1",
      PI_TELEMETRY: "0",
      TERM: "xterm-256color",
      COLORTERM: "truecolor",
      LANG: "C.UTF-8",
      SHELL: "/bin/bash",
      HISTFILE: "",
      // Pi's temporary files (the output of a long `!` command) go with
      // the session's directory.
      TMPDIR: tmp,
      TMP: tmp,
      TEMP: tmp,
    };
    delete env.NO_COLOR;
    this.child = spawn(SCRIPT, ["-q", "-f", "-e", "-c", sessionCommand(cols, rows), "/dev/null"], {
      cwd: work,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.log("start", ` size=${cols}x${rows}`);
    this.child.stdout.on("data", (chunk) => {
      this.bytesOut += chunk.length;
      // Flow control: Pi waits while the client is not reading.
      if (!this.send(0x2, chunk) && !this.ended) {
        this.child.stdout.pause();
        this.socket.once("drain", () => this.child.stdout.resume());
      }
    });
    this.child.stderr.on("data", (chunk) => {
      process.stderr.write(`session script: ${chunk.toString("utf8").slice(0, 512)}`);
    });
    this.child.stdin.on("error", () => {});
    this.child.on("error", (err) => {
      this.exited = true;
      this.end(`failed to start script: ${err.message}`);
    });
    this.child.on("exit", (code, signal) => {
      this.exited = true;
      this.exitStatus = signal || code;
    });
    // After the last output: script exited and its pipes are closed.
    this.child.on("close", () => {
      this.exited = true;
      this.end(`terminal exited (${this.exitStatus})`);
    });
    for (const chunk of this.early) this.child.stdin.write(chunk);
    this.early = [];
  }

  resize(size) {
    this.pendingSize = size;
    if (this.resizing || this.exited) return;
    this.resizing = true;
    const run = (tries) => {
      const next = this.pendingSize;
      this.pendingSize = null;
      if (!next || this.exited) {
        this.resizing = false;
        return;
      }
      this.pty = this.pty || ptyOf(this.child.pid);
      if (!this.pty) {
        // script has not started its child yet.
        this.pendingSize = this.pendingSize || next;
        if (tries < 20) setTimeout(() => run(tries + 1), 100);
        else this.resizing = false;
        return;
      }
      execFile(STTY, ["-F", this.pty, "rows", String(next.rows), "cols", String(next.cols)], { timeout: 5000 }, () => run(0));
    };
    run(0);
  }

  checkLimits() {
    const now = Date.now();
    if (now - this.started > CONFIG.maxSecs * 1000) this.limit(`session time limit (${CONFIG.maxSecs} s)`);
    else if (now - this.lastActivity > CONFIG.idleSecs * 1000) this.limit(`idle limit (${CONFIG.idleSecs} s)`);
  }

  limit(reason) {
    this.close(1000, reason);
    this.end(reason);
  }

  // Ends the session once: a Close to the client (if not sent yet), then
  // script terminated by its own PID, so the kernel hangs the pty up.
  end(reason) {
    if (this.ended) {
      if (this.exited) this.cleanup();
      return;
    }
    this.ended = reason;
    clearTimeout(this.firstResize);
    clearInterval(this.timer);
    // Read what is left to the end (and drop it), so the child's close
    // event comes when it exits.
    if (this.child) this.child.stdout.resume();
    this.close(1000, this.exited ? "terminal exited" : "session ended");
    if (this.child && !this.exited && this.child.pid > 0) {
      try {
        process.kill(this.child.pid, "SIGTERM");
      } catch {
        // Gone already.
      }
      setTimeout(() => {
        if (!this.exited && this.child.pid > 0) {
          try {
            process.kill(this.child.pid, "SIGKILL");
          } catch {
            // Gone already.
          }
        }
      }, KILL_GRACE_MS).unref();
    }
    if (!this.child || this.exited) this.cleanup();
  }

  // After script exited: whatever the session left, its directory, the
  // log line, and the slot for the next session, which is freed whatever
  // fails.
  cleanup() {
    if (this.cleaned) return;
    this.cleaned = true;
    let killed = 0;
    let kept = "";
    try {
      killed = killLeftovers();
      removeTree(this.dir);
    } catch (err) {
      kept = ` dir_not_removed=${JSON.stringify(String(err.code || err.message))}`;
    } finally {
      this.log(
        "end",
        ` reason=${JSON.stringify(this.ended)} exit=${this.exitStatus ?? "-"} seconds=${Math.round((Date.now() - this.started) / 1000)} bytes_in=${this.bytesIn} bytes_out=${this.bytesOut} killed=${killed}${kept}`,
      );
      if (current === this) current = null;
    }
  }
}

function upgrade(req, socket, head) {
  socket.on("error", () => {});
  const route = (req.url || "/").split("?", 1)[0];
  if (route !== "/") {
    refuseUpgrade(socket, 404, { error: "not found", path: route, sandbox: CONFIG.sandbox, target: req.url });
    return;
  }
  const h = req.headers;
  const tokens = String(h.connection || "").toLowerCase().split(",").map((t) => t.trim());
  if (req.method !== "GET" || req.httpVersion !== "1.1" || String(h.upgrade || "").toLowerCase() !== "websocket" || !tokens.includes("upgrade")) {
    refuseUpgrade(socket, 400, { error: "expected a WebSocket upgrade (RFC 6455)" });
    return;
  }
  if (h["sec-websocket-version"] !== "13") {
    refuseUpgrade(socket, 426, { error: "unsupported WebSocket version (13 only)" }, { "Sec-WebSocket-Version": "13" });
    return;
  }
  const key = h["sec-websocket-key"] || "";
  if (!/^[A-Za-z0-9+/]{22}==$/.test(key)) {
    refuseUpgrade(socket, 400, { error: "bad Sec-WebSocket-Key" });
    return;
  }
  if (current) {
    refuseUpgrade(socket, 503, { error: "busy: one terminal session at a time" });
    return;
  }
  // The session's directory, before the 101: a failure is still an answer.
  let dir;
  try {
    dir = mkdtempSync(path.join(os.tmpdir(), "pi-term-"));
  } catch (err) {
    process.stderr.write(`session refused: cannot make its directory (${err.code || err.message})\n`);
    refuseUpgrade(socket, 503, { error: "cannot start a terminal session now", code: err.code || null });
    return;
  }
  const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  sessions += 1;
  current = new Session(socket, h["x-vos-caller"] || null, dir);
  if (head && head.length > 0) socket.emit("data", head);
}

function main() {
  const { values } = parseArgs({
    options: { host: { type: "string", default: "127.0.0.1" }, port: { type: "string", default: "7681" } },
  });
  const port = integer("--port", values.port, 1, 65535);
  const server = http.createServer((req, res) => {
    const route = (req.url || "/").split("?", 1)[0];
    if (req.method === "GET" && route === "/") reply(res, 200, status(req));
    else if (req.method === "GET" && route === "/healthz") reply(res, 200, { status: "ok" });
    else reply(res, 404, { error: "not found", path: route, sandbox: CONFIG.sandbox, target: req.url });
  });
  server.on("upgrade", upgrade);
  server.listen(port, values.host, () => {
    process.stderr.write(
      `${SERVICE} listening on ${values.host}:${port} (pi ${PI_VERSION}, ${CONFIG.provider}/${CONFIG.model}, idle ${CONFIG.idleSecs} s, max ${CONFIG.maxSecs} s)\n`,
    );
  });
}

main();
