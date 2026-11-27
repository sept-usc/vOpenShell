#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Live Q&A demo, step 2: a local web page for asking the verified agent.

Serves http://127.0.0.1:8765/ (loopback only). Each question runs
`vopenshell call --reuse-verification` once: the first verification that
start.sh saved is appraised again locally over a connection pinned to the
key the evidence binds, the call is signed with the owner key, and the
agent's answer (POST /agent/pi/stream) is shown as Pi writes it. "Verify
now" fetches fresh evidence and shows the claims.

The page shows only what the client printed and the agent answered; it
adds no trust of its own. Standard library only.

Usage: python3 examples/live-qa/web.py [--dir DIR] [--port 8765]
"""

import argparse
import json
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REUSE_SECS = "3600"
MAX_QUESTION = 4000


def load_env(path):
    env = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k] = v
    return env


class Demo:
    def __init__(self, demo_dir):
        self.env = load_env(os.path.join(demo_dir, "demo.env"))
        with open(self.env["OWNER_KEY"] + ".pub", encoding="utf-8") as f:
            self.owner_pub = "".join(f.read().split())
        self.proc_env = dict(os.environ, VOPENSHELL_HOME=self.env["VOPENSHELL_HOME"])

    def common(self):
        e = self.env
        return [
            "--endpoint", e["ENDPOINT"], "--manifest", e["MANIFEST"],
            "--access", "restricted", "--expect-policy", e["POLICY"],
        ]

    def verify(self):
        """A fresh verification at stage deployed: new evidence, new nonce."""
        t0 = time.monotonic()
        cmd = [self.env["CLI"], "--json", "verify", "--owner-pub", self.owner_pub] + self.common()
        p = subprocess.run(cmd, capture_output=True, text=True, env=self.proc_env, timeout=120)
        took = time.monotonic() - t0
        try:
            v = json.loads(p.stdout)
        except ValueError:
            return {"error": (p.stderr or p.stdout)[-2000:], "seconds": took}
        tree = v.get("tree", {})
        return {
            "seconds": round(took, 2),
            "verdict": v.get("verdict"),
            "endpoint": v.get("endpoint"),
            "boot_id": v.get("boot_id"),
            "platform": tree.get("platform"),
            "access": v.get("access"),
            "deployment": v.get("deployment"),
            "claims": [
                {"id": c.get("id"), "status": str(c.get("status") or "").upper(), "title": c.get("title")}
                for c in tree.get("claims", [])
            ],
            "not_proven": tree.get("not_proven", []),
        }

    def ask(self, question, emit):
        """Runs one signed call; emit(event, data) for each part."""
        t0 = time.monotonic()
        cmd = [
            self.env["CLI"], "call", "--owner-key", self.env["OWNER_KEY"],
            "--reuse-verification", REUSE_SECS,
            "-H", "Content-Type: application/json",
            "-d", json.dumps({"prompt": question}),
        ] + self.common() + ["POST", "/agent/pi/stream"]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.proc_env)
        err_lines = []
        t_err = threading.Thread(target=lambda: err_lines.extend(p.stderr.read().decode("utf-8", "replace").splitlines()))
        t_err.start()
        first = None
        event, data = None, []
        for raw in iter(p.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].strip())
            elif line == "" and event:
                try:
                    obj = json.loads("\n".join(data))
                except ValueError:
                    obj = {}
                if event == "run":
                    if first is None:
                        first = time.monotonic() - t0
                        emit("sent", {"seconds_to_agent": round(first, 3)})
                    emit("run", {"model": obj.get("model"), "caller": obj.get("caller")})
                elif event == "message_update":
                    ev = obj.get("assistantMessageEvent") or {}
                    if ev.get("delta"):
                        emit("delta", {"text": ev["delta"]})
                elif event == "done":
                    emit("done", {
                        "status": obj.get("status"),
                        "answer": obj.get("answer"),
                        "model": obj.get("response_model"),
                        "agent_ms": obj.get("duration_ms"),
                        "error": obj.get("error"),
                    })
                event, data = None, []
        p.wait()
        t_err.join()
        reused = next((l for l in err_lines if "verification reused" in l), None)
        saved = any("saved for reuse" in l for l in err_lines)
        emit("client", {
            "exit": p.returncode,
            "seconds": round(time.monotonic() - t0, 2),
            "verification": "reused" if reused else ("fresh" if saved or p.returncode == 0 else "failed"),
            "note": (reused or "").strip(" -"),
            "stderr_tail": [l for l in err_lines if l.strip()][-8:] if p.returncode != 0 else [],
        })


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>vOpenShell live Q&amp;A</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root { --fg:#1d1d1f; --mut:#6e6e73; --line:#d9d9de; --bg:#fafafa; --ok:#1a7f37; --bad:#c62828; --acc:#2f5bd3; }
* { box-sizing:border-box; } body { margin:0; font:15px/1.5 -apple-system,system-ui,Segoe UI,sans-serif; color:var(--fg); background:var(--bg); }
header { padding:14px 24px; border-bottom:1px solid var(--line); background:#fff; display:flex; gap:16px; align-items:baseline; }
header h1 { font-size:18px; margin:0; } header span { color:var(--mut); font-size:13px; }
main { display:grid; grid-template-columns: minmax(0,1fr) 360px; gap:0; height: calc(100vh - 55px); }
#chat { display:flex; flex-direction:column; min-height:0; }
#log { flex:1; overflow:auto; padding:20px 24px; }
.q { margin:18px 0 6px; font-weight:600; } .a { white-space:pre-wrap; background:#fff; border:1px solid var(--line); border-radius:8px; padding:10px 12px; }
.meta { color:var(--mut); font-size:12.5px; margin-top:4px; }
form { display:flex; gap:8px; padding:14px 24px; border-top:1px solid var(--line); background:#fff; }
textarea { flex:1; resize:none; height:52px; font:inherit; padding:8px 10px; border:1px solid var(--line); border-radius:8px; }
button { font:inherit; padding:0 16px; border:1px solid var(--acc); background:var(--acc); color:#fff; border-radius:8px; cursor:pointer; }
button.sec { background:#fff; color:var(--acc); } button:disabled { opacity:.5; cursor:default; }
aside { border-left:1px solid var(--line); background:#fff; overflow:auto; padding:16px 18px; }
aside h2 { font-size:14px; margin:0 0 8px; } dl { margin:0 0 12px; font-size:13px; } dt { color:var(--mut); } dd { margin:0 0 6px; word-break:break-all; }
.v { font-weight:700; } .PASS { color:var(--ok); } .FAIL { color:var(--bad); }
ul.claims { list-style:none; padding:0; margin:8px 0; font-size:12.5px; } ul.claims li { padding:2px 0; border-bottom:1px solid #f0f0f2; }
.st { display:inline-block; width:42px; font-weight:600; } .st.PASS { color:var(--ok); } .st.FAIL { color:var(--bad); } .st.INFO, .st.ASSUMED { color:var(--mut); }
</style></head><body>
<header><h1>Ask an agent you can verify</h1><span>Pi agent with a model on OpenRouter, inside an AMD SEV-SNP confidential VM, under a signed policy</span></header>
<main>
<section id="chat"><div id="log"></div>
<form id="f"><textarea id="q" placeholder="Ask anything. Enter sends, Shift+Enter is a new line." maxlength="4000"></textarea><button id="send">Ask</button></form></section>
<aside>
<h2>What you are talking to</h2>
<dl id="facts"><dt>Verification</dt><dd>not run yet in this page</dd></dl>
<button class="sec" id="verify">Verify now (fresh evidence)</button>
<ul class="claims" id="claims"></ul>
<p class="meta">Every question is a signed call over TLS to the key the evidence binds. Without fresh evidence, the client re-checks the verification it saved (at most 1 hour old) and pins that key, so no other machine can answer. After a reboot the key changes and the call fails.</p>
</aside></main>
<script>
const log = document.getElementById('log'), q = document.getElementById('q'), send = document.getElementById('send');
function esc(s){ return String(s ?? '').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }
async function verify(){
  const b = document.getElementById('verify'); b.disabled = true; b.textContent = 'Verifying...';
  try {
    const r = await (await fetch('/api/verify', {method:'POST'})).json();
    const f = document.getElementById('facts');
    if (r.error) { f.innerHTML = `<dt>Verification</dt><dd class="FAIL">${esc(r.error)}</dd>`; return; }
    f.innerHTML = `<dt>Verdict</dt><dd class="v ${esc(r.verdict)}">${esc(r.verdict)} <span class="meta">(${r.seconds} s, fresh evidence)</span></dd>
      <dt>Platform</dt><dd>${esc(r.platform)}</dd><dt>Access</dt><dd>${esc(r.access)}: only listed callers' signed calls</dd>
      <dt>Deployment</dt><dd>${esc(r.deployment)}</dd><dt>Endpoint</dt><dd>${esc(r.endpoint)}</dd><dt>Boot</dt><dd>${esc(r.boot_id)}</dd>`;
    document.getElementById('claims').innerHTML = r.claims.map(c => `<li><span class="st ${esc(c.status)}">${esc(c.status)}</span> ${esc(c.title)}</li>`).join('');
  } finally { b.disabled = false; b.textContent = 'Verify now (fresh evidence)'; }
}
document.getElementById('verify').onclick = verify;
async function ask(text){
  const qd = document.createElement('div'); qd.className = 'q'; qd.textContent = text;
  const ad = document.createElement('div'); ad.className = 'a'; ad.textContent = '...';
  const md = document.createElement('div'); md.className = 'meta';
  log.append(qd, ad, md); log.scrollTop = log.scrollHeight;
  send.disabled = true; let got = '';
  const resp = await fetch('/api/ask', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({question:text})});
  const reader = resp.body.getReader(), dec = new TextDecoder(); let buf = '', meta = [];
  for (;;) {
    const {value, done} = await reader.read(); if (done) break;
    buf += dec.decode(value, {stream:true}); let i;
    while ((i = buf.indexOf('\n\n')) >= 0) {
      const chunk = buf.slice(0, i); buf = buf.slice(i + 2);
      const ev = (chunk.match(/^event: (.*)$/m) || [])[1], data = JSON.parse((chunk.match(/^data: (.*)$/m) || [,'{}'])[1]);
      if (ev === 'delta') { got += data.text; ad.textContent = got; }
      else if (ev === 'sent') meta.push(`signed call reached the agent after ${data.seconds_to_agent} s`);
      else if (ev === 'done') { if (!got) ad.textContent = data.answer || data.error || `(status ${data.status})`; meta.push(`model ${esc(data.model)}, agent ${(data.agent_ms/1000).toFixed(1)} s`); }
      else if (ev === 'client') {
        meta.unshift(data.verification === 'reused' ? 'verification reused (re-checked locally, key pinned)' : `verification: ${data.verification}`);
        meta.push(`total ${data.seconds} s`);
        if (data.exit !== 0) ad.textContent = (got ? got + '\n\n' : '') + 'client: ' + data.stderr_tail.join('\n');
      }
      md.textContent = meta.join(' · '); log.scrollTop = log.scrollHeight;
    }
  }
  send.disabled = false; q.focus();
}
document.getElementById('f').onsubmit = e => { e.preventDefault(); const t = q.value.trim(); if (t) { q.value=''; ask(t); } };
q.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); document.getElementById('f').requestSubmit(); } });
verify();
</script></body></html>
"""


def make_handler(demo):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/":
                self._send(200, "text/html; charset=utf-8", PAGE.encode())
            else:
                self._send(404, "text/plain", b"not found")

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(n, 64 * 1024))
            if self.path == "/api/verify":
                self._send(200, "application/json", json.dumps(demo.verify()).encode())
            elif self.path == "/api/ask":
                try:
                    question = str(json.loads(body)["question"]).strip()[:MAX_QUESTION]
                except (ValueError, KeyError, TypeError):
                    self._send(400, "text/plain", b"bad request")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True

                def emit(event, data):
                    try:
                        self.wfile.write(f"event: {event}\ndata: {json.dumps(data)}\n\n".encode())
                        self.wfile.flush()
                    except OSError:
                        pass

                demo.ask(question, emit)
            else:
                self._send(404, "text/plain", b"not found")

    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dir", default=os.path.expanduser("~/.vopenshell-live-qa"))
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    demo = Demo(a.dir)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(demo))
    print(f"live Q&A on http://127.0.0.1:{a.port}/ (agent {demo.env['ENDPOINT']})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
