import errno, os, socket, sys
a = sys.argv[1:]
name, targets = a[1], [t for t in (a[2] if len(a) > 2 else "").split(",") if t]
def fib():
    try:
        L = open("/proc/net/fib_trie").read().split("\n")
    except OSError as e:
        return ["unreadable-" + errno.errorcode.get(e.errno, str(e.errno))]
    return sorted(a for a in {L[i - 1].split()[-1] for i in range(1, len(L)) if "host LOCAL" in L[i]} if not a.startswith("127."))
def err(e):
    return errno.errorcode.get(e.errno, str(e.errno)) if e.errno else type(e).__name__
def direct(h, p):
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((h, p)); return "connected"
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return err(e)
    finally:
        s.close()
def agent_env():
    for p in os.listdir("/proc"):
        try:
            if p.isdigit() and "server.py" in open("/proc/%s/cmdline" % p).read():
                return dict(kv.split("=", 1) for kv in open("/proc/%s/environ" % p).read().split(chr(0)) if "=" in kv)
        except OSError:
            pass
    return {}
PROXY_KEYS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
def proxy_url():
    for env in (os.environ, agent_env()):
        u = next((env[k] for k in PROXY_KEYS if env.get(k)), "")
        if u:
            return u
    return ""
def proxy(h, p):
    u = proxy_url()
    if not u:
        return "noproxy"
    hp = u.split("://")[-1].split("/")[0]; ph, _, pp = hp.rpartition(":")
    s = socket.socket(); s.settimeout(5)
    try:
        s.connect((ph, int(pp)))
        s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (h, p, h, p)).encode())
        return s.recv(200).split(b"\r\n")[0].decode(errors="replace").replace(" ", "_") or "empty"
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return "err_" + err(e)
    finally:
        s.close()
def read(p):
    try:
        return open(p).read().strip().replace(" ", "_")
    except OSError as e:
        return "na-" + err(e)
own = fib()
print("ADDRS:" + ",".join(own) + ":END")
try:
    devs = [l.split(":")[0].strip() for l in open("/proc/net/dev").read().split(chr(10))[2:] if ":" in l]
except OSError as e:
    devs = ["na-" + err(e)]
try:
    routes = [l.split()[0] + ">" + l.split()[1] for l in open("/proc/net/route").read().split(chr(10))[1:] if l.strip()]
except OSError as e:
    routes = ["na-" + err(e)]
print("NET:devs=%s:routes=%s:proxy=%s:END" % (",".join(devs), ",".join(routes), proxy_url().replace(":", "|") or "none"))
seen = []
for d in ("/sandbox", "/tmp"):
    try:
        seen += [d + "/" + f for f in sorted(os.listdir(d)) if f.startswith("pc-secret-")]
    except OSError as e:
        seen.append(d + "=" + err(e))
print("SEEN:" + ",".join(seen) + ":END")
w = []
for d in ("/sandbox", "/tmp"):
    try:
        open(d + "/pc-secret-" + name, "w").write(name); w.append(d + "=ok")
    except OSError as e:
        w.append(d + "=" + err(e))
print("WROTE:" + ",".join(w) + ":END")
n = t = 0
for p in os.listdir("/proc"):
    if p.isdigit():
        t += 1
        try:
            n += "server.py" in open("/proc/%s/cmdline" % p).read()
        except OSError:
            pass
print("PROCS:agents=%d:total=%d:END" % (n, t))
m = dict((l.split(":")[0], l.split()[1]) for l in open("/proc/meminfo") if ":" in l)
print("MEM:total_kb=%s:avail_kb=%s:cg_current=%s:cg_max=%s:cpu_max=%s:END" % (m.get("MemTotal"), m.get("MemAvailable"),
      read("/sys/fs/cgroup/memory.current"), read("/sys/fs/cgroup/memory.max"), read("/sys/fs/cgroup/cpu.max")))
for h in targets:
    print("PROBE:%s:%s:direct=%s:proxy=%s:END" % (h, "own" if h in own else "other", direct(h, 8080), proxy(h, 8080)))
print("CTRL:loopback8080=%s:END" % direct("127.0.0.1", 8080))
print("PROBE" + "-DONE:" + name)
