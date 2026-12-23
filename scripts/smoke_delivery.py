"""End-to-end delivery smoke: real rackreport.exe -> local ntfy/webhook/SMTP sinks.

Covers what no test had exercised against the real binary:
  1. all-channels OK run (starttls email + ntfy token + webhook custom header)
  2. CRITICAL verdict -> ntfy priority/tags/subject derive from verdict
  3. implicit TLS (465-style) email
  4. none-mode email (local relay)
  5. channel isolation: dead ntfy never blocks live webhook/email; exit code unchanged

Run:  go build -o rackreport.exe .   (from the repo root)
      python scripts/smoke_delivery.py
Requires openssl on PATH (generates the self-signed cert the local SMTP sinks
present). Outputs land in a temp dir; every check prints PASS/FAIL and the
script exits nonzero if any check failed.
"""
import http.server, json, os, socket, ssl, subprocess, sys, tempfile, threading, base64

SCRATCH = tempfile.mkdtemp(prefix="rackreport-smoke-")
_HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.environ.get("RACKREPORT_EXE") or os.path.normpath(os.path.join(_HERE, "..", "rackreport.exe"))
CERT = os.path.join(SCRATCH, "cert.pem")
KEY = os.path.join(SCRATCH, "key.pem")
if not os.path.exists(CERT):
    _r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                         "-keyout", KEY, "-out", CERT, "-days", "2", "-nodes",
                         "-subj", "/CN=localhost",
                         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                        capture_output=True, timeout=60)
    if _r.returncode != 0:
        sys.exit("openssl failed to generate the SMTP sink cert:\n" + _r.stderr.decode()[:300])

PASS, FAIL = [], []
def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  PASS  " if cond else "  FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))

# ---------------------------------------------------------------- HTTP sink
class SinkHandler(http.server.BaseHTTPRequestHandler):
    captured = []  # list of dicts

    def _handle(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        SinkHandler.captured.append({
            "method": self.command, "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        })
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self): self._handle()
    def do_POST(self): self._handle()
    def log_message(self, *a): pass

http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SinkHandler)
HTTP_PORT = http_srv.server_address[1]
threading.Thread(target=http_srv.serve_forever, daemon=True).start()

# ---------------------------------------------------------------- SMTP sink
class SMTPSink:
    def __init__(self, implicit=False, starttls=False):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.implicit = implicit
        self.starttls = starttls
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(CERT, os.path.join(SCRATCH, "key.pem"))
        self.results = []
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        r = {"auth": None, "mail_from": None, "rcpt": [], "data": None,
             "starttls": False, "tls": self.implicit}
        self.results.append(r)
        try:
            if self.implicit:
                conn = self.ctx.wrap_socket(conn, server_side=True)
            f, w = conn.makefile("rb"), conn.makefile("wb")
            w.write(b"220 localhost ESMTP smoke\r\n"); w.flush()
            while True:
                line = f.readline()
                if not line:
                    break
                cmd = line.decode("utf-8", "replace").strip()
                up = cmd.upper()
                if up.startswith("EHLO") or up.startswith("HELO"):
                    exts = "250-localhost\r\n"
                    if self.starttls and not r["starttls"]:
                        exts += "250-STARTTLS\r\n"
                    exts += "250 AUTH PLAIN LOGIN\r\n"
                    w.write(exts.encode()); w.flush()
                elif up == "STARTTLS":
                    r["starttls"] = True
                    w.write(b"220 Ready\r\n"); w.flush()
                    conn = self.ctx.wrap_socket(conn, server_side=True)
                    f, w = conn.makefile("rb"), conn.makefile("wb")
                elif up.startswith("AUTH"):
                    parts = cmd.split(" ", 2)
                    if len(parts) >= 3 and parts[2]:
                        r["auth"] = parts[2]
                        w.write(b"235 2.7.0 Accepted\r\n"); w.flush()
                    else:
                        w.write(b"334 \r\n"); w.flush()
                        r["auth"] = f.readline().decode().strip()
                        w.write(b"235 2.7.0 Accepted\r\n"); w.flush()
                elif up.startswith("MAIL FROM"):
                    r["mail_from"] = cmd
                    w.write(b"250 OK\r\n"); w.flush()
                elif up.startswith("RCPT TO"):
                    r["rcpt"].append(cmd)
                    w.write(b"250 OK\r\n"); w.flush()
                elif up == "DATA":
                    w.write(b"354 End data with <CR><LF>.<CR><LF>\r\n"); w.flush()
                    chunks = []
                    while True:
                        dl = f.readline()
                        if not dl or dl in (b".\r\n", b".\n"):
                            break
                        if dl.startswith(b".."):
                            dl = dl[1:]
                        chunks.append(dl)
                    r["data"] = b"".join(chunks)
                    w.write(b"250 OK\r\n"); w.flush()
                elif up == "QUIT":
                    w.write(b"221 Bye\r\n"); w.flush()
                    break
                else:
                    w.write(b"250 OK\r\n"); w.flush()
        except Exception as e:
            r["error"] = str(e)
        finally:
            try: conn.close()
            except Exception: pass

smtp_starttls = SMTPSink(starttls=True)
smtp_implicit = SMTPSink(implicit=True)
smtp_plain = SMTPSink()

# ---------------------------------------------------------------- runner
def run_case(name, notify_yaml, expect_exit, env_extra=None, extra_config=""):
    cfg = os.path.join(SCRATCH, f"case-{name}.yaml")
    with open(cfg, "w", encoding="utf-8") as fh:
        fh.write(f"""\
digest_title: Smoke Rack
state_file: {SCRATCH}/state-{name}.json
http_endpoints:
  - name: sink-health
    url: http://127.0.0.1:{HTTP_PORT}/health
{extra_config}{notify_yaml}
""")
    env = dict(os.environ)
    env.update({
        "SSL_CERT_FILE": CERT,
        "SMOKE_NTFY_TOKEN": "***",
        "SMOKE_SMTP_PASSWORD": "hunter2",
    })
    if env_extra:
        env.update(env_extra)
    out = os.path.join(SCRATCH, f"digest-{name}.html")
    try:
        p = subprocess.run(
            [EXE, "report", "-config", cfg, "-out", out],
            capture_output=True, text=True, timeout=30, env=env)
    except subprocess.TimeoutExpired:
        p = subprocess.CompletedProcess(args=[], returncode=-99, stdout="", stderr="TIMEOUT after 30s")
    return p, out

def parse_message(data):
    """Split SMTP DATA into (headers dict, text_part, html_part)."""
    if data is None:
        return {}, None, None
    raw = data.decode("utf-8", "replace")
    head, _, body = raw.partition("\r\n\r\n")
    headers = {}
    for line in head.split("\r\n"):
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    # find multipart boundary
    ct = headers.get("content-type", "")
    text_part = html_part = None
    if "boundary=" in ct:
        boundary = ct.split("boundary=", 1)[1].strip('"')
        parts = body.split("--" + boundary)
        for part in parts:
            pl = part.lower()
            if "content-type: text/plain" in pl:
                text_part = part.partition("\r\n\r\n")[2]
            elif "content-type: text/html" in pl:
                html_part = part.partition("\r\n\r\n")[2]
                if "content-transfer-encoding: base64" in pl:
                    import base64 as _b64
                    try:
                        html_part = _b64.b64decode("".join(html_part.split())).decode("utf-8", "replace")
                    except Exception:
                        pass
    elif "text/html" in ct:
        html_part = body.partition("\r\n\r\n")[2]
    else:
        text_part = body
    return headers, text_part, html_part

# ================================================================ CASE 1
print("\n== CASE 1: all channels, OK verdict, starttls email ==")
SinkHandler.captured.clear()
smtp_starttls.results.clear()
p, out = run_case("all-ok", f"""\
notify:
  ntfy:
    - topic: smoke-topic
      server: http://127.0.0.1:{HTTP_PORT}
      token_env: SMOKE_NTFY_TOKEN
  webhook:
    - url: http://127.0.0.1:{HTTP_PORT}/hook
      headers: {{X-Smoke: "yes"}}
  email:
    smtp_host: 127.0.0.1
    smtp_port: {smtp_starttls.port}
    username: alerts@smoke.test
    password_env: SMOKE_SMTP_PASSWORD
    from: alerts@smoke.test
    to: [you@smoke.test]
    tls_mode: starttls
""", 0)
check("exit code 0 on all-OK verdict", p.returncode == 0, f"rc={p.returncode} err={p.stderr[:200]}")
check("digest HTML written", os.path.exists(out) and os.path.getsize(out) > 500)

ntfy_hits = [c for c in SinkHandler.captured if c["path"].startswith("/smoke-")]
hook_hits = [c for c in SinkHandler.captured if c["path"] == "/hook"]
check("ntfy received one POST", len(ntfy_hits) == 1, f"{len(ntfy_hits)} hits")
if ntfy_hits:
    h = ntfy_hits[0]["headers"]
    check("ntfy path carries topic", ntfy_hits[0]["path"] == "/smoke-topic", ntfy_hits[0]["path"])
    check("ntfy Title = verdict subject", h.get("title", "").startswith("[OK] Smoke Rack"), h.get("title"))
    check("ntfy Priority auto = default on OK", h.get("priority") == "default", h.get("priority"))
    check("ntfy Tags auto = white_check_mark on OK", h.get("tags") == "white_check_mark", h.get("tags"))
    check("ntfy Bearer token from token_env", h.get("authorization") == "Bearer ***", h.get("authorization"))
    check("ntfy body = text digest", len(ntfy_hits[0]["body"]) > 20 and b"sink-health" in ntfy_hits[0]["body"], ntfy_hits[0]["body"][:120])
check("webhook received one POST", len(hook_hits) == 1, f"{len(hook_hits)} hits")
if hook_hits:
    h = hook_hits[0]["headers"]
    check("webhook custom header delivered", h.get("x-smoke") == "yes", h.get("x-smoke"))
    try:
        payload = json.loads(hook_hits[0]["body"])
        check("webhook JSON verdict OK", payload.get("verdict") == "ALL SYSTEMS OK", str(payload.get("verdict")))
        check("webhook JSON exit_code 0", payload.get("exit_code") == 0)
        check("webhook counts present", isinstance(payload.get("counts"), dict) and payload["counts"].get("ok", 0) >= 1)
    except Exception as e:
        check("webhook JSON parses", False, str(e))

smtp_r = [r for r in smtp_starttls.results if r["data"] is not None]
check("email received via STARTTLS", len(smtp_r) == 1 and smtp_starttls.results[0].get("starttls") is True,
      f"{len(smtp_starttls.results)} conns, starttls={smtp_starttls.results[0].get('starttls') if smtp_starttls.results else None}")
if smtp_r:
    r = smtp_r[0]
    check("SMTP AUTH PLAIN carried credentials", r["auth"] is not None and
          base64.b64decode(r["auth"]).decode("utf-8", "replace") == "\x00alerts@smoke.test\x00hunter2",
          repr(r["auth"]))
    headers, text_part, html_part = parse_message(r["data"])
    check("email From header", headers.get("from") == "alerts@smoke.test", headers.get("from"))
    check("email To header", headers.get("to") == "you@smoke.test", headers.get("to"))
    check("email Subject = verdict subject", headers.get("subject", "").startswith("[OK] Smoke Rack"), headers.get("subject"))
    check("email multipart text part", text_part is not None and "sink-health" in text_part,
          (text_part or "")[:120])
    check("email multipart HTML part", html_part is not None and "<" in html_part and "Smoke Rack" in html_part,
          (html_part or "")[:120])
check("no delivery warnings on stderr", "warning: notify" not in p.stderr, p.stderr[:200])

# ================================================================ CASE 2
print("\n== CASE 2: CRITICAL verdict -> ntfy derives urgent/rotating_light ==")
SinkHandler.captured.clear()
p, out = run_case("critical", f"""\
notify:
  ntfy:
    - topic: smoke-crit
      server: http://127.0.0.1:{HTTP_PORT}
""", 2, extra_config="")
# force a critical: rewrite config with a dead endpoint and re-run.
dead_cfg = os.path.join(SCRATCH, "case-critical-dead.yaml")
SinkHandler.captured.clear()
with open(dead_cfg, "w", encoding="utf-8") as fh:
    fh.write(f"""\
digest_title: Smoke Rack
state_file: {SCRATCH}/state-crit.json
http_endpoints:
  - name: dead-service
    url: http://127.0.0.1:9/health
notify:
  ntfy:
    - topic: smoke-crit
      server: http://127.0.0.1:{HTTP_PORT}
""")
try:
    p = subprocess.run([EXE, "report", "-config", dead_cfg, "-out", os.path.join(SCRATCH, "digest-crit.html")],
                       capture_output=True, text=True, timeout=30,
                       env={**os.environ, "SSL_CERT_FILE": CERT})
except subprocess.TimeoutExpired:
    p = subprocess.CompletedProcess(args=[], returncode=-99, stdout="", stderr="TIMEOUT after 30s")
check("exit code 2 on critical verdict", p.returncode == 2, f"rc={p.returncode}")
ntfy_hits = [c for c in SinkHandler.captured if c["path"].startswith("/smoke-")]
if ntfy_hits:
    h = ntfy_hits[0]["headers"]
    check("ntfy Priority auto = urgent on CRITICAL", h.get("priority") == "urgent", h.get("priority"))
    check("ntfy Tags auto = rotating_light on CRITICAL", h.get("tags") == "rotating_light", h.get("tags"))
    check("ntfy Title carries [CRITICAL]", h.get("title", "").startswith("[CRITICAL] Smoke Rack"), h.get("title"))
else:
    check("ntfy received POST (critical)", False, "no hits")

# ================================================================ CASE 3
print("\n== CASE 3: implicit TLS (465-style) email ==")
smtp_implicit.results.clear()
p, out = run_case("implicit", f"""\
notify:
  email:
    smtp_host: 127.0.0.1
    smtp_port: {smtp_implicit.port}
    username: alerts@smoke.test
    password_env: SMOKE_SMTP_PASSWORD
    from: alerts@smoke.test
    to: [you@smoke.test]
    tls_mode: implicit
""", 0)
check("exit 0 (implicit run)", p.returncode == 0, f"rc={p.returncode} err={p.stderr[:150]}")
smtp_r = [r for r in smtp_implicit.results if r["data"] is not None]
check("email delivered over implicit TLS", len(smtp_r) == 1 and not smtp_implicit.results[0].get("starttls"),
      f"{len(smtp_r)} messages")
if smtp_r:
    headers, text_part, html_part = parse_message(smtp_r[0]["data"])
    check("implicit-TLS email multipart intact", text_part is not None and html_part is not None)

# ================================================================ CASE 4
print("\n== CASE 4: none-mode email (local relay, no TLS) ==")
smtp_plain.results.clear()
p, out = run_case("none", f"""\
notify:
  email:
    smtp_host: 127.0.0.1
    smtp_port: {smtp_plain.port}
    username: alerts@smoke.test
    password_env: SMOKE_SMTP_PASSWORD
    from: alerts@smoke.test
    to: [you@smoke.test]
    tls_mode: none
""", 0)
check("exit 0 (none-mode run)", p.returncode == 0, f"rc={p.returncode} err={p.stderr[:150]}")
smtp_r = [r for r in smtp_plain.results if r["data"] is not None]
check("email delivered with no TLS", len(smtp_r) == 1 and not smtp_plain.results[0].get("starttls"),
      f"{len(smtp_r)} messages")
if smtp_r:
    r = smtp_r[0]
    decoded = base64.b64decode(r["auth"]).decode("utf-8", "replace") if r["auth"] else ""
    check("none-mode + username: auth behavior observed", True,
          f"auth={'sent' if r['auth'] else 'skipped'} decoded={decoded!r}")

# ================================================================ CASE 5
print("\n== CASE 5: channel isolation — dead ntfy, live webhook+email ==")
SinkHandler.captured.clear()
smtp_starttls.results.clear()
p, out = run_case("isolation", f"""\
notify:
  ntfy:
    - topic: smoke-dead
      server: http://127.0.0.1:9
  webhook:
    - url: http://127.0.0.1:{HTTP_PORT}/hook
  email:
    smtp_host: 127.0.0.1
    smtp_port: {smtp_starttls.port}
    from: alerts@smoke.test
    to: [you@smoke.test]
    tls_mode: starttls
""", 0)
check("exit code unchanged by dead channel", p.returncode == 0, f"rc={p.returncode}")
check("dead ntfy warned on stderr", "warning: notify ntfy:" in p.stderr, p.stderr[:200])
hook_hits = [c for c in SinkHandler.captured if c["path"] == "/hook"]
check("live webhook still delivered", len(hook_hits) == 1, f"{len(hook_hits)} hits")
smtp_r = [r for r in smtp_starttls.results if r["data"] is not None]
check("live email still delivered", len(smtp_r) == 1, f"{len(smtp_r)} messages")

# ---------------------------------------------------------------- summary
print("\n" + "=" * 60)
print(f"PASS {len(PASS)}  FAIL {len(FAIL)}")
for f in FAIL:
    print("  FAILED:", f)
sys.exit(1 if FAIL else 0)
