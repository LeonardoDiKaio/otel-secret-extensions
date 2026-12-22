"""End-to-end check of credential rotation with a real Collector and a real PostgreSQL.

Conjur and AWS are local servers that speak their REST APIs. Everything is
rotated while the Collector runs. Usage: python run.py <collector binary>
"""
import base64, hashlib, json, os, ssl, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, unquote

HERE, PG = Path(__file__).parent, "otel-secrets-e2e-pg"
conjur = {"backend/username": "exporter", "backend/password": "backend-secret-1", "pg/password": "pg-secret-1"}
htpasswd = lambda pw: "app:{SHA}" + base64.b64encode(hashlib.sha1(pw.encode()).digest()).decode()
aws = {"value": htpasswd("inbound-secret-1")}
seen = []  # (path, username:password) of every request that reached the backend


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def reply(self, status, body=b"", ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self): return self.rfile.read(int(self.headers.get("Content-Length", 0)))


class Conjur(Handler):
    def do_POST(self):
        ok = self.path == "/authn-jwt/k8s/acme/authenticate" and self.body() == b"jwt=a.b.c"
        self.reply(200 if ok else 401, b"token")

    def do_GET(self):
        if self.headers["Authorization"] != 'Token token="%s"' % base64.b64encode(b"token").decode():
            return self.reply(401)
        url = urlsplit(self.path)
        if url.path == "/secrets":
            ids = parse_qs(url.query)["variable_ids"][0].split(",")
            return self.reply(200, json.dumps({i: conjur[i.split(":", 2)[2]] for i in ids}).encode())
        self.reply(200, conjur[unquote(url.path.rsplit("/", 1)[1])].encode())


class AWS(Handler):
    def do_POST(self):
        self.body()
        self.reply(200, json.dumps({"SecretString": aws["value"]}).encode(), "application/x-amz-json-1.1")


class Backend(Handler):
    def do_POST(self):
        self.body()
        seen.append((self.path, base64.b64decode(self.headers["Authorization"].removeprefix("Basic ")).decode()))
        self.reply(200, b"{}")


def serve(cls, port, context=None):
    srv = ThreadingHTTPServer(("localhost", port), cls)
    if context: srv.socket = context.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def make_cert(folder, *names):
    names = ",".join("DNS:" + n for n in names or ["localhost"])
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=" + names, "-keyout", folder / "key.pem", "-out", folder / "ca.pem"],
                   check=True, capture_output=True, env=os.environ | {"MSYS_NO_PATHCONV": "1"})


def psql(sql):
    return subprocess.run(["docker", "exec", PG, "psql", "-h", "127.0.0.1", "-U", "postgres", "-c", sql], capture_output=True).returncode == 0


def send(password):
    req = urllib.request.Request("http://localhost:14318/v1/traces", method="POST", headers={
        "Content-Type": "application/json", "Authorization": "Basic " + base64.b64encode(f"app:{password}".encode()).decode()},
        data=json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [{"traceId": "0" * 31 + "1", "spanId": "0" * 15 + "1", "name": "e2e"}]}]}]}).encode())
    try: return urllib.request.urlopen(req, timeout=5).status
    except urllib.error.HTTPError as e: return e.code
    except OSError: return 0


def until(what, check, limit=20):
    deadline = time.time() + limit
    while time.time() < deadline:
        if check():
            return print("ok  ", what, flush=True)
        time.sleep(0.3)
    raise SystemExit(f"FAIL {what}")


def main(binary):
    tmp = Path(tempfile.mkdtemp())
    (tmp / "jwt").write_text("a.b.c")
    make_cert(tmp)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp / "ca.pem", tmp / "key.pem")
    serve(Conjur, 18443, context); serve(AWS, 18081); serve(Backend, 18080)

    subprocess.run(["docker", "run", "-d", "--rm", "--name", PG, "-p", "127.0.0.1:55432:5432",
                    "-e", "POSTGRES_PASSWORD=admin", "--tmpfs", "/var/lib/postgresql/data", "postgres:17-alpine"], check=True, capture_output=True)
    log = open(tmp / "collector.log", "w+", encoding="utf-8")
    collector = None
    try:
        until("PostgreSQL is up", lambda: psql("select 1"), 60)
        assert psql("create role monitor login password 'pg-secret-1' in role pg_monitor")
        env = os.environ | {"E2E_DIR": tmp.as_posix(), "AWS_ENDPOINT_URL_SECRETS_MANAGER": "http://localhost:18081",
                            "AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "aws-static-secret"}
        collector = subprocess.Popen([binary, "--config", str(HERE / "collector.yaml")], env=env, stdout=log, stderr=log)
        text = lambda: (tmp / "collector.log").read_text(encoding="utf-8")
        metrics_since = lambda mark: any(p == "/v1/metrics" for p, _ in seen[mark:])
        failures = lambda: text().count("password authentication failed")

        until("inbound: the first password is accepted", lambda: send("inbound-secret-1") == 200)
        until("exporter sends the first password", lambda: ("/v1/traces", "exporter:backend-secret-1") in seen)
        until("PostgreSQL is scraped with the first password", lambda: metrics_since(0))
        assert send("wrong") == 401 and failures() == 0

        aws["value"] = htpasswd("inbound-secret-2")
        until("inbound: the new password is accepted after rotation", lambda: send("inbound-secret-2") == 200)
        assert send("inbound-secret-1") == 401
        print("ok   inbound: the old password is refused after rotation")

        conjur["backend/password"] = "backend-secret-2"
        until("exporter switches to the new password",
              lambda: send("inbound-secret-2") == 200 and ("/v1/traces", "exporter:backend-secret-2") in seen)

        # Control: with the database rotated and the vault not, the scrape must fail.
        assert psql("alter role monitor password 'pg-secret-2'")
        until("PostgreSQL refuses the old password", lambda: failures() > 0)
        conjur["pg/password"] = "pg-secret-2"
        time.sleep(5)
        mark, before = len(seen), failures()
        until("PostgreSQL is scraped with the new password", lambda: metrics_since(mark))
        time.sleep(3)
        assert failures() == before, "still failing after the rotation"

        assert collector.poll() is None and text().count("Everything is ready") == 1
        print("ok   the Collector was never restarted or reloaded")
        for secret in ("backend-secret", "pg-secret", "inbound-secret", "aws-static-secret", "a.b.c", "{SHA}"):
            assert secret not in text(), f"{secret} is in the log"
        print("ok   no secret in the log")
    except BaseException:
        log.flush(); print((tmp / "collector.log").read_text(encoding="utf-8")[-3000:])
        raise
    finally:
        if collector: collector.kill()
        subprocess.run(["docker", "stop", "-t", "1", PG], capture_output=True)


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
