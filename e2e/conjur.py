"""Checks the conjur extension against a real Conjur server.

Starts Conjur, its database and a TLS proxy in Docker, loads a policy, and runs
the Collector with an API key and with a signed JWT. Usage: python conjur.py <collector binary>
"""
import base64, json, os, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

from run import Backend, make_cert, seen, serve, until

NET, DB, SERVER, PROXY = (f"otel-secrets-conjur-{n}" for n in ("net", "db", "server", "proxy"))
URL = "https://localhost:18444"
PASSWORD = 'first "quoted" \\ ção:1'  # must survive JSON and URL encoding

POLICY = """
- !policy
  id: conjur/authn-jwt/k8s
  body:
  - !webservice
  - !variable public-keys
  - !variable issuer
  - !variable token-app-property
  - !variable identity-path
  - !group apps
  - !permit {role: !group apps, privilege: [read, authenticate], resource: !webservice }
- !policy
  id: otel
  body:
  - &variables
    - !variable backend/user name
    - !variable backend/password
  - !group readers
  - !permit {role: !group readers, privileges: [read, execute], resources: *variables}
  - !host
    id: collector
    annotations: {authn/api-key: true, authn-jwt/k8s/namespace: observability}
  - !host
    id: elsewhere
    restricted_to: [10.99.0.0/16]
    annotations: {authn/api-key: true}
  - !host
    id: outsider
    annotations: {authn/api-key: true}
  - !grant {role: !group readers, members: [!host collector, !host elsewhere]}
- !grant {role: !group conjur/authn-jwt/k8s/apps, member: !host otel/collector}
"""

EXTENSION = """
  conjur/%s:
    endpoint: %s
    account: acme
    variables: {username: otel/backend/user name, password: otel/backend/password}
    auth: %s
    tls: {ca_file: "${env:E2E_DIR}/ca.pem"}
    refresh_interval: 2s
  basic_auth/%s:
    client_auth:
      secret_provider: {id: conjur/%s, username_key: username, password_key: password}
"""


def docker(*args, check=True):
    result = subprocess.run(["docker", *map(str, args)], capture_output=True, text=True, encoding="utf-8")
    if check and result.returncode:
        raise SystemExit(f"docker {args[0]} failed: {result.stderr[-800:]}")
    return result.stdout


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_jwt(key, claims):
    head = b64url(b'{"alg":"RS256","kid":"e2e"}') + "." + b64url(json.dumps(claims).encode())
    signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=head.encode(), capture_output=True, check=True)
    return head + "." + b64url(signature.stdout)


def collector_config(methods):
    """methods maps a name to its auth block. Every name exports to its own path."""
    names = list(methods)
    return ("extensions:" + "".join(EXTENSION % (n, URL, a, n, n) for n, a in methods.items())
            + "receivers:\n  otlp: {protocols: {http: {endpoint: localhost:14318}}}\nexporters:\n"
            + "".join(f"  otlp_http/{n}: {{endpoint: 'http://localhost:18080/{n}', compression: none, auth: {{authenticator: basic_auth/{n}}}}}\n" for n in names)
            + "service:\n  extensions: [" + ", ".join(f"conjur/{n}, basic_auth/{n}" for n in names) + "]\n"
            + "  telemetry: {metrics: {level: none}}\n"
            + "  pipelines: {traces: {receivers: [otlp], exporters: [" + ", ".join(f"otlp_http/{n}" for n in names) + "]}}\n")


def send():
    req = urllib.request.Request("http://localhost:14318/v1/traces", method="POST", headers={"Content-Type": "application/json"},
        data=json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [{"traceId": "0" * 31 + "1", "spanId": "0" * 15 + "1", "name": "e2e"}]}]}]}).encode())
    try: return urllib.request.urlopen(req, timeout=5).status == 200
    except OSError: return False


def main(binary):
    tmp = Path(tempfile.mkdtemp())
    make_cert(tmp)
    (tmp / "proxy.conf").write_text(
        "server { listen 443 ssl; ssl_certificate /tls/ca.pem; ssl_certificate_key /tls/key.pem;\n"
        f"  location / {{ proxy_pass http://{SERVER}; proxy_set_header X-Forwarded-For $remote_addr; }} }}\n")
    serve(Backend, 18080)
    env = os.environ | {"E2E_DIR": tmp.as_posix(), "PYTHONUTF8": "1"}

    def write(name, text):
        (tmp / name).write_text(text, encoding="utf-8")
        return f"{tmp.as_posix()}/{name}"

    def start(methods, log):
        config = write("collector.yaml", collector_config(methods))
        return subprocess.Popen([binary, "--config", config], env=env, stdout=log, stderr=log)

    def api_key_auth(host, key):
        return "{api_key: {login: host/otel/%s, api_key_file: '%s'}}" % (host, write("key-" + host, key))

    collector = None
    try:
        docker("network", "create", NET)
        docker("run", "-d", "--rm", "--name", DB, "--network", NET, "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
               "--tmpfs", "/var/lib/postgresql/data", "postgres:17-alpine")
        until("the database is up", lambda: "accepting" in docker("exec", DB, "pg_isready", "-h", DB, check=False), 60)
        docker("run", "-d", "--rm", "--name", SERVER, "--network", NET, "-e", f"DATABASE_URL=postgres://postgres@{DB}/postgres",
               "-e", "CONJUR_DATA_KEY=" + base64.b64encode(os.urandom(32)).decode(),
               "-e", "CONJUR_AUTHENTICATORS=authn,authn-jwt/k8s", "cyberark/conjur", "server")
        docker("run", "-d", "--rm", "--name", PROXY, "--network", NET, "-p", "127.0.0.1:18444:443", "-v", f"{tmp}:/tls:ro",
               "-v", f"{tmp / 'proxy.conf'}:/etc/nginx/conf.d/default.conf:ro", "nginx:alpine")
        context = ssl.create_default_context(cafile=tmp / "ca.pem")

        def call(method, path, body=b"", headers=None):
            req = urllib.request.Request(URL + path, method=method, data=body, headers=headers or {})
            return urllib.request.urlopen(req, context=context, timeout=20).read()

        def is_up():
            try: return bool(call("GET", "/", None))
            except OSError: return False
        until("Conjur is up", is_up, 150)

        admin_key = docker("exec", SERVER, "conjurctl", "account", "create", "acme").split("API key for admin:")[1].strip()
        token = call("POST", "/authn/acme/admin/authenticate", admin_key.encode())
        admin = {"Authorization": 'Token token="%s"' % base64.b64encode(token).decode()}
        roles = json.loads(call("PUT", "/policies/acme/policy/root", POLICY.encode(), admin))["created_roles"]
        keys = {r["id"].rsplit("/", 1)[1]: r["api_key"] for r in roles.values()}

        def store(variable, value):
            call("POST", "/secrets/acme/variable/" + urllib.parse.quote(variable, safe=""), value.encode(), admin)

        modulus = subprocess.run(["openssl", "rsa", "-in", tmp / "key.pem", "-noout", "-modulus"], capture_output=True, text=True, check=True)
        n = b64url(bytes.fromhex(modulus.stdout.strip().split("=")[1]))
        jwks = {"keys": [{"kty": "RSA", "kid": "e2e", "alg": "RS256", "use": "sig", "n": n, "e": "AQAB"}]}
        for name, value in {"public-keys": json.dumps({"type": "jwks", "value": jwks}), "issuer": "https://k8s.example",
                            "token-app-property": "sub", "identity-path": "otel"}.items():
            store("conjur/authn-jwt/k8s/" + name, value)
        store("otel/backend/user name", "exporter")
        store("otel/backend/password", PASSWORD)

        now = int(time.time())
        claims = {"iss": "https://k8s.example", "sub": "collector", "namespace": "observability", "iat": now, "exp": now + 900}
        jwt_auth = lambda name, c: "{jwt: {service_id: k8s, token_file: '%s'}}" % write(name, sign_jwt(tmp / "key.pem", c))
        print("ok   the policy is loaded")

        # A Collector whose identity is refused must not start.
        for what, auth, status in (
            ("a wrong API key is refused", api_key_auth("collector", "wrong"), "401"),
            ("a valid key from a network outside restricted_to is refused", api_key_auth("elsewhere", keys["elsewhere"]), "401"),
            ("a host without permission reads nothing", api_key_auth("outsider", keys["outsider"]), "40"),
            ("a JWT of another issuer is refused", jwt_auth("jwt-issuer", claims | {"iss": "https://evil.example"}), "401"),
            ("a JWT of another namespace is refused", jwt_auth("jwt-namespace", claims | {"namespace": "other"}), "401"),
        ):
            with open(tmp / "refused.log", "wb") as log:
                code = start({"refused": auth}, log).wait(30)
            text = (tmp / "refused.log").read_text(encoding="utf-8")
            assert code != 0 and f"unexpected status {status}" in text, f"{what}: exit {code}\n{text[-1500:]}"
            print("ok  ", what, "->", text.split("unexpected status ")[1][:3])

        log = open(tmp / "collector.log", "wb")
        collector = start({"key": api_key_auth("collector", keys["collector"]), "jwt": jwt_auth("jwt", claims)}, log)
        got = lambda method, password: (f"/{method}/v1/traces", "exporter:" + password) in seen
        for method in ("key", "jwt"):
            until(f"{method}: the exporter sends the password stored in Conjur", lambda: send() and got(method, PASSWORD), 30)
        store("otel/backend/password", "second")
        for method in ("key", "jwt"):
            until(f"{method}: the exporter follows the rotation", lambda: send() and got(method, "second"), 30)

        text = (tmp / "collector.log").read_text(encoding="utf-8")
        assert collector.poll() is None and text.count("Everything is ready") == 1
        assert text.count("long-lived API key") == 1
        for secret in ("first ", "second", keys["collector"], (tmp / "jwt").read_text()):
            assert secret not in text, "a secret is in the log"
        print("ok   no restart, no secret in the log, one warning for the API key")
    except BaseException as e:
        if isinstance(e, urllib.error.HTTPError): print(e.url, e.read()[:800])
        print(docker("logs", "--tail", "25", SERVER, check=False)[-3000:])
        if collector: print((tmp / "collector.log").read_text(encoding="utf-8")[-2500:])
        raise
    finally:
        if collector: collector.kill()
        docker("stop", "-t", "1", PROXY, SERVER, DB, check=False)
        docker("network", "rm", NET, check=False)


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
