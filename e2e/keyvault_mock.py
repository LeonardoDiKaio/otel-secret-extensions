"""Checks the azure_key_vault extension without an Azure account.

Runs the Collector in a container that has no network. Inside it, local servers
play the managed identity endpoint and a vault at *.vault.azure.net, so that the
Azure SDK keeps all of its checks on. Usage: python keyvault_mock.py <Linux collector binary>
"""
import json, os, subprocess, sys, tempfile, time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from run import Backend, Handler, make_cert, seen, serve, until

VAULT, FOREIGN = "e2e.vault.azure.net", "vault.example.com"
CONFIG = """
extensions:
  azure_auth: {managed_identity: {}}
  azure_key_vault: {vault_url: "https://%s", secret_name: %s, auth: azure_auth, refresh_interval: 2s}
  basic_auth:
    client_auth:
      secret_provider: {id: azure_key_vault, username_key: username, password_key: password}
receivers:
  otlp: {protocols: {http: {endpoint: localhost:14318}}}
exporters:
  otlp_http: {endpoint: "http://localhost:18080", compression: none, auth: {authenticator: basic_auth}}
service:
  extensions: [azure_auth, azure_key_vault, basic_auth]
  telemetry: {metrics: {level: none}}
  pipelines: {traces: {receivers: [otlp], exporters: [otlp_http]}}
"""
state = {"password": "vault-secret-1", "tokens": 0, "down": False}


class Identity(Handler):
    """The managed identity endpoint of App Service."""
    def do_GET(self):
        query = parse_qs(urlsplit(self.path).query)
        if self.headers["X-IDENTITY-HEADER"] != "header" or query.get("resource") != ["https://vault.azure.net"]:
            return self.reply(400, b"{}")
        state["tokens"] += 1
        self.reply(200, json.dumps({"access_token": "access-token", "token_type": "Bearer", "resource": "https://vault.azure.net",
                                    "expires_on": str(int(time.time()) + 3600)}).encode())


class Vault(Handler):
    def error(self, status, code):
        self.reply(status, json.dumps({"error": {"code": code, "message": code}}).encode())

    def do_GET(self):
        url = urlsplit(self.path)
        if "Authorization" not in self.headers:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"')
            self.send_header("Content-Length", "0")
            return self.end_headers()
        if self.headers["Authorization"] != "Bearer access-token": return self.error(401, "Unauthorized")
        if "api-version" not in parse_qs(url.query): return self.error(400, "BadParameter")
        if state["down"]: return self.error(400, "SimulatedOutage")
        name = url.path.strip("/").removeprefix("secrets/")
        if name == "forbidden": return self.error(403, "ForbiddenByRbac")
        if name != "backend": return self.error(404, "SecretNotFound")
        value = json.dumps({"username": "exporter", "password": state["password"]})
        self.reply(200, json.dumps({"id": f"https://{VAULT}/secrets/backend/1", "value": value}).encode())


def inside():
    from conjur import send
    import ssl
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/tls/ca.pem", "/tls/key.pem")
    serve(Vault, 443, context); serve(Identity, 18082); serve(Backend, 18080)
    env = os.environ | {"SSL_CERT_FILE": "/tls/ca.pem", "IDENTITY_ENDPOINT": "http://localhost:18082/token", "IDENTITY_HEADER": "header"}

    def start(host, secret, log):
        Path("/tmp/collector.yaml").write_text(CONFIG % (host, secret))
        return subprocess.Popen(["/collector", "--config", "/tmp/collector.yaml"], env=env, stdout=log, stderr=log)

    for what, host, secret, want in (
        ("a missing secret stops the start", VAULT, "missing", "SecretNotFound"),
        ("an identity without permission stops the start", VAULT, "forbidden", "ForbiddenByRbac"),
        ("a vault outside the domain of Key Vault gets no token", FOREIGN, "backend", "challenge resource"),
    ):
        before = state["tokens"]
        with open("/tmp/refused.log", "wb") as log:
            code = start(host, secret, log).wait(40)
        text = Path("/tmp/refused.log").read_text()
        assert code != 0 and want in text, f"{what}: exit {code}\n{text[-2000:]}"
        assert (state["tokens"] == before) == (host == FOREIGN), "unexpected number of tokens"
        print("ok  ", what, flush=True)

    collector = start(VAULT, "backend", open("/tmp/collector.log", "wb"))
    text = lambda: Path("/tmp/collector.log").read_text()
    got = lambda n: ("/v1/traces", f"exporter:vault-secret-{n}") in seen
    try:
        until("the exporter sends the password stored in the vault", lambda: send() and got(1), 40)
        state["password"] = "vault-secret-2"
        until("the exporter follows the rotation", lambda: send() and got(2), 40)
        state["down"] = True
        until("an outage of the vault is logged", lambda: "keeping the last good value" in text(), 40)
        seen.clear()
        until("the exporter keeps working during the outage", lambda: send() and got(2), 40)
        assert collector.poll() is None and text().count("Everything is ready") == 1
        assert "vault-secret" not in text() and "access-token" not in text(), "a secret is in the log"
        print("ok   no restart, no secret or token in the log")
    except BaseException:
        print(text()[-2500:])
        raise
    finally:
        collector.kill()


def main(binary):
    tmp = Path(tempfile.mkdtemp())
    make_cert(tmp, VAULT, FOREIGN)
    sys.exit(subprocess.run(
        ["docker", "run", "--rm", "--name", "otel-secrets-e2e-azure", "--network", "none",
         "--add-host", f"{VAULT}:127.0.0.1", "--add-host", f"{FOREIGN}:127.0.0.1",
         "-v", f"{tmp}:/tls:ro", "-v", f"{binary}:/collector:ro", "-v", f"{Path(__file__).resolve().parent}:/e2e:ro",
         "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONUNBUFFERED=1",
         "python:3.12-slim", "timeout", "200", "python", "/e2e/keyvault_mock.py", "--inside"]).returncode)


if __name__ == "__main__":
    inside() if sys.argv[1] == "--inside" else main(str(Path(sys.argv[1]).resolve()))
