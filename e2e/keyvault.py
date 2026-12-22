"""Checks the azure_key_vault extension against a real vault.

Signs in with `az login`, creates one temporary secret, rotates it while the
Collector runs, and deletes it. The signed-in user needs the role "Key Vault
Secrets Officer" on the vault. Usage: python keyvault.py <collector binary> <vault name>
"""
import json, os, secrets, shutil, subprocess, sys, tempfile
from pathlib import Path

from conjur import send
from run import Backend, seen, serve, until

CONFIG = """
extensions:
  azure_auth: {use_default: true}
  azure_key_vault:
    vault_url: https://%s.vault.azure.net
    secret_name: %s
    auth: azure_auth
    refresh_interval: 3s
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


def main(binary, vault):
    az = shutil.which("az") or sys.exit("the Azure CLI is not installed")
    tmp = Path(tempfile.mkdtemp())
    name = "otel-e2e-" + secrets.token_hex(4)
    first, second = ("e2e-" + secrets.token_hex(12) for _ in range(2))
    env = os.environ | {"AZURE_TOKEN_CREDENTIALS": "AzureCLICredential"}

    def cli(*args, check=True):
        result = subprocess.run([az, "keyvault", "secret", *args, "--vault-name", vault, "--output", "none"], capture_output=True, text=True)
        if check and result.returncode: sys.exit(result.stderr[-800:])

    def store(password):
        # Through a file, so that the value is not in the process list.
        (tmp / "value").write_text(json.dumps({"username": "exporter", "password": password}))
        cli("set", "--name", name, "--file", str(tmp / "value"), "--encoding", "utf-8")
        (tmp / "value").unlink()

    def start(secret, log):
        (tmp / "collector.yaml").write_text(CONFIG % (vault, secret))
        return subprocess.Popen([binary, "--config", str(tmp / "collector.yaml")], env=env, stdout=log, stderr=log)

    collector, created = None, False
    try:
        with open(tmp / "missing.log", "wb") as log:
            code = start(name, log).wait(90)
        text = (tmp / "missing.log").read_text(encoding="utf-8")
        assert code != 0 and "SecretNotFound" in text, text[-2000:]
        print("ok   a missing secret stops the start")

        store(first)
        created = True
        serve(Backend, 18080)
        collector = start(name, open(tmp / "collector.log", "wb"))
        got = lambda password: ("/v1/traces", "exporter:" + password) in seen
        until("the exporter sends the password stored in Key Vault", lambda: send() and got(first), 60)
        store(second)
        until("the exporter follows the rotation", lambda: send() and got(second), 60)
        text = (tmp / "collector.log").read_text(encoding="utf-8")
        assert collector.poll() is None and text.count("Everything is ready") == 1
        assert first not in text and second not in text, "a secret is in the log"
        print("ok   no restart, no secret in the log")
    except BaseException:
        if collector: print((tmp / "collector.log").read_text(encoding="utf-8")[-2500:])
        raise
    finally:
        if collector: collector.kill()
        if created: cli("delete", "--name", name, check=False)


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()), sys.argv[2])
