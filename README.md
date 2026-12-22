# OpenTelemetry Collector secret extensions

Collector extensions that supply credentials from a vault and follow their rotation without a restart.

| Extension | Type | Vault |
|---|---|---|
| [azurekeyvaultextension](azurekeyvaultextension) | `azure_key_vault` | Azure Key Vault |
| [conjurextension](conjurextension) | `conjur` | CyberArk Conjur |
| [awssecretsmanagerextension](awssecretsmanagerextension) | `aws_secrets_manager` | AWS Secrets Manager |

Each one works with two existing contracts of the Collector:

- `secret_provider` of `basic_auth`, for the credentials of exporters and of receivers that authenticate clients.
- `db_auth` of the `postgresql`, `mysql`, `sqlserver` and `sqlquery` receivers.

Requires Collector v0.167.0. Status: development.

## Why I built this

When you start rolling out collectors in bulk, the credentials they use get really hard to manage. One or two
collectors is fine. With hundreds of them, each one with its own database password or backend user, it becomes a mess.

On Kubernetes we are in a better place. We can use external secrets and there are plenty of options.

On VMs we are kind of on our own. Most of the time you end up with the password in an environment variable, or in plain
text in the config file. And that is awful. Anyone who gets into the machine can read it, and when the password changes
you have to go machine by machine and restart everything.

So the idea here is simple: leave the password in the vault, where it should be, and let the collector go there and get
it. When the password changes in the vault, the collector picks up the new one by itself, with no restart.

It still has a lot to improve. If you have the same problem, open an issue and let's talk.

## Why an extension and not a `${...}` provider

A configuration provider writes the secret into the configuration when the Collector starts. A rotation then needs a
restart or a reload. An extension hands the secret over at the moment of use.
For a field that supports neither contract, a provider is still the only option.

## Build

```yaml
# builder-config.yaml
extensions:
  - gomod: github.com/LeonardoDiKaio/otel-secret-extensions v0.1.0
    import: github.com/LeonardoDiKaio/otel-secret-extensions/azurekeyvaultextension
```

A full example is in [e2e/builder-config.yaml](e2e/builder-config.yaml).

## Test

```sh
go test ./...
cd e2e && builder --config builder-config.yaml && cd ..
# These need Docker and openssl
python e2e/run.py dist/otelcol-secrets
python e2e/conjur.py dist/otelcol-secrets
python e2e/keyvault_mock.py dist/otelcol-secrets-linux   # a Linux build
python e2e/keyvault.py dist/otelcol-secrets VAULT_NAME   # needs an Azure account
```

- `run.py` runs a real Collector and a real PostgreSQL, rotates every credential, and confirms that the Collector is
  not restarted. Conjur and AWS are local servers that speak their REST APIs.
- `conjur.py` runs the Collector against a real Conjur server, with an API key and with a signed JWT. It also confirms
  that Conjur refuses a wrong key, a host outside `restricted_to`, a host without permission, and foreign JWTs.
- `keyvault_mock.py` runs the Collector in a container without network, against a simulated managed identity and vault.
  It also confirms that no token is sent to a vault outside the domain of Key Vault, and that an outage of the vault
  does not interrupt the exporter.
- `keyvault.py` does the same reads and rotation against a real vault. It has not been run yet.

Azure and AWS have so far been tested only against simulated services.

## Security

Read [SECURITY.md](SECURITY.md) before choosing how the Collector signs in to the vault.

## License

Apache 2.0. Copyright 2026 Kaio Fonseca.
