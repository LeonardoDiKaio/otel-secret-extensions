# Security

## What these extensions protect, and what they do not

They keep credentials out of the Collector configuration, rotate them without a restart and leave an audit trail
in the vault. They do **not** make a stolen vault identity harmless. Whoever can act as the Collector can read what
the Collector reads, with or without the Collector.

A long-lived credential for the vault, such as a service principal secret, an AWS access key or a Conjur API key,
only replaces many secrets with one. If it can be copied, it can be used from another machine. This is known as the
*secret zero* problem, and it is solved by the platform, not by a Collector component.

## Choosing the identity

Use the first row that your environment allows.

| | Identity | What an attacker can copy |
|---|---|---|
| 1 | Issued by the platform: Azure managed identity or workload identity, AWS role (EKS, ECS, EC2), Conjur `auth.jwt` with a Kubernetes token | Only a token that expires |
| 2 | On-premises machine registered in the cloud: Azure Arc managed identity, AWS IAM Roles Anywhere | The machine certificate, if they are administrator there |
| 3 | Certificate of a service principal | The key file, unless a TPM or HSM holds it |
| 4 | Service principal secret, AWS access key, Conjur `auth.api_key` | Everything. Works anywhere until it is revoked |

## Making a copied identity useless

Even in rows 1 and 2 a token can be stolen, so do all of these:

1. **Restrict where it works.** Key Vault firewall or private endpoint. An IAM or resource policy with
   `aws:SourceVpce` or `aws:SourceIp`. `restricted_to` with the CIDR of the Collectors on the Conjur host.
   Entra Conditional Access can block a service principal by location, but it does not cover managed identities
   and needs a Workload Identities Premium license.
2. **Restrict what it reads.** Grant read on the exact secrets, never on the whole vault, and never `list`.
   Give each group of Collectors its own identity, so one stolen identity does not open everything.
3. **Restrict who can ask for it on the host.** Every process on a cloud VM can reach the metadata service. Allow
   `169.254.169.254` only for the user of the Collector, and on AWS require IMDSv2 with a hop limit of 1. With Azure
   Arc, only administrators and the `himds` group get tokens: put only the Collector user in it. On Kubernetes, whoever can create
   a pod with the service account has its identity, so limit that in the namespace.
4. **Watch the vault.** Send its audit log to the SIEM and alert on a read by the Collector identity from an unknown
   address, or on a secret it does not normally read.
5. **Keep it short.** Rotate the secrets. A copied value then has an end date.

## What remains

- **Administrator of the host.** Can read the memory of the Collector and use its identity. No Collector component
  can prevent this.
- **Whoever can change the Collector configuration.** Can point an exporter at their own server and receive the
  credentials. Treat configuration changes, including remote ones over OpAMP, as access to every secret the
  identity can read: review them, and restrict outgoing connections of the host.

## What the code guarantees

- No option takes a vault credential inline. Azure is delegated to `azure_auth`, AWS to the SDK, and Conjur reads files.
- Long-lived AWS keys and Conjur API keys are reported in a warning at start.
- Secrets are not in the configuration, so they are not in the effective configuration that OpAMP reports.
- Secrets are not logged or put in errors. Error bodies of Conjur are dropped.
- Conjur: https only, verification cannot be disabled, redirects are refused so that a credential is never resent,
  and on Unix a key file that every user can access is refused.
- Key Vault: https only, and the Azure SDK refuses to send a token to a host outside the domain of Key Vault.

Note that `azure_auth` does accept an inline `client_secret`. Prefer its managed or workload identity.

## Reporting a vulnerability

Use the private vulnerability reporting of this GitHub repository, not a public issue.
