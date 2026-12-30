# Warden security policy

**Supported versions** — 0.1.x. See the [trust record](https://github.com/agent-labs-dev/warden-trust) and [installation verification guide](https://wardensec.ai/docs/verify-install).

## Reporting a vulnerability

1. Report privately through GitHub Private Vulnerability Reporting (**Security -> Report a vulnerability**) on the public repository. Email **security@wardensec.ai** is the fallback. Do not open a public issue for a vulnerability.
2. Name the broken property, the smallest synthetic reproduction, and the attacker impact.
3. Keep live environment data, credentials and account identifiers out of the report.

**In scope:** Warden itself — releases, CLI and launcher, installer and CloudFormation templates, console, install
service (gate), deployment applier, advisory feed, trust record, and `wardensec` npm package.

For product, licensing, or installation help, email [support@wardensec.ai](mailto:support@wardensec.ai).

We read every report. There is no guaranteed acknowledgement time.

- We do not offer a safe harbor.
- We have no published encryption key for vulnerability reports.

No third-party penetration test, external security audit, or SOC 2 attestation has been completed yet, and there is no paid bug bounty program. Each release publishes reproducible build proofs, signed provenance, an SBOM, and offline verification artifacts so buyers can audit shipped artifacts directly.

## Source and licensing

The Warden core source is published at https://github.com/agent-labs-dev/wardensec under FSL-1.1-ALv2; Defend commercial source is licensed under LicenseRef-Warden-Commercial.

Defend in `ee/` and all other paths classified as Defend in `tools/open-core.json` are covered by `LICENSE-EE` (LicenseRef-Warden-Commercial).
The advisory client in the core uses Warden's vendor-hosted feed for signed advisory updates.

## Threat model in brief

Watch reads the configured AWS accounts and Kubernetes scope. ECS can opt into read-only access to same-account clusters on full scans. The installer uses a separate administrator session. Defend can act on an approved plan or within the limits of a signed standing order.

The [security model](docs/security-model.md#founding-and-defend-access) describes approval, passkey attribution and IAM checks.
See [signature verification](docs/security-model.md#post-quantum-cryptography) for the key inventory.

Root, release and index signatures require Ed25519 + ML-DSA (parameter 87) on the hybrid chain. WDL1 licences use Ed25519. The WDL2 envelope adds an ML-DSA (parameter 87) signature over the payload, classical signature and issuer key ID. Advisory feed heads and manifests require a separate quorum of feed keys (ECDSA P-256 in the shipped root). The verifier also supports Ed25519 and requires any ML-DSA (parameter 87) companions the root specifies. Webhook courier keys use ECDSA P-256 with SHA-256. The console load balancer supports hybrid post-quantum TLS.

Installed v0.1.1 runtimes and consoles verify WDL1 (Ed25519) and WDL2 (Ed25519 + ML-DSA (parameter 87)) licences offline. The early-access portal currently issues WDL1.

Treat account data as untrusted, limit each identity to its task, and verify the bytes leaving the installation.
Out of scope: findings Warden reports about an environment (that is the product working); missing detection content (open
an issue); the fictional values in `charts/wardensec/values.yaml`; vulnerabilities in AWS, Slack or a model provider;
and denial of service you cause in your own installation.

## Properties that must not break

Each is enforced by code in this repository. A change that weakens one is a security change and is reviewed as one.

| # | Property | Enforced in |
|---|---|---|
| 1 | No `secrets`, `exec`, `attach`, `portforward` or `pods/log` in Kubernetes; verbs stay `get`/`list`; no `aggregationRule` | `charts/wardensec/templates/rbac.yaml`, `admission-guard.yaml`; `tools/check-manifests.ts`; `src/admission/` |
| 2 | The Watch identity has no remediation authority | `infra/cloudformation/`, `infra/org/`; `tools/check-iam-size.ts` |
| 3 | No data-plane or secret-material reads, even if a managed policy starts granting them | `Wardensec-Deny-Secrets`, `Wardensec-Deny-DataPlane`, `data/content-bearing.txt` |
| 4 | The scanner's credentials are unusable off-estate | Deny G in `Wardensec-Deny-Secrets`; `ConfineToEstate` in the SCP |
| 5 | Content-bearing values are processed in memory and reduced to `{field, detector, hmac}`; never written, logged, posted or sent to a model | `src/fieldpolicy/` |
| 6 | Environment strings are tagged untrusted, escaped and length-capped before they can appear anywhere | `src/normalise/untrusted.ts`, `src/render/escape.ts` |
| 7 | Every outbound message is judged on its exact bytes; a violation aborts the post rather than trimming it | `src/render/neverPost.ts` |
| 8 | Only the sink holds a third-party credential, and it caps posts and model calls per run and per day | `src/sink/` |
| 9 | Default installs grant zero Bedrock invoke permissions. Approvers can sign per-lane Bedrock routes over a private endpoint. A model can only describe evidence. It cannot collect evidence, set severity, suppress findings, approve or act. A failed output check discards the entire response | `src/model/scanner-route.ts`, `src/gate/derived/agents.ts`, `src/llm/`, `src/calibrate/severity.ts` |
| 10 | Every finding cites evidence that can be looked up; invariants refuse unread scope reported clean and name-shaped severity | `src/rules/invariants.ts`, `src/collectors/receipt.ts` |
| 11 | Run records form an append-only hash chain. Each run checks the newest links and raises a CRITICAL finding for a break or an unreadable manifest. `warden verify --chain` checks the full run chain by reading state-bucket manifests from S3 with the analyst role. Bare `warden verify` checks stored releases offline | `src/state/chain.ts`, `src/state/verify.ts`, `src/cli/verify.ts` |
| 12 | The egress allowlist and `NO_PROXY` are derived from declared inputs, never hand-written | `src/install/gate-docs.ts`, `src/install/values.ts`; `tools/client-routes.test.ts` |
| 13 | What a cluster runs is the chart's render, held to the template subset and its content addresses | `charts/wardensec/`, `tools/check-manifests.ts` |
| 14 | Suppressions are signed records in the ledger, expire, and are held to their ceilings; never applied by name pattern at runtime | `src/authority/kernel/fold.ts`, `src/policy/effective.ts` |

If a change makes any of these merely conventional rather than enforced, that is the regression.

## Revocation

Follow the [revocation runbook](runbooks/SELF-revoke.md) for your hosting mode.

- **ECS Fargate** — Follow the account administrator recovery steps. Check that the Warden tasks have stopped
  and their schedule is disabled. Confirm both in ECS events and CloudTrail.
- **EKS** — Revoke AWS access first, stop delivery, then remove the ServiceAccount. Verify that the next
  scheduled run fails and the dead-man alarm fires after its configured window.
