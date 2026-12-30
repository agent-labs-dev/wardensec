<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme-hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/readme-hero-light.png">
    <img alt="Warden. AWS security that runs in your account. A person signs before it acts. Watch is free; evidence and approvals stay in your AWS account." src="assets/readme-hero-light.png" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://wardensec.ai/docs/release-notes"><img src="https://img.shields.io/badge/release-v0.1.1-8cc8f5?style=flat-square&labelColor=0a0e14" alt="Release v0.1.1"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/core%20licence-FSL--1.1--ALv2-ece8df?style=flat-square&labelColor=0a0e14" alt="Core licence FSL-1.1-ALv2"></a>
  <a href="docs/development.md"><img src="https://img.shields.io/badge/node-22.21%2B-ece8df?style=flat-square&labelColor=0a0e14" alt="Node.js 22.21+"></a>
  <a href="docs/operations.md#defend-on-eks"><img src="https://img.shields.io/badge/hosting-AWS%20ECS%20%26%20EKS-8cc8f5?style=flat-square&labelColor=0a0e14" alt="AWS ECS and EKS"></a>
  <a href="https://github.com/agent-labs-dev/warden-trust"><img src="https://img.shields.io/badge/signed-Ed25519%20%2B%20ML--DSA--87-c9a45c?style=flat-square&labelColor=0a0e14" alt="Post-quantum hybrid signed Ed25519 + ML-DSA-87"></a>
</p>

Warden is self-hosted AWS and Kubernetes security that runs inside your own AWS account, on ECS/Fargate or EKS.
Read-only Watch collects evidence in the regions you configure and ranks the fixes that matter; optional Defend
contains stolen identities with small, reversible steps, and only under a plan or standing order a person signed
with a passkey.
Evidence and approvals stay in your account: Warden sends no account telemetry to a Warden service, and no model
can approve or act.

<p align="center">
  <a href="https://demo.wardensec.ai/defend/plans/01M2AGYYWRYNK4HB1551MR1JR4/?t=plan-ready"><strong>Recorded 8-step plan</strong></a> ·
  <a href="https://demo.wardensec.ai/c/cbfca6f4bf85cf02fadcf1b312285c6c4549db5df38ec857f24243e2f1dfee5a/">Recorded case</a> ·
  <a href="https://wardensec.ai/install">Install guide</a> ·
  <a href="https://wardensec.ai/docs/verify-install">Verify installer</a> ·
  <a href="https://wardensec.ai/docs/release-notes">Release notes</a> ·
  <a href="https://github.com/agent-labs-dev/warden-trust">Trust record</a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#watch-vs-defend">Watch vs Defend</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#proof-you-can-check">Proof</a> ·
  <a href="#security-and-verification">Security &amp; verification</a> ·
  <a href="#how-this-repo-is-published">Publication</a> ·
  <a href="#repository-layout">Layout</a> ·
  <a href="#developing-and-operating">Developing</a> ·
  <a href="#reporting-a-vulnerability">Security contact</a> ·
  <a href="#licence">Licence</a>
</p>

---

## Quick start

Each release waits 72 hours from the later of release signing and publication.
**Install now:** after verifying the hashes below, add `--now` after `--to=v0.1.1` to install sooner (you skip the safety wait).
**Wait:** run the commands as printed once the wait has passed. Every command below shows both forms where the choice applies.

| Path | Runs on | Deploys |
|---|---|---|
| Recorded demo (step 1) | Any browser | Nothing |
| `warden try` (step 2) | Linux with Docker | Nothing |
| Launcher and `warden setup` (steps 2-4) | macOS, Linux, or WSL | Watch, when you approve it in step 4 |

### 1. Explore a recorded intrusion right now (zero signup)

- **[Inspect the recorded 8-step Defend plan](https://demo.wardensec.ai/defend/plans/01M2AGYYWRYNK4HB1551MR1JR4/?t=plan-ready)**: 1 leaked key, 6 footholds unified into 1 case, 8-step plan ready in 80 s, contained in 34 s after passkey signing (recorded replay on a fixed clock with a simulated passkey schedule, human review excluded; not a live measurement of an install).
- **[Follow the recorded Watch case](https://demo.wardensec.ai/c/cbfca6f4bf85cf02fadcf1b312285c6c4549db5df38ec857f24243e2f1dfee5a/)**: 96 findings, ranked into 7 fixes that close 28 of them, including all 9 criticals, with cited AWS records and explicit coverage receipts.

### 2. Check your load balancers and CloudFront locally (`warden try`)

`warden try` runs on your Linux machine and reads the TLS and post-quantum settings of load balancers in the Region you select. Where AWS offers CloudFront, it also reads the distributions of the whole AWS account. It does not scan the Linux machine, and it deploys nothing into your AWS account.

Requirements (Linux only for this step):

- Linux with standard Docker on PATH with a local Unix socket (select it with `DOCKER_HOST`).
- Node.js 22.21+ with OpenSSL 3.5+ (ML-DSA-87 support), and an AWS CLI v2 session.
- It runs on Linux with standard Docker and uses [15 allowlisted AWS API operations](src/trial/operations.ts): 13 read-only load balancer and CloudFront reads, `sts:GetCallerIdentity`, and optional `sts:GetSessionToken` only if an IAM user needs MFA.

See the [local trial guide](https://wardensec.ai/docs/install#try-warden-locally) for AWS session and Docker setup.

Verify `install.sh` against the public trust record before running it ([verification guide](https://wardensec.ai/docs/verify-install)):

```sh
# 1. Verify install.sh against agent-labs-dev/warden-trust and the hybrid index
curl -fsSLo install.sh https://wardensec.ai/install.sh &&
curl -fsSLo ROOTS.txt https://raw.githubusercontent.com/agent-labs-dev/warden-trust/main/hybrid/ROOTS.txt &&
curl -fsSLo index.txt https://wardensec.ai/releases/v1/index.txt &&
expected=87a305bb68cba6e2ff984e4a2e9722df8b399f49294a0451223986cc671e60ac &&
grep -Fx "installer sha256 $expected" ROOTS.txt &&
grep -Fx "installer $expected" index.txt &&
echo "$expected *install.sh" | (if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c -; else sha256sum -c -; fi)
```

Install the verified launcher pinned to Hybrid Root 1:

```sh
# 2. Install the verified launcher
sh install.sh --root-sha256=05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83 --to=v0.1.1
```

If the installer prints `Add to PATH`, run that line in the same shell. Check the pinned root with `warden version --trust`.

```sh
# 3. Run the local trial on Linux. Choose one command.
warden try --to v0.1.1 --now   # during the 72-hour wait
warden try --to v0.1.1         # after the wait
```

On macOS or WSL the launcher also installs from the `wardensec` npm package; `warden try` itself needs Linux, so use the recorded demo (step 1) or a Linux machine for the local trial.

### 3. Replay the detection cases offline

On a new machine, the launcher needs a stored stable release past the 72-hour wait; installing the launcher alone leaves the release store empty. After the wait, fetch the bundle online in a new directory, then run the replay there without AWS credentials. Keep the working directory separate from your home directory and Warden's data directory, with no `.aws` inside it.

```sh
(
  work=$(mktemp -d) && cd "$work" &&
  warden --root-sha256=05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83 bundle fetch --to v0.1.1 &&
  warden selfplay --verify
)
```

`warden selfplay --verify` accepts no `--now`. During the wait, use a [source checkout with dependencies installed](docs/development.md) to check both suites offline. The first tests 95 attacks and 13 benign scenarios. The second checks the 29 vulnerability results scored at build time.

```sh
npx vitest run src/cli/selfplay-verify.test.ts src/replay/vulns.bench.test.ts
```

### 4. Deploy continuous Watch inside your AWS account (ECS/Fargate or EKS)

Deploy in a dedicated VPC on **ECS/Fargate** (default, single account, ~$216/mo AWS direct) or inside an existing **EKS cluster** (Kubernetes 1.32–1.37, ~$201/mo reusing VPC endpoints, supports AWS Organizations scope from a member account):

```sh
warden setup --hosting ecs --to v0.1.1   # default hosting (add --now during the first 72h wait)
warden setup --hosting eks --to v0.1.1   # existing EKS 1.32–1.37 cluster
```

Preview every stack and itemized AWS cost with `warden setup plan --hosting ecs --to v0.1.1` before approving deployment. Use `--hosting eks` for EKS and add `--now` during the 72-hour wait. See the [install guide](https://wardensec.ai/install) for EKS prerequisites (External Secrets Operator 0.17+ and AWS Load Balancer Controller).

### Clean, auditable uninstall

Review the removal plan, sign on the console's Uninstall page, then run removal and verify what AWS retains.

```sh
warden footprint --uninstall-plan
warden uninstall --wait
warden footprint --after-uninstall
```

The final readback records the retained state and authority buckets, console access logs, and other resources owned by your account. See [removal and retention](docs/operations.md#uninstall).

---

## Watch vs Defend

Watch and Defend both run on **ECS/Fargate** and **EKS (Kubernetes 1.32–1.37)** in `v0.1.1`. Watch starts with no Warden account or licence file (AWS hosting charges apply). The local `warden try` in step 2 is a one-off, zero-deploy subset of Watch.

|  | Watch (continuous) | Defend (optional) |
|---|---|---|
| **Licence & cost** | Free under [FSL-1.1-ALv2](LICENSE); ~$201–$216/mo AWS direct, $0 per seat or per GB | Commercial ([LICENSE-EE](LICENSE-EE)); production use needs a Defend licence (+$48.50/mo AWS) |
| **Permissions** | Strictly read-only (`Deny-Secrets`, `Deny-DataPlane`; Kubernetes [`get`/`list` only](charts/wardensec/templates/rbac.yaml), zero Secrets/exec) | 76-action IAM boundary on the Defend role; explicit Deny on EC2 terminate/stop, S3 delete, IAM create, EKS delete |
| **Cadence & actions** | Checks every 5 minutes plus a daily full scan and a live-event reader; 59 code rules + 13 live-event rules; unread scope is reported as a gap, never as clean | Passkey-signed, reversible containment plans (16 actions on EKS, 12 on ECS/Fargate), re-checks each target live before acting, with undo records; optional pre-signed narrow standing orders |
| **Custody & AI** | Fixed deterministic rules by default ($0 Bedrock spend); optional Bedrock investigation routes are advisory only, with a default limit of $15 a day, or $45 a day during an active attack; a model with no known price is held by your signed token limits instead | A WebAuthn passkey signature bound to the exact hash of the plan or standing order on an isolated signing page (any passkey; two approvers when two exist); no AI model can approve or act |

Both hosting modes support alerts, decoys (Embers, `warden embers create`), approver-gated OCSF/ASFF/CSV/JSONL exports, and rollback with `warden rollback --to` followed by the release name. Inspect the exact 76-action boundary in [`infra/cloudformation/wardensec-member-defend.yaml`](infra/cloudformation/wardensec-member-defend.yaml) and Defend prerequisites in [`docs/operations.md#defend-on-eks`](docs/operations.md#defend-on-eks). A standing order a person signed in advance can let Defend act on matched, verified evidence; anything wider goes to human review.

---

## Architecture

<p align="center">
  <img src="assets/architecture-boundary.png" alt="Four parts inside your AWS account, in order: read-only Watch collects evidence and proposes a plan; a person signs each plan or standing order with a passkey; the approval ledger records the signed record; Defend then runs only what was signed, as small reversible steps. Evidence stays in your account." width="100%">
</p>

1. **Watch collects evidence with a read-only identity and proposes a plan.** Fixed rules evaluate changes every 5 minutes alongside a daily full scan and a continuous live-event reader across the configured regions. Every finding cites its evidence, and anything Warden could not read is reported as a coverage gap, never as clean.
2. **A person signs each plan or standing order with a passkey.** An isolated signer renders each one in plain words for WebAuthn signing, bound to its exact hash.
3. **The sealed approval ledger records the signed record, and Defend runs only what was signed.** Only `wardensec-authority-notary` can append to the ledger, under a 10-year S3 Object Lock (COMPLIANCE mode) inside your account; every reader checks the hash chain independently. The independent verifier checks each step against the signed plan or standing order, re-checks each target live before acting, then runs time-boxed, reversible steps within the 76-action boundary and records outcomes and undo records.

Read [`docs/architecture.md`](docs/architecture.md) for the complete data flow and component map. The images on this page are rendered from HTML sources in [`assets/src/`](assets/src/) (`node assets/src/render.mjs`).

---

## Proof you can check

Headline numbers only; the full table with method notes is in [docs/benchmarks.md](docs/benchmarks.md).

**Reproduce from this repo:**

- 95 / 95 attacks detected in offline self-play (scores pinned in `tools/selfplay-score.json`): `npx vitest run src/cli/selfplay-verify.test.ts`.
- 29 / 29 vulnerability checks across 21 cases at 100% precision and recall: `npx vitest run src/replay/vulns.bench.test.ts`.

**Inspect in the signed bundle or the recording (shipped-artifact numbers):**

- Standing-order simulation: 200 / 200 expected attacker targets contained, 0 false-positive actions (`swarm-bench.json` at the bundle root; fetch with `warden --root-sha256=05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83 bundle fetch --to v0.1.1`, adding `--now` during the 72-hour wait).
- Containment pipeline simulation: 31 s median from the event reaching Warden to a plan, on a virtual clock (`contain-bench.json`, same bundle). AWS delivery comes first, at a simulated 111 s median.
- Recorded demo case: 96 findings, ranked into 7 fixes that close 28 of them, including all 9 criticals.

---

## Security and verification

Scan evidence and the signed approval ledger stay inside your AWS account. Warden sends zero account telemetry or CloudTrail logs to a Warden service; alerts and approver-gated exports go only to destinations your approvers sign.

| Trust layer | Mechanism in `v0.1.1` | Where to inspect |
|---|---|---|
| Release & root signatures | 2-of-2 Ed25519 + ML-DSA-87 (FIPS 204 Level 5) from AWS KMS keys; 72-hour default wait | [`agent-labs-dev/warden-trust`](https://github.com/agent-labs-dev/warden-trust) |
| Build provenance & SBOM | Reproducible two-builder `provenance.intoto.json` and SPDX 2.3 `sbom.spdx.json`, named by digest in `release.txt` | [`wardensec.ai/docs/verify-install`](https://wardensec.ai/docs/verify-install) |
| Offline verification | `warden verify` for bundles, `warden version --trust` for roots, `warden selfplay --verify` with an eligible stored release | [`docs/security-model.md`](docs/security-model.md#post-quantum-cryptography) |
| Offline licence verification | Zero-network verifier for licence file formats WDL1 (Ed25519) and WDL2 (hybrid Ed25519 + ML-DSA-87) | [`docs/security-model.md`](docs/security-model.md) |
| Kubernetes RBAC boundary | Scanner verbs limited to `get`/`list`; zero `secrets`, `exec`, `attach`, `portforward`, or `pods/log` | [`charts/wardensec/templates/rbac.yaml`](charts/wardensec/templates/rbac.yaml) |

Pinned `v0.1.1` verification hashes (cross-check against [`hybrid/ROOTS.txt`](https://github.com/agent-labs-dev/warden-trust/blob/main/hybrid/ROOTS.txt) in `agent-labs-dev/warden-trust`):

- **Hybrid Root 1 SHA-256:** `05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83`
- **Installer (`install.sh`) SHA-256:** `87a305bb68cba6e2ff984e4a2e9722df8b399f49294a0451223986cc671e60ac`

Live installs are tested in `us-east-1`. ECS/Fargate watches one account. EKS adds optional audit logs, admission control and the 4 EKS and Kubernetes Defend actions. AWS Organizations scope also needs EKS, installed in a member account. Warden monitors AWS APIs, delivered logs and events, and Kubernetes API objects, not host OS processes or files inside containers. See [`docs/security-model.md`](docs/security-model.md) and [`wardensec.ai/docs/supported-scope`](https://wardensec.ai/docs/supported-scope).

---

## How this repo is published

Development happens in a private repository. This public repo receives one signed source snapshot per release. History is one commit per release by design, not a mirrored development history. Each snapshot is one signed commit under a signed tag; check them with `git verify-tag` or GitHub's Verified badge. The [trust record](https://github.com/agent-labs-dev/warden-trust) and the pinned `v0.1.1` hashes above cover the release root and the installer, not this source tree. Released images are built from the private commit named in the signed provenance. Because the public repo is a signed export, outside pull requests are not accepted; [CONTRIBUTING.md](CONTRIBUTING.md) gives the one clear path for bugs and detection gaps.

---

## Repository layout

The full directory index, with tests and website pages, is in [docs/INDEX.md](docs/INDEX.md).

<!-- layout:begin (generated by tools/gen-index.ts; do not edit) -->
| Area | What it does |
|---|---|
| `launcher/` and `src/cli/` | The `warden` command and its installer |
| `src/run/`, `src/collectors/`, `src/rules/` | The scanner: collects evidence and runs the fixed rules |
| `src/console/` and `src/signer/` | The console pages and the passkey signing page |
| `src/authority/`, `src/verifier/`, `src/defend/` | Approval logic: the ledger kernel and Defend's verifier |
| `infra/`, `charts/`, `runbooks/` | Deployment templates and operating runbooks |
<!-- layout:end -->

Reference catalogs: [Rule catalog](docs/reference/CATALOG.md) · [Coverage map](docs/reference/COVERAGE.md) · [Decoys](docs/DECOYS.md) · [Revocation runbook](runbooks/SELF-revoke.md)

---

## Developing and operating

See [development](docs/development.md) for local builds, fixtures, and replay, [operations](docs/operations.md) with the [runbooks](runbooks/README.md) to look up a check or alarm, and [benchmarks](docs/benchmarks.md) for the proof artifacts. Two operator references: [publishing a signed test result](docs/PUBLICATION.md) and [setup change-row fixture provenance](docs/SETUPROWS.md) (only needed when changing setup captures). Outside contributions are closed; [CONTRIBUTING.md](CONTRIBUTING.md) explains how to report a problem.

## Reporting a vulnerability

Report privately through GitHub Private Vulnerability Reporting (**Security -> Report a vulnerability**) on the public repository, or by email to [security@wardensec.ai](mailto:security@wardensec.ai) as a fallback. Follow [SECURITY.md](SECURITY.md) and leave live account data, credentials, and account identifiers out of the report.

For product, licensing, or installation help, email [support@wardensec.ai](mailto:support@wardensec.ai).

## Licence

The [Warden source repository](https://github.com/agent-labs-dev/wardensec) is source-available.

| Part | Licence | Production use |
|---|---|---|
| Watch core | FSL-1.1-ALv2 in [LICENSE](LICENSE) | Internal production use permitted; each core version gains an Apache-2.0 grant two years after it is first made available |
| Defend | LicenseRef-Warden-Commercial in [LICENSE-EE](LICENSE-EE) | Production use requires a valid Defend licence; evaluation is allowed under the commercial terms |

The source of truth for which paths are Defend is [ee/PATHS.txt](ee/PATHS.txt); start at [ee/README.md](ee/README.md). GitHub shows the licence as "Other" because FSL-1.1-ALv2 is not in GitHub's licence list and Defend carries a second licence. Third-party material keeps its own notices; see [NOTICE](NOTICE).
