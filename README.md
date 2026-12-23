<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme-hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/readme-hero-light.png">
    <img alt="Warden — In-account AWS security. Passkey-signed response." src="assets/readme-hero-light.png" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://wardensec.ai/docs/release-notes"><img src="https://img.shields.io/badge/release-v0.1.0-8cc8f5?style=flat-square&labelColor=0a0e14" alt="Release v0.1.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/core%20licence-FSL--1.1--ALv2-ece8df?style=flat-square&labelColor=0a0e14" alt="Core licence FSL-1.1-ALv2"></a>
  <a href="docs/development.md"><img src="https://img.shields.io/badge/node-22.21%2B-ece8df?style=flat-square&labelColor=0a0e14" alt="Node.js 22.21+"></a>
  <a href="docs/operations.md#defend-on-eks"><img src="https://img.shields.io/badge/hosting-AWS%20ECS%20%26%20EKS-8cc8f5?style=flat-square&labelColor=0a0e14" alt="AWS ECS and EKS"></a>
  <a href="https://github.com/agent-labs-dev/warden-trust"><img src="https://img.shields.io/badge/signed-Ed25519%20%2B%20ML--DSA%20%2887%29-c9a45c?style=flat-square&labelColor=0a0e14" alt="Post-quantum hybrid signed Ed25519 + ML-DSA (parameter 87)"></a>
</p>

<p align="center">
  <strong>Self-hosted AWS and Kubernetes security inside your own AWS account. No account telemetry to Warden. No per-seat or ingestion fees.</strong><br>
  Free read-only <strong>Watch</strong> ranks fixes using evidence from your AWS Regions. Optional <strong>Defend</strong> locks out stolen identities with narrow, reversible containment under a verified WebAuthn passkey signature. Approvers can use a hardware security key, a platform passkey or a password manager.
</p>

<p align="center">
  <a href="https://demo.wardensec.ai/defend/plans/01M2AGYYWRYNK4HB1551MR1JR4/?t=plan-ready"><strong>Recorded 8-step plan</strong></a> ·
  <a href="https://demo.wardensec.ai/c/cbfca6f4bf85cf02fadcf1b312285c6c4549db5df38ec857f24243e2f1dfee5a/">Recorded case</a> ·
  <a href="https://wardensec.ai/install">Install guide</a> ·
  <a href="https://wardensec.ai/docs/verify-install">Verify installer</a> ·
  <a href="https://wardensec.ai/docs/release-notes">Release notes</a> ·
  <a href="https://github.com/agent-labs-dev/warden-trust">Trust record</a>
</p>

<p align="center">
  <a href="#verified-numbers-and-proof">Benchmarks</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#watch-vs-defend">Watch vs Defend</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security-and-verification">Security &amp; verification</a> ·
  <a href="#repository-layout">Layout</a> ·
  <a href="#developing-and-operating">Developing</a> ·
  <a href="#reporting-a-vulnerability">Security contact</a> ·
  <a href="#licence">Licence</a>
</p>

---

## Verified numbers and proof

Every number below comes directly from shipped `v0.1.0` verification suites, recorded console replays, or completed AWS sandbox benchmarks.

| Proof surface | Measured result | Inspect or verify |
|---|---|---|
| **Rule & check engine** | **59 code rules + 13 live-event rules** with live forwarding from the Regions included in setup | [Rule catalog](docs/reference/CATALOG.md) · [Coverage map](docs/reference/COVERAGE.md) |
| **Offline detection self-play** | **95 / 95 attacks detected** across 55 techniques (**12 / 13** benign scenarios quiet) | Run `warden selfplay --verify` with an eligible stored release, or `npm test -- src/cli/selfplay-verify.test.ts` from source |
| **Vulnerability & threat intel** | **29 / 29 (100% precision & recall)** across 21 cases (KEV, malicious hashes, distro backports, lying tags) via **25 signed advisory shards** + **18,873 threat indicators** | Build-time results in `selfplay-score.json`. Run `npm test -- src/replay/vulns.bench.test.ts` to reproduce the [vulnerability benchmark](src/replay/vulns.bench.ts) |
| **Live AWS sandbox vs native AWS tools** | **9 / 10** attacks caught by Warden (both forward & reverse runs) vs **4 / 10** for the comparable native AWS services in the one-hour observation window | CloudTrail `StopLogging` **3x–5.6x faster** than GuardDuty (**239 s** vs 729–1,345 s); public S3 bucket **up to 2x faster** (**160 s** vs 321 s); backdoor IAM role in **46 s** (plan ready **58 s**) |
| **Standing-order swarm simulation** | **200 / 200 expected attacker targets contained** (210 total including race-condition keys), **0 missed**, **0 false-positive actions across 144 harmless operations** (72 matched and held for human review) | Release-gated `swarm-bench.json` shipped in every signed bundle |
| **Containment pipeline latency** | **31 s median (37 s p95)** detect-to-plan; **72 s p95 (excluding throttle wait)** sign-to-containment (up to 10 steps); **100%** containment on unrestricted runs | 168-run release benchmark `contain-bench.json` |
| **Local zero-deploy trial** | **Under a minute, zero AWS deployment** to local browser viewer; **0** AWS resources created; **0** leftover containers | Run `warden try` on Linux ([15 allowlisted ops](src/trial/operations.ts)) |
| **Recorded EKS console replay** | **96 findings → 7 ranked fixes** (closing **all 9 criticals**); **19 s** event to case, **80 s** to 8-step plan, **34 s** signed containment | Interactive zero-signup demo at [demo.wardensec.ai](https://demo.wardensec.ai) (sample accounts, human review excluded) |
| **AWS hosting cost (reference sizing in us-east-1)** | **$0** Watch licence (`~$213/mo` ECS or `~$201/mo` EKS reusing VPC endpoints; **~$7/day** sandbox pilot); shared EKS hub costs with additional usage billed by AWS | One EKS hub can watch multiple AWS accounts ([pricing](https://wardensec.ai/pricing#aws)) |

---

## Quick start

### 1. Explore a recorded intrusion right now (zero signup)

- **[Inspect the recorded 8-step Defend plan](https://demo.wardensec.ai/defend/plans/01M2AGYYWRYNK4HB1551MR1JR4/?t=plan-ready)** — 1 leaked key, 6 footholds unified into 1 case in 19 s, 8-step plan ready in 80 s, contained in 34 s after simulated passkey signing (sample accounts, human review excluded).
- **[Follow the recorded Watch case](https://demo.wardensec.ai/c/cbfca6f4bf85cf02fadcf1b312285c6c4549db5df38ec857f24243e2f1dfee5a/)** — 96 findings collapsed into 7 ranked fixes (closing all 9 criticals), cited AWS records, and explicit coverage receipts.

### 2. Inspect your endpoints locally in under a minute (`warden try`)

`warden try` checks load balancers, CloudFront, TLS, and post-quantum readiness locally and **deploys nothing into your AWS account**. It runs on Linux with standard Docker on PATH with a local Unix socket (select it with `DOCKER_HOST`), Node.js 22.21+ with OpenSSL 3.5+ (ML-DSA (parameter 87) support), and an AWS CLI v2 session. It uses [15 allowlisted AWS API operations](src/trial/operations.ts) (13 read-only load balancer and CloudFront reads, `sts:GetCallerIdentity`, and optional `sts:GetSessionToken` only if an IAM user needs MFA).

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
sh install.sh --root-sha256=05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83 --to=v0.1.0
```

The default wait is 72 hours from the later of release signing and publication. After verifying the hashes, add `--now` after `--to=v0.1.0` to install sooner.

If the installer prints `Add to PATH`, run that line in the same shell. Check the pinned root with `warden version --trust`.

```sh
# 3. Run the local trial on Linux. Choose one command.
warden try --to v0.1.0 --now   # during the 72-hour wait
warden try --to v0.1.0         # after the wait
```

**4. Replay the detection cases offline.** On a new machine, the launcher needs a stored stable release past the 72-hour wait. Installing the launcher alone leaves the release store empty. After the wait, fetch the bundle online in a new directory, then run the replay there without AWS credentials. Keep the working directory separate from your home directory and Warden's data directory, with no `.aws` inside it.

```sh
(
  work=$(mktemp -d) && cd "$work" &&
  warden bundle fetch --to v0.1.0 &&
  warden selfplay --verify
)
```

`warden selfplay --verify` accepts no `--now`. During the wait, use a [source checkout with dependencies installed](docs/development.md) to check both suites offline. The first tests 95 attacks and 13 benign scenarios. The second checks the 29 vulnerability results scored at build time.

```sh
npm test -- src/cli/selfplay-verify.test.ts src/replay/vulns.bench.test.ts
```

### 3. Deploy continuous Watch inside your AWS account (ECS/Fargate or EKS)

Deploy in a dedicated VPC on **ECS/Fargate** (default, single account, `~$213/mo` AWS direct) or inside an existing **EKS cluster** (Kubernetes 1.32–1.37, `~$201/mo` reusing VPC endpoints, supports AWS Organizations scope from a member account):

```sh
warden setup --hosting ecs --to v0.1.0   # default hosting (add --now during the first 72h wait)
warden setup --hosting eks --to v0.1.0   # existing EKS 1.32–1.37 cluster
```

Preview every stack and itemized AWS cost with `warden setup plan --hosting ecs --to v0.1.0` before approving deployment. Use `--hosting eks` for EKS and add `--now` during the 72-hour wait. See the [install guide](https://wardensec.ai/install) for EKS prerequisites (External Secrets Operator 0.17+ and AWS Load Balancer Controller).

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

Watch and Defend both run on **ECS/Fargate** and **EKS (Kubernetes 1.32–1.37)** in `v0.1.0`, with support on both platforms for alerts, Embers decoys (`warden embers create`), custom rule preview, approver-gated exports, BYO Bedrock investigation lanes, and rollback to an eligible release with `warden rollback --to <release>`. Watch starts with **no Warden account or licence file** (AWS hosting charges apply).

| Capability | `warden try` (Local CLI) | Watch Core (Continuous) | Defend (Signed Containment) |
|---|---|---|---|
| **Licence & cost** | **Free** (FSL-1.1-ALv2); $0 AWS deploy | **Free** — [FSL-1.1-ALv2](LICENSE) (permitted uses include internal use, competing uses are excluded, and each version gains an Apache-2.0 grant after two years); ~$201–$213/mo AWS direct, **$0 per seat / GB** | Commercial ([LICENSE-EE](LICENSE-EE)), **free during early access** (+$47.50/mo AWS) |
| **Account footprint** | Deploys nothing; wipes local snapshot on exit | Dedicated VPC on ECS/Fargate (1 account, opt-in same-account K8s reads) or `wardensec` namespace on EKS (supports AWS Organizations scope) | Adds isolated verifier enclave, confirmation key, and narrow-scope executor per account |
| **Scope & cadence** | 15 allowlisted ELB/CloudFront/STS ops; TLS & PQ readiness (under a minute, zero deploy) | Regional forwarding, 5-minute change ticks, daily full scan, live-event reader; **59 code + 13 live rules**; gap receipts | Passkey-signed reversible containment plans (31 s median detect-to-plan) + optional signed standing orders |
| **Permissions** | Caller's AWS CLI v2 session (read-only + optional MFA STS) | Strictly read-only (`Deny-Secrets`, `Deny-DataPlane`; K8s [`get`/`list` only](charts/wardensec/templates/rbac.yaml), zero Secrets/exec) | [`Wardensec-Defend-Act`](infra/cloudformation/wardensec-member-defend.yaml) **76-action boundary**; explicit Deny on EC2 terminate/stop, S3 delete, IAM create, EKS delete |
| **Signals, decoys & exports** | Local browser viewer | GuardDuty, CloudTrail, IAM, Config, EKS/ECS, **25 advisory shards**, **Embers decoys** (`warden embers create`), approver-gated OCSF (200401–200403), ASFF, CSV, JSONL, Security Hub, EventBridge, email, pager, staged Slack, signed webhooks | Dry-run before every write, time-boxed steps, independent verifier, 4-word confirmation on critical steps, undo records retained under `StateRetentionDays` |
| **Custody & AI boundary** | Local execution only | Fixed deterministic rules by default ($0 Bedrock spend); optional BYO Bedrock lanes (tested with Amazon Ergo 1.0 & open-weight models) behind $15/day cap are **advisory only** | **WebAuthn passkey** bound to the plan hash on an isolated origin (hardware attestation is optional); `min(2, K)` quorum; 24h veto window on widening solo root changes (1h standard); **no AI model can approve or act** |

<details>
<summary><strong>Inspect all offered Defend containment actions (16 on EKS, 12 on ECS/Fargate)</strong></summary>

Defend offers **16 containment actions** on EKS and **12** on ECS/Fargate.

- **Both ECS/Fargate and EKS (12 actions):** contain IAM role, contain IAM user, turn off access key, cut off role sessions, cut off user sessions, isolate EC2 instance, isolate ECS task, block public S3 bucket access, block address in WAF, unshare EBS snapshot, unshare AMI image, change load balancer listener TLS policy.
- **EKS hosting only (4 in-cluster actions):** isolate pod (UID-pinned quarantine label + deny-all NetworkPolicy), cordon node, suspend CronJob, suspend cluster access entry.

Inspect the exact 76-action IAM boundary in [`infra/cloudformation/wardensec-member-defend.yaml`](infra/cloudformation/wardensec-member-defend.yaml) and network/approval prerequisites in [`docs/operations.md#defend-on-eks`](docs/operations.md#defend-on-eks).

*Standing orders note:* All five managed templates act in the release-gated simulation with verified evidence (**200/200 expected attacker targets contained**, 210 total including race-condition keys, and **0 false-positive actions across 144 harmless operations** with 72 matched and held for human review). Live matches require verified creator history and coverage. Escalation, console-door and EventBridge-rule tampering, and matches in an account whose latest full scan missed a Region, go to human review.

</details>

---

## Architecture

<p align="center">
  <img src="assets/architecture-boundary.png" alt="Warden v0.1.0 zero-trust AWS architecture: regional Watch sensors, append-only Object-Locked authority ledger, two-approver WebAuthn passkey signer, narrow-scope Defend containment, and post-quantum hybrid supply-chain verification." width="100%">
</p>

1. **Watch collects evidence with a read-only identity.** Fixed rules evaluate changes every 5 minutes alongside a daily full scan and continuous live-event reader across the configured Regions. Every finding cites its evidence, Embers decoys catch credential theft on first touch, and anything Warden could not read is reported as a coverage gap — never clean.
2. **The sealed authority ledger records every signed decision.** Only `wardensec-authority-notary` can append records admitted by the pure, zero-I/O kernel (`src/authority/kernel/`). The ledger sits inside your account under a **10-year S3 Object Lock (COMPLIANCE mode)** with two-approver quorum, a 24-hour veto window on widening solo root changes (standard solo root changes wait 1 hour), and a 7-day solo lockout if approvers drop from two to one; every reader folds the ledger independently.
3. **Passkey-gated Defend executes narrow, reversible steps.** An isolated static signer renders each record in plain words for WebAuthn signing. The independent verifier validates the signed plan hash before executing dry-run, time-boxed steps within a 76-action IAM boundary (explicitly denying destruction) and writes the outcomes and undo records to the Object-Locked state bucket. Its `StateRetentionDays` setting governs that evidence independently of the authority ledger’s ten-year lock.

Read [`docs/architecture.md`](docs/architecture.md) for the complete data flow, local read contract, and component map.

---

## Security and verification

Scan evidence and the signed approval ledger stay inside your AWS account. Warden sends zero account telemetry or CloudTrail logs to a Warden service; alerts and approver-gated OCSF/ASFF/CSV/JSONL exports go only to destinations your approvers sign.

| Trust layer | Mechanism in `v0.1.0` | Where to inspect |
|---|---|---|
| **Release & root signatures** | **2-of-2 Ed25519 + 2-of-2 ML-DSA (parameter 87) (FIPS 204 Level 5)** from AWS KMS keys (separate AWS account co-signs the advisory feed); 72-hour default cool-down wait | [`agent-labs-dev/warden-trust`](https://github.com/agent-labs-dev/warden-trust) |
| **Build provenance & SBOM** | Reproducible two-builder `provenance.intoto.json` and SPDX 2.3 `sbom.spdx.json` named by digest in `release.txt` | [`wardensec.ai/docs/verify-install`](https://wardensec.ai/docs/verify-install) |
| **Offline verification** | Verify bundles (`warden verify <bundle>`), check roots (`warden version --trust`), and replay 95 attacks and 13 benign scenarios offline (`warden selfplay --verify` with an eligible stored release). The separate build benchmark checks 29 vulnerability results | [`docs/security-model.md`](docs/security-model.md#post-quantum-cryptography) |
| **Offline licence verification** | Zero-network kernel verifier supports WDL1 (Ed25519) and WDL2 (hybrid Ed25519 + ML-DSA (parameter 87)); early-access portal issues WDL1 | [`docs/security-model.md`](docs/security-model.md) |
| **Console transport TLS** | Hybrid post-quantum ALB listener policy (`ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`) | [`docs/security-model.md`](docs/security-model.md#post-quantum-cryptography) |
| **Kubernetes RBAC boundary** | Scanner verbs limited to `get`/`list`; zero `secrets`, `exec`, `attach`, `portforward`, or `pods/log` | [`charts/wardensec/templates/rbac.yaml`](charts/wardensec/templates/rbac.yaml) |

Pinned `v0.1.0` verification hashes (cross-check against [`hybrid/ROOTS.txt`](https://github.com/agent-labs-dev/warden-trust/blob/main/hybrid/ROOTS.txt) in `agent-labs-dev/warden-trust`):

- **Hybrid Root 1 SHA-256:** `05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83`
- **Installer (`install.sh`) SHA-256:** `87a305bb68cba6e2ff984e4a2e9722df8b399f49294a0451223986cc671e60ac`

### Deployment and monitoring scope

- **Regions & hosting:** Live installs are tested in `us-east-1`. ECS/Fargate watches one account in a single AZ (with opt-in read-only same-account K8s checks on full scans). AWS Organizations scope, optional EKS audit logs, admission control, and the 4 in-cluster Defend actions run on EKS in a member account ([`infra/cloudformation/wardensec-org.yaml`](infra/cloudformation/wardensec-org.yaml)).
- **Control-plane focus:** Warden monitors AWS APIs, delivered logs/events, and Kubernetes API objects — not host OS processes or files inside containers.

See [`docs/security-model.md`](docs/security-model.md) and [`wardensec.ai/docs/supported-scope`](https://wardensec.ai/docs/supported-scope) for the full trust model and scope matrix.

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

See [development](docs/development.md) for local builds, fixtures, and replay, and [operations](docs/operations.md) with the [runbooks](runbooks/README.md) to look up a check or alarm. Outside contributions are closed; [CONTRIBUTING.md](CONTRIBUTING.md) explains how to report a problem.

## Reporting a vulnerability

Report privately to [security@wardensec.ai](mailto:security@wardensec.ai). Follow [SECURITY.md](SECURITY.md) and leave live account data, credentials, and account identifiers out of the report.

For product, licensing, or installation help, email [support@wardensec.ai](mailto:support@wardensec.ai).

## Licence

The [Warden source repository](https://github.com/agent-labs-dev/wardensec) is source-available.
The core is under FSL-1.1-ALv2 in [LICENSE](LICENSE), with an additional Apache-2.0 grant for each core version two years after it is first made available (Defend excluded).
Defend is commercial under LicenseRef-Warden-Commercial in [LICENSE-EE](LICENSE-EE); start at [ee/README.md](ee/README.md) and the list of commercial paths and core exceptions in [ee/PATHS.txt](ee/PATHS.txt). Production use of Defend requires a valid Defend licence.
Third-party material keeps its own notices; see [NOTICE](NOTICE).
