# Security model

Fixed rules decide every finding and case. Default installs grant zero Bedrock invoke permissions. In **Settings → Agents**, approvers can sign a Bedrock route for each investigation lane. Each signed route uses a revision-specific role and a private endpoint and runs one billed synthetic probe. Model output is advisory only.

This document covers trust boundaries, signed decisions and permissions. See the [architecture](architecture.md)
for the components and the [operator guide](https://wardensec.ai/docs/security-model) for the deployment model.
Report vulnerabilities privately using [SECURITY.md](../SECURITY.md).

## Principles

- **No AI output can cause an action, change policy, suppress a finding or mark anything safe.** A model suggests; a
   person signs. Model text is rendered as data, and what a model returns is checked against closed vocabularies
   before anything reads it.
- **Authority is a passkey signature by a person, bound to the exact decision.** Any passkey by default (synced,
   device-bound or attested); the key class is recorded with the signature. A stricter floor is an opt-in, signed
   choice, never a prerequisite.
- **Watch has read-only access to monitored resources.** The scanner reads and folds the ledger. Only the ledger writer appends records.
- **Actions are small, reversible, time-boxed and recorded.**
- **Silencing the product raises an alarm.** A stopped tick, a missing heartbeat, a read that returned nothing and a
   removed channel are each a finding or a page, never a quiet state.
- **Proof or silence.** A claim that cannot be backed by a recorded fact is not made; an unread part of the environment is
   reported as unread, never as clean.
- **Watch requires no licence file.** Warden verifies signed releases and advisory updates. Notifications go to the destinations you configure.
- **Every stage is observable through closed, declared signals.** Attacker-controlled text is never a metric label, a
   log format or a query (`src/obs/`, `src/quarantine/`).
- **EKS prerequisites.** For EKS hosting, use a supported Kubernetes version at or above 1.32, plus two free
   controllers in the EKS cluster that the chart relies on and does not install: External Secrets Operator 0.17 or later
   (it serves `external-secrets.io/v1`, and its reader needs the cluster's IAM OIDC provider) and the AWS Load Balancer
   Controller (it serves `TargetGroupBinding`). Setup reads the cluster for both before any stack exists and refuses by
   name without them (`src/install/kube/prerequisites.ts`), and after an apply that creates their objects or changes an
   ExternalSecret's or the TargetGroupBinding's spec, the install service reads that both act on Warden's own objects,
   refusing by cause when one does not (`src/install/kube/controllers.ts`); an apply that leaves them as they were
   measures nothing and says so. The External Secrets controller stays a prerequisite rather than the install service
   writing Warden's Secrets: through it, secret values move from Secrets Manager by a reader role that can read only
   Warden's secrets, and the install service, the most privileged path in the install, never holds a secret value.
   Stricter assurance is opt-in signed policy.

## Trust boundaries

| Boundary | Inside | Outside | Held by |
|---|---|---|---|
| The environment | The scanner's read-only reads | Every write to AWS or Kubernetes | The reader role, a permissions boundary, an SCP and an RCP (`infra/cloudformation/`, `infra/org/`) |
| The ledger | The ledger writer and the kernel | The console, the scanner, the agents | Bucket policy, Object Lock COMPLIANCE, one writer role |
| The model | Handles, ids, time buckets, enum-like tokens | Names, ARNs, free text, credentials | `src/redact/`, `src/quarantine/`, the allowlist; the output gate in `src/render/` |
| The signing origin | A static page that renders the body from the body alone | Script from the console, the chart or the hub cluster | The signer function, its response headers, a role with no permission beyond its log group and one heartbeat object |
| The apply path | The exact stack or member instances, release template, complete parameters and code digests in an approved plan | Changes to that plan supplied by the caller | The administrator-owned applier, protected release store, approver ledger and scoped Deploy role |
| Defend's executor | Steps the verifier judges against a signed plan | Anything the plan does not name | `src/verifier/`, a separate role per step family, the session cutoff writer in each member account |

One code approves the guided setup plan. Setup creates the install service and applier roles and the versioned release store before the hub. Your AWS session starts setup. CloudTrail records the caller, including the role used for delegated calls. The operator's session verifies the release and writes its artifacts by digest. The applier independently verifies the release, active approval and exact deployment plan before it opens a change set with the Deploy role.

When setup resumes after creating the applier, the administrator's session needs `lambda:GetFunctionConcurrency` on `arn:<partition>:lambda:<region>:<account>:function:wardensec-applier` and `arn:<partition>:lambda:<region>:<account>:function:wardensec-applier-fuse`. Setup verifies both functions' reserved execution counts against the approved reservation and accounts for that change in the preflight totals.

| Permission | Scope and purpose |
| --- | --- |
| `elasticloadbalancing:DescribeLoadBalancers` | AWS requires `Resource: "*"` for this installer read. To verify an address, setup requests the exact load balancer ARN from the console endpoint stack and compares both its DNS name and its canonical hosted zone ID with the Route 53 alias. |
| `route53:GetChange` | The administrator reads the change ID returned when setup updates the zone’s NS lifetime or removal deletes certificate validation records. With a change ID, both wait for Route 53 to report `INSYNC` before readback. If the reply is lost, setup accepts an exact readback of the approved NS record. For a journaled certificate deletion without an ID, removal waits for the bounded propagation interval only when the approved records are already gone, then rereads the zone and records that the change status is unreadable. If the records still stand, removal resubmits the journaled DELETE. |

The installer independently verifies the configuration bytes for ECS workload start by reading exact object versions under its installation's release-bucket prefix `gate/runtime/`. The runtime document write belongs to the install service.


The install service reads stack evidence and submits requests. After founding, only the applier can use Deploy to create or change a stack. The retirement role may delete Warden's own stacks, change their termination protection and pass Deploy for that signed removal. Before founding, the administrator's approved setup session applies the initial stacks within the approval window.

The install service checks its active code against the signed release before it reports delivery or runtime health. Its role uses `s3:GetObjectVersion` on the exact `code/<Gate ZIP SHA-256>` key in this install's protected deployment bucket and verifies the returned bytes.

Signed console closure stops every route on the console hostname before sign-in or forwarding. The signing hostname retains its own sign-in session, origin checks and rate limits, and default policy admits ordinary passkeys. An approver can sign a reopening plan there and submit the downloaded record through the CLI. Closing the signing hostname too requires an administrator override on the HTTPS listener.

The release signature covers the input archive. The approved administrator session hashes and records the AWS Signer output. The applier verifies the job directly with AWS Signer, checks the versioned input and original output against the recorded digest, and checks the protected copy at its exact version. Lambda enforces the signing profile.

After the founding record lands, the setup session's bootstrap credentials stay valid until the approved window ends, and Warden's setup stops using them at founding.

The applier checks release order and age independently of Gate. Its publication hold starts at the later of the signed index date and the AWS time recorded for the protected object version. It rechecks current approval and release eligibility immediately before sending a deployment to AWS. A change that could remove a Pager subscription requires a complete read of the installation’s Pager topic and a confirmed route that survives the change. A failed or incomplete read holds the change. If a signed address never reached the stack, the console can review it again from an encrypted copy bound to the signed fingerprint. The applier checks the ledger writer’s private opening and the complete deployment independently.

During approved upgrade stocking, setup prunes retired template and archive versions when it can verify the live stack references. Setup preserves historical signature and parameter proofs, the current and incoming release artifacts, and the archive used by the installed applier. A pending release change, an admitted member StackSet or incomplete discovery keeps previous artifacts until the references can be verified.

If every approver passkey is lost, ask the account administrator to remove Warden and reinstall it.
Earlier signed records stay locked for ten years from each write. Run `warden footprint --after-uninstall` to check what stays.

For a session cutoff, the account's writer can only attach or detach the exact account-local Warden deny policy.
The policy denies every action and resource authorized by IAM, including requests made with sessions issued before
attachment. Once IAM propagates the policy, resource grants to the same principal cannot override the deny, and
the principal cannot detach the policy or assume another role. Sessions already using a different role, including a
service-linked role, keep that role's permissions. Release detaches the policy. In accounts without the organization
hold policy, a separate identity with detach permission can also release it. The signer binds the principal and
policy ARN, and Defend checks the result against IAM and CloudTrail.

## Keys and the deploy role's boundary

Each customer-managed key Warden creates names your account as its administrator. That account statement admits any
IAM principal in the account whose own IAM policy grants the key action, as AWS's default key policy does, so your IAM
decides which of your people can administer or use a key. The other statements are the only use a key policy grants
by name, each through one service or to one role:

| Key | Account administration | Use the key policy grants by name |
|---|---|---|
| Secrets (`alias/wardensec-secrets-<install>`) | Every key action | Decrypt through Secrets Manager for the cluster's secrets reader (`wardensec-secrets-reader`, or `Wardensec-Ecs-Exec-Scanner` and `Wardensec-Ecs-Exec-Worker` on ECS). Only scanner execution can inject staged push values on ECS. Data keys through Secrets Manager for the install service (`Wardensec-Gate`) |
| Ledger (`alias/wardensec-ledger-<install>`) | Every key action | CloudWatch Logs, for this install's ledger log group only |
| Operational logs | Every key action | CloudWatch Logs, for `/wardensec/gate` and `/wardensec/dns-queries` only |
| SBOM export (disabled until approvers turn the export on) | Every key action | Inspector, for exports from the configured account; decrypt through S3 for `Wardensec-Hub-ReadOnly` under the advisories bucket's `sbom/` prefix |
| Defend confirmation (with Defend only) | Every key action except computing or verifying a MAC; no Warden role may administer it | Only `Wardensec-Defend-Verifier` computes a MAC; nobody verifies one |

`Wardensec-Boundary-Deploy` allows every action on every resource and then denies named protections: Warden roles
without a Warden boundary, writes to the deploy role itself and the base's roles and policies, the administrator's
network, the install tag's removal, the applier, and the state and ledger buckets. It is a ceiling with those holes
cut, not a list of what the role may do. The role holds no policy at rest; a deploy window attaches the generated
`Wardensec-Deploy-<n>` policies (`Wardensec-Deploy-Ecs-<n>` on ECS), and the role can do only what those policies
grant and the boundary does not deny. Defend's deploy grants live in separate `Wardensec-Deploy-Defend-<n>` documents
(`Wardensec-Deploy-Ecs-Defend-<n>` on ECS), attached only while Defend is on.

## The signed records kernel

`src/authority/kernel/` is a pure fold: no clock, no I/O, no third-party code, with its intrinsics captured before
anything else evaluates. Every reader (scanner, console, ledger writer, verifier, offline CLI) folds the ledger for itself and
trusts nobody else's verdict. A record is a body of signed fields, signed by an approver; the class of the kind decides what it
needs.

| Class | Signers | Waits | Undone by |
|---|---|---|---|
| `restraint`, `standdown` | one approver | no | nothing (restraint takes power away), or a `countermand` within 24 hours |
| `loud`, `quiet.narrow` | one approver | no | `revoke` |
| `quiet`, `access`, `root` | `min(2, K)` approvers | lock row | `veto` while it waits, `revoke` after |
| `defend` | `min(2, K)` | per kind | `veto` while it waits; Defend's own undo |
| `countermand` | one approver, not the stand-down's author | no | nothing |

`K` is the number of confirmed approvers. The floors live in `src/authority/kernel/data/floors.json` and no record lowers
them; a configured quorum only raises one. With one approver, a two-approver kind takes that approver and waits a longer solo
lock instead (`locks.ts`). Locks, the kinds and their exact classes are code, not prose: read `kinds/`, `classes.ts` and
`locks.ts`, and `tools/` tests hold them. Kernel changes are trust-widening to every install, so they are reviewed as such.

## What each identity may do

| Identity | May | May not |
|---|---|---|
| Scanner (`Wardensec-Hub-ReadOnly` and the cluster reader) | Read control-plane descriptions and logs; write run output under its state prefix | Write the ledger, change AWS or Kubernetes, read Secrets or data-plane content |
| Console (`Wardensec-Console`) | Read, serve pages, submit signed records to the ledger writer | Write AWS, Cognito, CloudFormation or Kubernetes; read a secret; sign |
| Signer | Serve the signing pages; read one heartbeat object | Reach AWS otherwise; accept a hash or a body from anywhere but its own fragment |
| Ledger writer (`Wardensec-Authority-Notary`) | Write one object per ledger position | Admit what the kernel would refuse; overwrite |
| Install service (`Wardensec-Gate*`) | Read deployment evidence and submit requests to the applier | Mutate CloudFormation stacks or pass Deploy |
| Deployment applier (`Wardensec-Applier`) | Verify and apply the exact approver-approved deployment or one of the closed transitions | Change its own stack or execution authority, or write to the protected artifact store |
| Defend verifier and hands (`Wardensec-Defend-*`) | Carry out steps a signed plan names, each boxed and undoable | Step without a signed plan or order; skip the recording |
| An approver | Sign; approve; veto; revoke; withdraw their own waiting records | Approve their own record where two approvers are needed |

## Rules for a change

- Do not add a write to the scanner, the console or the agents. If a feature seems to need one, it is a record an approver
  signs and the independent applier applies.
- Do not put attacker-controlled text in a metric label, a log format, a query or a model payload without passing it
  through the vocabulary or redaction layer that exists for it.
- A setting is a policy key with a default, a class and a row spec; do not read a setting from the environment or a
  file the product owns.
- A new outbound host is a design decision; the allowlist is closed.
- Tests for anything here are offline. A cloud-only property is written down as one to verify on a first run, never
  asserted by a test that cannot run it.

## Founding and Defend access

First-time Defend takes two passkey approvals. The first prepares its network and leaves Defend off. The second approval shows the AWS-assigned values and activates the verified deployment. AWS allocates the VPC, public IP, STS endpoint and verifier security group. The applier checks those values against the preparation it recorded and checks the predictable verifier role and alias before applying dependent stacks. During preparation, Defend has no writer or permission to restrict sessions. Standing orders stay off.

Resume preparation with `warden defend on`. To remove Warden and the prepared resources, run `warden uninstall`. An expired approval cannot activate the deployment.

The local approval handoff keeps the plan hash, approved window and source credential expiry in that order. The pinned setup image consumes the one-time code and prepares a private request for the host AWS CLI. An interrupted IAM-user plan can reuse its temporary MFA source session until the original deadline. A network-isolated setup process holds the temporary source for the original window, bound to the plan, caller ARN and Region. Its private mailbox under `run/` holds metadata between requests and a short-lived reply during a resume. Control of the setup machine can expose those credentials for their remaining AWS lifetime. AWS enforces that lifetime independently of local cleanup.

The setup terminal shows the terms and the passkey being enrolled before they take effect. A browser that substitutes a key at creation is visible only through the credential attribution shown in the terminal. A compromised setup machine is sufficient authority to found the install. Using the private setup words after closing the terminal provides no independent reading before founding.

The administrator's first stack creates the install service reader, its policy and its permissions boundary. Its trust policy requires the exact install service role ARN and inventory session name. A role recreated under the same ARN can still assume it. The caller’s grant pins the source function. Its 900-second session can read IAM deployment access, EC2 network facts and subscriptions on the installation’s confirmation and pager topics.

The founding Defend access reading records the exact resource ARNs and the IAM users and roles that may change them. User simulations include group policies. When founding recorded this reading, the install service assumes its administrator-owned reader and checks the same resources before drafting each deployment approval. The account root user always has access. Missing condition context counts as potential access. An unread or incomplete result stops deployment. Live resource-policy text, resource-based grants and active session policies fall outside this measurement. Run `warden defend readback` for a fresh reading.

## Writer readback during signed removal

The installer role can start a signed removal attempt and reports whether writers have stopped. Warden records every attempt and relies on that role's readback.

## Post-quantum cryptography

Root, release and index signatures require Ed25519 + ML-DSA (parameter 87) on the hybrid chain. WDL1 licences use Ed25519. The WDL2 envelope adds an ML-DSA (parameter 87) signature over the payload, classical signature and issuer key ID. Advisory feed heads and manifests require a separate quorum of feed keys (ECDSA P-256 in the shipped root). The verifier also supports Ed25519 and requires any ML-DSA (parameter 87) companions the root specifies. Webhook courier keys use ECDSA P-256 with SHA-256. The console load balancer supports hybrid post-quantum TLS.

Installed v0.1.0 runtimes and consoles verify WDL1 (Ed25519) and WDL2 (Ed25519 + ML-DSA (parameter 87)) licences offline. The early-access portal currently issues WDL1.

| Key class | Algorithm | Scope |
| --- | --- | --- |
| Root keys | Ed25519 + ML-DSA (parameter 87) | Hybrid trust chain and delegations |
| Release keys | Ed25519 + ML-DSA (parameter 87) | Release and index on that chain |
| Advisory feed keys | ECDSA P-256 | Two independent feed signatures under the shipped root |
| Licence keys | Ed25519 (WDL1), Ed25519 + ML-DSA (parameter 87) (WDL2) | Offline licence verification |
| Webhook courier keys | ECDSA P-256 | SHA-256 digest |

The console listener uses `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`. Transport security is separate from artifact verification.
Earlier releases keep their original verification chain.

Root 1 requires 2-of-2 Ed25519 and 2-of-2 ML-DSA (parameter 87) release signatures, and `threshold witness 0` means v0.1.0 requires zero external transparency-log witness cosignatures. Split-view protection against website compromise depends on comparing hashes against `ROOTS.txt` and `hybrid/WITHDRAWALS.txt` (published with v0.1.0) in the separate [agent-labs-dev/warden-trust repository](https://github.com/agent-labs-dev/warden-trust).

## Outside review

No third-party penetration test, external security audit, or SOC 2 attestation has been completed yet, and there is no paid bug bounty program. Each release publishes reproducible build proofs, signed provenance, an SBOM, and offline verification artifacts so buyers can audit shipped artifacts directly.

## Release custody, history, and open-core security model

- **Self-reported custody labels:** Release roots declare per-key custody labels. The launcher checks that counted signatures meet the distinct-label requirement when the root requires it and describes each label as a self-reported custody label.
- **Licence gate in self-built code:** `entitlementsOf` and `licenseAdmits` (`src/authority/kernel/licstate.ts`) enforce feature entitlements in an unmodified build. Commercial licensing is governed by commercial terms and rests on what sits outside the source tree: vendor-signed official releases under the vendor release root, signed advisory feed updates, issued offline licence files, and support. Watch never depends on a licence file.
- **Release commit history:** The publication plan calls for a root-signed private-to-public commit mapping in the trust record for every previously published release.
- **Decoy naming:** decoy detection does not depend on keeping `src/install/embers.ts` or its forbidden-word filter secret; see [DECOYS.md](DECOYS.md#public-source-and-decoy-naming).
