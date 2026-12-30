# Architecture

Follow a scan from collection to a case, then see how Warden applies a signed response plan or setting.
The [security model](security-model.md) describes trust boundaries and permissions. The [directory index](INDEX.md)
lists the code and tests for each component.

## The pieces

| Piece | What it is | Where it runs | Code |
|---|---|---|---|
| Hub | The account that holds the ledger, the ledger writer, the install service, the checks function and the state bucket | One AWS account, CloudFormation stacks `wardensec-hub*`, `wardensec-gate` | `infra/cloudformation/`, `src/notary/`, `src/gate/`, `src/checks/` |
| Scanner | The read-only watcher: collects, normalizes, diffs, runs rules, builds cases, renders the digest | An ECS Fargate task by default, or a Kubernetes Job on EKS; checks every 5 minutes with a daily full scan, under a read-only identity | `src/run/`, `src/collectors/`, `src/normalise/`, `src/diff/`, `src/rules/` |
| Agents | Optional advisory investigations under signed Bedrock lane choices | Installed ECS and EKS scanners use revision-specific roles and a private endpoint | `src/agent/`, `src/llm/`, `src/redact/`, `src/intel/` |
| Console | The pages: command center, cases, Defend, Settings, Install, runbooks. Read-only toward AWS and Kubernetes; it submits signed records | An ECS Fargate task by default, or a pod on EKS, behind the console endpoint | `src/console/` |
| Signer | The page where an approver reads exactly what a record says and signs it with a passkey. No AWS access beyond its log group and one heartbeat object | A pinned Lambda function behind the same load balancer | `src/signer/` |
| Ledger writer | The only writer of the ledger. Folds the ledger, admits a record only if the kernel would | Lambda `wardensec-authority-notary` | `src/notary/` |
| Authority kernel | The pure rules that decide what a record means: classes, floors, locks, approvers. No clock, no I/O | Linked into every reader | `src/authority/kernel/` |
| Install service | Applies what the ledger and the adopted release say should exist: stacks, users, chart objects. The reconcile trigger | Lambda `wardensec-gate` and its helpers | `src/gate/` |
| Defend | Intake, plan, verifier and the executor that carry out a signed plan or a signed standing order, one small reversible step at a time | Lambdas `wardensec-defend-intake`, `-plan`, `-orders` and `wardensec-defend`; `wardensec-fence-writer` in each member account | `src/defend/`, `src/verifier/`, `src/fence-writer/` |
| Push | Sends the daily letter and alarms by email through SNS on ECS and EKS, including pager email. You can also configure staged Slack and signed webhooks on both ECS and EKS. The dead-man alarm pages when a run does not happen | The scanner's push step; CloudWatch alarm `wardensec-deadman` in the hub | `src/notify/`, `src/selfcheck/deadman.ts` |

For an operator’s view, see [Warden concepts](https://wardensec.ai/docs/concepts).

## A run

```
tick (5 min) ── is a full run due? (scan.* from the ledger) ── no ─► exit
        │ yes
        ▼
 read ledger (fold) ─► collect (AWS, Kubernetes, logs) ─► normalize ─► diff against yesterday ─► rules
        │                                                                                         │
        │            receipts: what was read, what was not ◄──────────── findings, lifecycle ◄─────┘
        ▼
 correlate ─► render ─► never-post gate ─► state bucket + notices
```

A run folds the ledger first, so a signed setting is in effect for the next scan without anything being restarted.
Every stage emits counters from a closed set (`src/obs/`), and what a run could not read is a receipt, never a clean
answer. Collection reads AWS and Kubernetes. Evaluation and rendering use the captured inputs and injected clock, fingerprint
key and stores, so `src/replay/` can reproduce a recorded run byte for byte.

## A case

A finding that matters becomes a case: `src/intel/` builds the actors, the timeline and what each can reach from the
evidence alone, and the privilege graph in `src/graph/` answers reachability. A case in `active_attack` is announced at once through
`src/notify/`, and the console's first answer is derived from the same records. Fixed rules decide every finding and case.

## When signed Bedrock investigation lanes run

The schedule is `src/agent/jobs/schedule.ts`; the words below are `AGENT_JOB_CADENCE` in `src/console/words/agents.ts`,
which the Agents page and `data/site/agents.json` carry too.

Fixed rules run by default with zero Bedrock access. Approvers can enable advisory Bedrock investigations per lane in **Settings → Agents**.

The agents run inside the full scan: once a day from 06:00 UTC by default, or at the interval the signed policy sets.

- Triage: on every full scan that finds something new, changed or reopened.
- Investigate: on every full scan with a case over the bar, and for up to 5 vulnerability looks a day.
- Hunt: when code finds oddities. Once each UTC day it looks over everything since its last daily look, up to two days
  back; on later full scans that day, over everything since its last look, up to two hours back.
- Harden: once each UTC day, and on the first full scan that sees a case closed.
- A hunt or harden that a ceiling or a stop cut short runs again on the next full scan.
- While a case is active, hunt and harden wait for a full scan after it, and that case is worked first.

## A plan

```
case ─► wardensec-defend-intake ─► wardensec-defend-plan ─► plan page (steps, targets, live check, undo)
                                                                 │ approver signs with a passkey
                                                                 ▼
 member account ◄─ executor ◄─ verifier checks each step ◄─ ledger writer admits the record
        │
        └─► result and undo information recorded in the undo ledger
```

The signature binds the plan to the steps the approver reviewed (`src/verifier/judge/`).
The verifier (`wardensec-defend`) runs on a schedule. It reads the ledger and checks each step against the signed plan and
current conditions, then records the result in the undo ledger (`src/verifier/ledger.ts`). Each step has
a time limit and can be undone independently. A follow clause can cover later events of the same kind
within the signed limits. Night watch uses this mechanism under a signed standing order.

Defend supports ECS/Fargate and EKS. Enabling Defend takes two approvals. The first prepares the network
and leaves Defend off. The second activates the verified deployment. See [Defend on EKS](operations.md#defend-on-eks)
for the cluster network requirements. The scanner keeps its read-only access to monitored resources.

### Signed plan capacity

| Limit | Default | Ceiling |
| --- | ---: | ---: |
| Live items across the estate | 40 | 100 |
| Live items in one account | 25 | 40 |
| Principals one plan can contain | 25 | 40 |
| Targets one plan can follow | 25 | 60 |

Each live plan item and each individually signed act uses one slot in the live-item counts. To raise a limit up to
its ceiling, open Settings → Defend in the console and follow the prompts to sign the change.

## A signed setting

```
Settings form ─► console drafts a record ─► signer page shows it in words ─► approver signs (passkey)
      ─► ledger writer checks the record ─► ledger position N (S3 Object Lock) ─► every reader folds it
                                                                          │
                              read at use: scanner, tick, notifier, digest, agents read effective policy
                              trigger:     S3 event / 15-minute schedule ─► gate {op: "reconcile"}
                                           ─► gate computes its own plans and applies the effective state
                                           ─► journal gate/reconcile/<seq>.json ─► the row says Applied
```

A row is "In effect" when the ledger says it is, and "Applied" only when the install service's journal names the record. The reconcile trigger
carries no input: it makes the install service apply what approvers signed and what the adopted release defaults, under the same
checks as an install. The console role has no IAM, Cognito, CloudFormation or Kubernetes write. Records that need a
second approver or a lock wait as their class says (see [security-model.md](security-model.md)).

## Where state lives

- The ledger bucket: the ledger, one write-once object per position, ten years of Object Lock.
- The state bucket: run output, findings, evidence, the dashboard, the install service's lease and journal, the verifier
  heartbeat.
- The cluster: the chart's objects, applied by the install service; nothing else writes them.
- The scanner stores findings in your account. It can send notifications to destinations you approve and does not upload scan results to Warden. Warden verifies signatures on the release and advisory feeds.

## Local read contract v1

The launcher owns dispatch. The selected release, manifest and authority digests
must agree across the verified launcher selection, runtime image, broker and
both worker entry points before source resolution. The release signature covers
the canonical artifacts through their digests. Encode each artifact as UTF-8
canonical JSON without a trailing newline and digest it with SHA-256. Verify
the original bytes once, enforce the versioned schema and reject duplicate
keys, unknown fields and noncanonical encodings. Array order is significant.
The authority lookup key is authority ID, partition and exact Region, with a
null Region reserved for account-global endpoints. Sign scope and TLS name
come from that entry. A regional entry cannot fall back to a global entry.

An operation ID names a stable input type, projection and request constructor.
Only fixed literals, bound scope values and resolved handle fields enter that
constructor. An absent page handle omits its wire field. The query protocol
places Action and Version in the form and encodes list positions from one.
REST path fields are single encoded path segments. XML fields appear in the
specified order. The per-operation projection names a versioned typed parser.
Normalize transport status and service errors before decoding a success body.
Reject invalid framing, schema or scope and never pass raw provider errors to
the worker. Service values cannot choose a destination or signing scope.

A worker sends arguments and, for a continuation, a page handle. The broker
binds handles to command, target operation, parent resource, immutable scope,
run and generation. Page handles are single-use and never contain a visible
provider cursor. Reject wrong-generation handles, repeated or cyclic cursors
and duplicate pages. Dependency handles only resolve fields admitted by the
declared link. One eligible retry stays within its original logical item.
Generation changes invalidate previously issued handles.

Apply the first applicable local denial in the contract order before socket
admission. Each refusal increments local rejections and spends no wire attempt.
Charge each attempt at admission, including failures before headers and
retries. Charge a paged attempt to both its operation and run, and increase
completed pages only after validating and projecting a distinct page. Reserve
capacity for applicable primary inputs and control calls. The identity phase
may issue only the bound identity request. Inventory requires acknowledged
scope. MFA pauses inventory, uses at most one issuance and reverifies identity
before a new generation can read. Explicit regional scopes share the aggregate
ceiling. Dispatch waits for the prior request to finish and applies the rolling
rate ceiling across all phases. Timeouts and budget exhaustion preserve
already completed inputs and leave a receipt for the gap.

Receipts are cumulative per operation and scope. An attempted call can end
with zero completed calls. Only valid projected pages count as completed.
A partial result can support a positive check on complete inputs, while
incomplete enumeration or joins cannot support a negative conclusion.
Normalize control and bidi characters before display and render all projected
text as text. Publish bounded worker reports only after verified runtime
teardown. The fixture transport exists in test sources and has no network,
source-resolution or release-dispatch path.

The manifest and partition authorities expose canonical release-input bytes
and SHA-256 digests. Emitters validate their input before hashing. Optional
members are absent or present with a valid value. An own undefined is refused.
Strings preserve their exact code points, including distinct normal forms.

The admission ledger records one run ordinal for each admitted attempt. It
binds the manifest digest, scope, operation, generation, page, and outcome.
Pre-admission refusals are separate. Summaries derive their counts from the
recorded attempts. Inventory requires a successful identity check for the
active generation and acknowledged scope. The signed MFA host phase binds
issuance to STS while the source resolver owns the device and prompt.

PQ budgets apply per family and Region with a separate aggregate ceiling.
CloudFront runs once per account and partition. At page 41 or a second retry,
the report preserves completed pages and records explicitly partial coverage.
The report directs the reader to install or rerun scoped to a Region.

The boundary builds the request from the manifest and compares the signed
service request before giving it to the broker transport. The deployed
decoders validate provider replies, then the contract validates the bounded
projection. Access-control and VPC-origin IDs are validated display fields.
Only consumer-bound handles can be passed to the request API. Classic policy
lookup derives its ordered and deduplicated name list from secure listeners
and skips an empty list.

Report verification takes the release binding, manifest digest, admitted
scopes and broker ledger seal from its caller. The seal hashes the ordered
attempts as canonical bytes and seals local refusals separately. The reader
recomputes the aggregate receipts from those verified entries. A refusal
before admission carries no charged attempt and cannot become a wire failure.

The verified manifest supplies the effective reader limits. The contract
ceilings constrain what its declaration can sign. Manifest activation and
request construction use the same frozen operation table, including the
identity and host-only MFA descriptors.
