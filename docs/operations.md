# Operations

Which runbook answers which code or check. The runbooks are in [`runbooks/`](../runbooks/README.md), whose index lists
every page and the situation it answers; the console serves each one at `/runbooks/<id>`, and every code, finding, Health
row and digest footer links there by that path alone. This page says where each kind of id gets its runbook, so a new id
is never left without one.

Contents:

- [Reading an installed environment](#reading-an-installed-environment)
- [Cluster prerequisites](#cluster-prerequisites)
- [From an id to a runbook](#from-an-id-to-a-runbook)
- [The kinds of runbook](#the-kinds-of-runbook)
- [Adding an id](#adding-an-id)
- [Deployment windows](#deployment-windows)
- [Check the installed release](#check-the-installed-release)
- [Signed webhook messages](#signed-webhook-messages)
- [Defend on ECS](#defend-on-ecs)
- [Defend on EKS](#defend-on-eks)
- [Uninstall](#uninstall)
- [Enroll or remove Defend in a member account](#enroll-or-remove-defend-in-a-member-account)

## Reading an installed environment

For EKS and ECS, use an AWS session for the hub account’s analyst role in the install’s Region.
The base stack creates `wardensec-analyst` when setup creates operator roles. If you supplied your
own analyst, use the role named by the hub’s `AnalystRoleName`. It needs permission to describe
the `wardensec-base` and `wardensec-hub` stacks so the launcher can find the records.

Use that session for `warden show <id>`, `warden cluster preflight <name>`, `warden assurance`
and `warden verify --chain`. The state bucket refuses the administrator’s session.
For a downloaded bundle, `warden --root-sha256=<root-sha256> verify --to <release> <bundle>` checks the named release on the workstation.

The installed analyst cannot run the full `verify --ledger` or `--expect-seal` audit. It needs
version listings of run objects and access to the encrypted CloudWatch run streams.
Live `authority verify`, `show`, `export` and `sign-offline`, installed `license` status and
the anchor checks in `verify --defend` need signed approval records that can contain licence bodies.
The installed analyst cannot read those records. Someone with an existing export of the signed records can
check it with `authority verify --from <file>`. A complete export carries the signed release files its settings are judged
by, so this check needs no AWS access. To compare the records with values you received separately, add
`--expect-fingerprint <six-words-or-sha256>` or `--expect-head <seq>:<sha256>`. Neither option
works with `--share`, which checks a redacted receipt. An export can be at most 192 MiB.
Use `license check <file>` to check a licence file.
`authority submit` uses the operator role.

Both forms of `warden edge remove` keep the console access-log bucket. Its logs record who reached
the console. While the console endpoint stack stands, its bucket policy prevents deletion of log versions. Removing that stack removes the policy. From then on, your account permissions protect the logs. Review them before deleting the bucket yourself.

## Cluster prerequisites

The chart installs no controllers and no CRDs. The EKS cluster must already run two
(`src/install/kube/prerequisites.ts`):

- The External Secrets controller (ESO) 0.17 or later (it serves `external-secrets.io/v1`), with the cluster's IAM OIDC
  provider for its reader.
- The AWS Load Balancer Controller (it serves `elbv2.k8s.aws/v1beta1` TargetGroupBinding), for the console's place
  behind the console endpoint load balancer.

Embedded EKS setup rechecks the identity new Pods receive. A controller Pod started before an identity change can keep using its previous credentials until it restarts.

A00 reads the cluster's API discovery before any stack exists and refuses with one fixed sentence and the install
command for each missing one (`NO_EXTERNAL_SECRETS`, `NO_LOAD_BALANCER_CONTROLLER`); R9 reads it again; when A00 and R9
could not read the cluster, A11's plan refuses with the same sentence as `GATE_KUBE_PREREQUISITE`.

Discovery sees a CRD, not a controller: an uninstalled chart leaves its CRDs. So after each apply the install service's executor reads
whether the controllers act on Warden's own objects, waiting at most a minute (`src/install/kube/controllers.ts`):
the SecretStore's and each ExternalSecret's `Ready` condition, and each TargetGroupBinding's
`status.observedGeneration` against its generation. A write leaves the status an earlier reconcile wrote, so a status
counts only on an object the apply created, or on an ExternalSecret (`status.syncedResourceVersion`) or
TargetGroupBinding whose new generation it names. An apply that leaves them as they were measures nothing: their status
is from an earlier apply, so the record says `unmeasured`, which is neither a pass nor a refusal. A11 stops with one
code, sentence and command per cause:

| Code | Measured | Command |
|---|---|---|
| `GATE_KUBE_ESO_NOT_RECONCILING` | no `Ready` condition for the apply after the wait | `kubectl get pods -A -l app.kubernetes.io/name=external-secrets` |
| `GATE_KUBE_ESO_NOT_READY` | `Ready=False`, with the controller's reason | `kubectl -n wardensec describe secretstores,externalsecrets` |
| `GATE_KUBE_LBC_NOT_RECONCILING` | `observedGeneration` absent or behind after the wait | `kubectl get pods -A -l app.kubernetes.io/name=aws-load-balancer-controller` |
| `GATE_KUBE_LBC_WEBHOOK_UNREACHABLE` | the API server could not call the controller's `*.elbv2.k8s.aws` webhook, so it refused the object | `kubectl get pods -A -l app.kubernetes.io/name=aws-load-balancer-controller` |

A read the cluster refuses is not read, never a pass. The measurement is kept in the install service's cluster record
(`gate/cluster.json`), and R11 says the controller's sentence only on that measurement, "nothing applied yet" only for
objects the install service found missing, "not measured" with the controller's pods command when the last apply left its
objects as they were, and "not read" otherwise.

For Kubernetes ownership refusals, the run log shows the fingerprint next to the object name, and [support@wardensec.ai](mailto:support@wardensec.ai) can match it to the install service log event using the first 12 lowercase hex digits of SHA-256 over the UTF-8 JSON array `[kind, namespace, name]` with no extra whitespace and `null` for a cluster-scoped namespace.

## From an id to a runbook

| You have | Its runbook is named by | Held by |
|---|---|---|
| A rule id (`V-nnn`) on a finding | `remediation` (and `remediations`) in `src/rules/catalog.yaml`; the catalog is rendered into [reference/CATALOG.md](reference/CATALOG.md) | `tools/runbook-index.test.ts`: every rule is named in the row of each template it points at |
| A self code (a ledger, install, Defend, observability, live-event reader, licence, release or Watchdog code) | `runbook` in its spec under `src/rules/selfcodes/<area>.ts`; a legacy code that declares none is raised by V-025 and lands on R-01, which names it under "Other self codes" | `src/rules/selfcodes.test.ts` and `tools/runbooks.test.ts`: every code reaches a page that exists and names it |
| A silent-zero control (`C1`..`C9`) or a non-OK completeness receipt | R-14, by the check copy in `src/render/check-copy.ts` | `tools/runbook-index.test.ts` |
| An install check (R1..R13) | The website's install-checks page, `https://wardensec.ai/docs/install-checks#<slug>`; the host is one constant, `SITE_HOST` in `src/install/checks/types.ts` | `src/install/checks/*.test.ts` |
| An alarm, a pager or notice mail | The operational and Defend runbooks, by the alarm's name in the table of [runbooks/README.md](../runbooks/README.md) | `tools/runbook-index.test.ts`, `tools/alarms.test.ts` |
| A metric or signal | [reference/METRICS.md](reference/METRICS.md), generated from the signal catalog in `src/obs/catalog.ts` | `src/obs/catalog.test.ts` |

## The kinds of runbook

- **Finding runbooks**, `R-01`..`R-29`: reached from a digest or a case; each says what the finding claims, what to read
  first (read-only), how to decide and the smallest reversible step.
- **Operational runbooks** (`R-console-edge`, `R-cluster-audit`, `R-missed-run`, `R-run-forged`, `R-footprint`,
  `R-obs-*`, `R-custom-rules`, `R-move-instance`, `R-upkeep`, `SELF-revoke`): reached from an alarm, a calendar entry or a
  decision. `R-console-edge`, `R-missed-run`, `R-move-instance`, `R-upkeep`, `SELF-revoke`, `R-16` and `R-17` are written as
  console flows: the path through Settings and Install first, and the commands an expert runs when the console cannot be
  reached folded under an "Expert commands" note.
- **Defend runbooks** (`R-defend-*`, `defend-undo`, `defend-ledger`, `defend-drill`): for an approver, reached from the
  verifier's pager mail and the Defend pages.
  Standing orders share 60 activations an hour by default, with six slots reserved for caller orders.
  Matches past a limit are held for a person.
- **Authority runbooks** (`R-lost-key`, `R-freeze`, `R-standdown`, `R-regenesis`, `R-authority-stray`,
  `R-new-generation`): for an approver, reached from the Approvers, Ledger and Recover pages.

## Adding an id

1. Give a rule its `remediation` in the catalog, or a self code its `runbook` and `channel`.
2. Write or extend the runbook in `runbooks/`, and add its row to [runbooks/README.md](../runbooks/README.md); the index
   test fails on a page with no row and on a row with no page.
3. If a code is new, say in the runbook what the code claims, how to check it yourself, and what not to do.

Fixes in a runbook are read-only or reversible: deactivate before delete, and never a command that moves money, deletes
state or rotates a credential without naming who watches what breaks.


## Deployment windows

Setup, upgrade and removal use temporary deployment grants for their approved stack operations. When the last
operation finishes, Warden verifies that the deploy role is idle, waits 60 seconds, then checks again before clearing
the window. The journal accounts for S3 timestamp precision. A running stack operation or a failed read keeps its
marker. If setup or uninstall is interrupted while closing the window, rerun the original command from the same
workstation and data directory to recover from the saved journal.

## Check the installed release

Run `warden version` on the machine used for setup. It shows the release recorded by setup and when the launcher
read that record. Open Install › Version in the console to verify what is running. To see the launcher's trust
records and signing keys, run `warden version --trust`.
The launcher verifies the release index against the trusted release keys and the thresholds in its root.

After an approver signs the record that turns on ledger rules that came with a release, do not run code from an
earlier release against that install's ledger, not even to read it back or to check a rollback by hand. Warden
refuses to adopt a release without the rules, so no signed rollback crosses the turn-on; but old code pointed at
the ledger by hand does not know the turn-on record, folds it as a body it cannot read, and carries on with the
rules off. Anything it then shows or decides is judged under weaker rules than the ones in force, and nothing
on that screen says so. Validate an upgrade before signing the turn-on, as the signing sheet says; after it,
every tool that touches the ledger is the release that brought the rules, or a later one.

### Lambda code signing exceptions

The functions below load ZIP files directly from a deployment or release bucket. Each template pins the S3
object version with the parameter shown. A version pin selects the object to deploy. Lambda does not check
its publisher when updating these functions because they have no `CodeSigningConfigArn`.

| Template | Logical ID | Function name | S3 version parameter |
| --- | --- | --- | --- |
| `wardensec-applier.yaml` | `ApplierFunction` | `wardensec-applier` | `ApplierZipVersion` |
| `wardensec-applier.yaml` | `FuseClockFunction` | `wardensec-applier-fuse` | `ApplierZipVersion` |
| `wardensec-gate.yaml` | `GateFunction` | `wardensec-gate` | `GateZipVersion` |
| `wardensec-gate.yaml` | `HandsFunction` | `wardensec-gate-kube` | `GateZipVersion` |
| `wardensec-gate.yaml` | `RetireFunction` | `wardensec-gate-retire` | `GateZipVersion` |
| `wardensec-gate.yaml` | `RetireKubeFunction` | `wardensec-gate-retire-kube` | `GateZipVersion` |
| `wardensec-hub.yaml` | `AdvisoriesFunction` | `wardensec-advisories` | `AdvisoriesCodeVersion` |
| `wardensec-hub.yaml` | `ChecksFunction` | `wardensec-checks` | `ChecksCodeVersion` |
| `wardensec-hub.yaml` | `NotaryFunction` | `wardensec-authority-notary` | `NotaryCodeVersion` |
| `wardensec-hub.yaml` | `SbomFunction` | `wardensec-sbom` | `AdvisoriesCodeVersion` |

## Signed webhook messages

A signed webhook in the JSON format receives these messages. Each is one POST with a JSON body, signed as
[Verify a webhook](https://wardensec.ai/docs/settings#verify-a-webhook) describes.

| `wardensec.type` | Sent to | When |
|---|---|---|
| `wardensec.run` | Webhooks set to Alarms or Reports | Each run |
| `wardensec.case` | Webhooks set to Alarms, unless their signed event list leaves out `alarm` | A case becomes Under attack or Blinded |
| `wardensec.test` | The webhook you test | An approver chooses **Send test** |

**Upgrading from v0.1.0.** `wardensec.case` is new, and existing webhooks set to Alarms start to receive it with no new
signature. Before you upgrade, make sure the receiver answers 2xx to a type it does not know. Any other answer counts as a
failed try. After eight failed tries Warden stops sending that alert to the webhook and raises `REPORT_WITHHELD` (High).
Email still carries the alert.

A `wardensec.case` body, with example values:

```json
{
  "text": "Under attack: case k-1a2b3c4d (account ending 3333). Read case k-1a2b3c4d on the Cases page of your console.",
  "wardensec": {
    "v": 2,
    "type": "wardensec.case",
    "delivery_id": "D-7K2M9QX4T8V1B6N3R5HC",
    "target_id": "C-00000001",
    "install": { "mark": "amber birch cedar delta" },
    "case": {
      "state": "under_attack",
      "ref": "k-1a2b3c4d",
      "path": "/c/k-1a2b3c4d",
      "severity": "critical",
      "since": "2026-10-19T06:40:00Z",
      "detected_at": "2026-10-19T07:00:40Z",
      "notice_id": "n-1a2b3c4d-5e6f7a8b-9c0d1e2f-3a4b5c6d"
    }
  }
}
```

| Field | Meaning |
|---|---|
| `text` | The alert as one line of at most 440 characters |
| `delivery_id` | New on every try. Use it to refuse replays, not to find repeats |
| `install.mark` | Four check words for the key that signed the message |
| `case.state` | `under_attack` or `blinded` |
| `case.ref`, `case.path` | The case reference, and its page on your console. The body carries no console address |
| `case.severity` | `critical`, `high`, `medium`, `low` or `info` |
| `case.since` | When the case entered this state |
| `case.detected_at` | When Warden detected it |
| `case.notice_id` | The same on every try of one alert. Match repeats on `notice_id` and `since` together |

When the safety check holds back an alert's details, the body is `{"text": "..."}` with fixed words and the case reference,
and no `wardensec` object. Accept that shape too.

## Defend on ECS

For a Watch installation, first run the administrator base update with the Defend licence. The base update only checks
the licence file. To install the licence, open **Settings › License** in the console. Choose **Add license** if the
installation has no licence, or **Replace license** if it already has one, and have an approver sign it. Once it is in
force, run `warden defend on` to review and sign the first of two passkey approvals. It prepares the Defend network and
leaves Defend off. Run
`warden defend on` again to review the AWS-assigned values and sign the activation approval. After signing, use the
same command to check deployment, then check the verifier in the console. ECS needs no peering connection or
security group rule from you.

## Defend on EKS

Defend supports ECS on Fargate and EKS. The steps below add Defend to a Watch installation that covers a single account.

An organization-scoped EKS installation cannot add Defend later or upgrade in place. The administrator base update stops
with `BASE_UPDATE_ORG_SCOPE` and the upgrade stops with `UPGRADE_ORG_SCOPE`. Either change needs `warden uninstall` and
a fresh setup. Keep the current installation running while you plan that with your AWS Organizations administrator.

For a single-account Watch installation, first run the administrator base update with the Defend licence. The base
update only checks the licence file. To install the licence, open **Settings › License** in the console. Choose
**Add license** if the installation has no licence, or **Replace license** if it already has one, and have an approver
sign it.

Once the licence is in force, run `warden defend on` to review the private network and sign the first approval.
It checks the return route tables even if you selected separate endpoint subnets.

Once the peering connection is active, run `warden defend on` again. In the Region shown, add one inbound
TCP 443 rule to the cluster security group. Use the exact verifier group ID from the Defend VPC as the source.
Warden prints the rule and leaves the cluster security group under your control. Run `warden defend on` again
to check the rule, routes and network ACLs and review the activation approval. After signing, use the same
command to check deployment, then check the verifier in the console.

Standing down Defend removes its cluster access and keeps the network for reuse. Before uninstalling, undo all
active actions. Run `warden uninstall --preview` to identify the rule, remove it from the cluster security group,
then run `warden uninstall`. This also applies if you stopped after preparing the network.

## Before you install

To include Warden’s two trail alarms, configure a CloudTrail trail to deliver to CloudWatch Logs in the hub account and Region before installing. Setup checks the selected group's account and Region in the trail configuration. It does not check logging status or recent delivery. If it finds no matching destination, it installs without the two alarms.

The setup administrator needs `cloudformation:DeleteChangeSet` on the A02 foundation stacks, including
`wardensec-applier`. Setup uses it only after its approved creation attempt collides with a pending change set
on that exact stack, then verifies deletion before creating a fresh change set. The installed roles receive no
additional permission for this recovery.

For a fresh install, run `warden --root-sha256=<root-sha256> setup --to <release>`.
To preview the plan, save your answers in setup first, then run
`warden --root-sha256=<root-sha256> setup plan --to <release>`.
Use `warden --root-sha256=<root-sha256> setup go --to <release>` to approve or resume a saved plan.

Keep the setup machine's data directory, or a backup of it, for as long as Warden is installed. Uninstall before the first
signature and the restoration of shared settings both read it.

Before you choose the network and the domain:

- The console's two subnets take only private addresses (`10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`). If the
  cluster's VPC has no two free /26 ranges, add a secondary CIDR block that overlaps nothing associated with the VPC,
  from the private range it already uses. When the VPC already holds that whole range, use a cluster in another VPC. A
  block from `100.64.0.0/10` does not help. Setup on ECS makes its own network, for watching one account only.
- If a private Route 53 zone covers the console or signing name, networks that resolve through that zone may not reach
  the public record. Setup names each zone and the names it covers. It reads no record in the zone, so check what the
  zone answers first. After setup, add an alias of the same load balancer for each covered name that has none.
- The member StackSet never deploys to the organization's management account, so that account is not watched through it.
- Live detection reads CloudTrail events, so an account or Region where no trail is logging has none. Scans still
  read it and report the missing trail.

## Uninstall

Run `warden uninstall` as the AWS administrator. Follow each removal step in the terminal or a redirected log. Long waits
print a reminder once a minute, including the last stack status when available. On a retry, lines marked
“Earlier removal record” identify work recorded by the previous run. Keep the command running through the final report.

For the console endpoint protection change set, the administrator needs `cloudformation:CreateChangeSet`,
`cloudformation:DescribeChangeSet`, `cloudformation:GetTemplate`, `cloudformation:DeleteChangeSet` and
`cloudformation:ExecuteChangeSet` on the console endpoint stack
(`arn:<partition>:cloudformation:<region>:<account>:stack/wardensec-edge/*`). If the change set name is already
in use, uninstall deletes the existing proposal by ID, waits for deletion, and creates its own. Before execution
it checks the new proposal against the current stack and reads both templates again.

- **Before the first signature.** Run `warden uninstall` from the machine and data directory used for setup.
  If an approved ECS walk stopped or was interrupted, the launcher re-verifies the release recorded at approval.
  Use the original, intact setup journal. Preserve the complete journal so the launcher can select the release recorded at approval.
  An empty data directory gives `NO_RELEASE_RUN`. A release missing from local storage gives `RELEASE_NOT_STORED`.
  It removes the stacks the install made, newest first, once the install id is typed.
  After each stack it removes what that stack kept: the spool, advisories and signed-code buckets (their bucket
  policies deny every delete while the stack stands, so they are emptied only after it is gone), the console's user pool
  and the load balancer's deletion protection first, the ledger log group, and the secrets key (its
  deletion is scheduled for 30 days out). It removes the empty address zone only after its parent delegation is withdrawn
  and cached answers have expired. A bucket with Object Lock is never emptied.
  If AWS rolled back a failed creation, the card identifies the stack record and reports any key already scheduled for deletion.
  Warden rechecks the release stack’s children before asking the install service to remove approved receipt versions.
  After a lost reply it checks which versions remain. Run uninstall again from the machine that recorded the approval.
- **After the first signature.** The same command records the adopted release on this machine and runs the signed
  uninstall on it. An approver signs the removal on the console's Uninstall page; with one approver it takes effect after
  1 hour, with two at once. `warden uninstall --wait` asks for the install id first, then polls every minute (24 hours
  for a signature, 73 hours after it shows) and removes by itself when the removal is in force. The signed path empties
  and deletes the retained buckets listed for removal, including spool. If S3 refuses to delete a locked spool version,
  signed removal stops and reports the failed deletion.
  The console's Uninstall section and `warden footprint --uninstall-plan` show the same saved scan. If a read failed, both name the unread place. Wait for the next full scan before signing. On EKS the command also reads the live chart identities before asking for the install id.
  After a partial Kubernetes step, rerun `warden uninstall` inside the signed window. It checks the originally approved identities and names the objects already gone. Cleanup waits up to three minutes for the approved objects and their dependants. A replacement under an approved name is kept.
  Kubernetes still garbage-collects dependants whose owner references point to a deleted object according to its normal rules.
  The first retire request after signing fixes the stack ARNs, resource digests and Deploy RoleId for that uninstall, outside the approver's signed record. For a long physical ID or a URL with a query string, the resource digest uses a fixed marker and the SHA-256 of that ID.
  A stack child or same-name Deploy role can change between Warden's last identity read and AWS accepting a delete because neither API accepts that identity as a precondition.
- **What stays, named.** Both paths keep the console access-log bucket and its contents as the record of who reached the console. While the console endpoint stack stands, its bucket policy prevents deletion of log versions. Removing that stack removes the policy. From then on, your account permissions protect the logs. Review them before deleting the bucket yourself.
  Both paths also keep the State and Authority buckets, the ledger key and its alias, and the resources left for you to decide about.
  The hub's removal ends Warden's access rules for the kept signed-records bucket. Your account's IAM rules then decide who can read it or add versions. After the hub is gone, removal and `warden footprint --after-uninstall` read the kept versions, report their compliance lock status and identify legal holds. A version under a compliance lock cannot be deleted or changed until its own retention ends. Once every version in the kept state and signed-records buckets is past its retention date, running `warden uninstall` again lists those exact versions and, after you type the install ID, deletes them and then the empty buckets. It deletes nothing else, and a version added after the list stops it.
  The same protections apply to a locked spool bucket kept by the stopped-install path. The names are written to `<journal>/<install>/uninstall-names` (mode 0600) as the stacks are read,
  so a second run after the hub is gone still names them and finishes what was left. With no names file it reports tagged leftovers and asks for the original approval.
- **Not removed by it.** `wardensec-org`, member StackSets, the cluster's access entries and controllers, and this
  machine's journal. Both paths name them.
  Member StackSets are of two kinds. `wardensec-member` belongs to `wardensec-org` and goes with it. The administrator of
  `wardensec-member-defend` deletes its instances and then the StackSet before `warden uninstall` removes the hub.
- **What Defend can leave.** A security group named `wardensec-isolation` in each VPC where Defend isolated an instance,
  member accounts included. No stack declares it and the final search cannot list it, so the signed path and
  `warden footprint --after-uninstall` print these commands. Once Defend has sealed the group it holds no rules. An
  isolation interrupted earlier can leave the outbound rule AWS gives every new group. Defend also reuses a group it
  finds with this tag, so a match does not prove who made it. In each account and Region where Defend acted:
  1. Look in one VPC: `aws ec2 describe-security-groups --region <region> --filters Name=vpc-id,Values=<vpc-id>
     Name=group-name,Values=wardensec-isolation Name=tag:wardensec:isolation,Values=<vpc-id>`.
  2. Prove who created it: `aws cloudtrail lookup-events --region <region> --lookup-attributes
     AttributeKey=ResourceName,AttributeValue=<group-id>`. Its `CreateSecurityGroup` event names the role
     `Wardensec-Defend-Act` of that account. Event history goes back 90 days. Read your trail's own records for an older
     group.
  3. Check that nothing uses it: `aws ec2 describe-network-interfaces --region <region> --filters
     Name=group-id,Values=<group-id>`, and `aws ec2 describe-security-groups --region <region> --filters
     Name=ip-permission.group-id,Values=<group-id>`.
  4. Only when its creation is proved and both checks are empty:
     `aws ec2 delete-security-group --region <region> --group-id <group-id>`. Leave any other group alone.

  Defend asks Kubernetes to delete the `wardensec-quarantine` network policy when a pod's isolation is undone, and
  Kubernetes deletes it with the pod. The uninstall waits for every undo to be recorded. It does not read whether
  Kubernetes has finished: a policy can remain while garbage collection is pending or a network controller's finalizer is
  on it. Keep the cluster's network controllers running until
  `kubectl get networkpolicies -A -l wardensec.ai/quarantine` lists none.
- **What `wardensec-org` keeps doing.** Its policies keep denying after the uninstall, until that stack is deleted. The
  no-data policy blocks your own self-managed StackSets in the attached accounts and OUs when they use the role name
  `AWSCloudFormationStackSetExecutionRole`. No step of the uninstall removes the stack, and its policies guard
  `wardensec-hub`, so keep it as it is until the hub is gone. Then remove it in this order:
  1. Once `wardensec-hub` is gone, the management account administrator sets `HubGuards` to `lifted`. If the hub account
     is inside a target OU, they delete `wardensec-org` at this point instead.
  2. You run `warden uninstall` again. It reads the policies attached to this account, and stops with
     `HubGuardsAttached` while the guards are still there.
  3. When it finishes, they delete `wardensec-org`. Run `warden uninstall` once more to read that its policies are gone.
  The stack also grants this account its read of those policies. When AWS refuses that read, the command removes what
  it can, stops with `UNINSTALL_PROOF_NOT_READ` and does not report a finished uninstall. The management account
  administrator allows `organizations:ListPoliciesForTarget` for this account in the organization's resource policy,
  and you run the command again.
- **Decoys.** `warden embers create` puts no tag on what it makes, so no uninstall removes or lists it, whether or not
  its record was confirmed. Retire decoys by hand from the identifiers it showed once, as [Decoys](DECOYS.md) describes.
- **The organization's resource policy.** When the stack made it (`ExistingResourcePolicy` is `no`), it goes with the
  stack. When you merged Warden's statements into a policy of your own (`yes`), they stay in it. Record what you merged.
  Before the stack is deleted, save its `ResourcePolicyStatements` output. Once `wardensec-hub` is gone, compare it with
  `aws organizations describe-resource-policy` and remove only `WardensecHubReadsOrganization` and
  `WardensecDefendGuardWalk`. Keep every other statement.
- **If the install guard is not detached.** `GuardNotDetached` says what was read. When the attached policy is not proved
  to be the approved one, do not detach a policy by its name. The management account administrator compares the attached
  policies with `InstallGuardPolicy` of `wardensec-org` and restores the approved one, and you run the command again.
- **Cluster settings you turned on for Warden stay on.** These are audit logging (CloudWatch Logs keeps charging for it), private
  endpoint access and network policy enforcement. The signed path prints the command that turns each off. Access
  entries cannot be turned off again.

The removal session confirms when all writer readbacks have passed. The final summary gives the confirmation time and number of attempts. If another session is already checking the writers, the command shows its start time. Resume with `warden uninstall` when that attempt has ended or five minutes have elapsed. A replacement attempt repeats the readbacks.

### Administrator removal

Use an account administrator session. If Warden can still perform removal, run `warden uninstall --wait` from the
setup machine. Save its report. The following steps use AWS directly and can read the install while Warden is down.

Check each stack's `RoleARN` in CloudFormation. Install › Where it lives, `warden footprint --plain`
and the [stack execution runbook](../runbooks/R-deploy-calls.md) describe the release defaults.
Administrator stacks use the administrator session. A stack bound to `Wardensec-Deploy` or `Wardensec-DeployV2`
needs its approved deploy window. At rest the role has no grants. Use the recorded StackSet
administrator and execution role for member stacks.

For a stopped install, the administrator session needs `s3:ListBucket` for HeadBucket,
`s3:ListAllMyBuckets`, `s3:GetBucketTagging`, `s3:ListBucketVersions`, `s3:GetObjectVersion`
for the removal claim, and `s3:GetObjectRetention` and `s3:GetObjectLegalHold` to report
the deadlines and holds. It needs `ecr:ListImages` to check the exact release repositories
after a failed create or delete. For a release stack whose update rollback has failed,
`cloudformation:ContinueUpdateRollback` continues that rollback in a deploy window with
the original Deploy role. These are permissions of the administrator running the command.

#### Record the install before deleting anything

Use Bash 5.1 or later, AWS CLI v2, jq and Node.js 22 on Linux. Run `bash` first: a failed check below ends that shell and clears its functions and values, but your terminal stays open. Write down every value you enter so you can load the blocks again. Where a step says to repeat a read, wrap it: `until <read>; do sleep 15; done`. Enter the account, home Region and install ID from your original setup record. For each
stack, enter the exact ARN from the matching setup record or Warden's verified report. Keep those ARNs and the
resource lists for retries and the final read. An unread or missing record is unresolved.

```bash
set -euo pipefail
export AWS_PAGER=""
read -r -p 'Install account: ' account
read -r -p 'Install home Region: ' home_region
read -r -p 'Install ID: ' install
[[ $account =~ ^[0-9]{12}$ && $home_region =~ ^[a-z0-9-]+$ && $install =~ ^[a-z2-7]{8}$ ]]
check_account() {
  [[ $(aws sts get-caller-identity --region "$home_region" --query Account --output text) == "$account" ]]
}
check_account

stack_read() {
  local name=$1 arn=$2 region=$home_region prefix suffix
  [[ $name != wardensec-hub-global ]] || region=us-east-1
  [[ $name != wardensec-member-audit-* ]] || region=${name#wardensec-member-audit-}
  [[ $name != wardensec-defend-cluster-* ]] || region=$(cut -d: -f4 <<<"$arn")
  prefix="arn:aws:cloudformation:${region}:${account}:stack/${name}/"
  [[ $arn == "$prefix"* ]] || return 1
  suffix=${arn#"$prefix"}
  [[ $suffix =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] || return 1
  aws cloudformation describe-stacks --region "$region" --stack-name "$arn" --output json |
    jq -e --arg name "$name" --arg arn "$arn" --arg install "$install" '
      .Stacks | select(length == 1) | .[0] |
      select(.StackId == $arn and .StackName == $name) |
      [(.Parameters // [])[] | select(.ParameterKey == "InstallId") | .ParameterValue] as $params |
      [(.Tags // [])[] | select(.Key == "wardensec:install") | .Value] as $tags |
      select(($params | length) <= 1 and ($tags | length) <= 1) |
      select(($params + $tags | length) > 0 and ($params + $tags | all(. == $install)))'
}

stack_resources() {
  local name=$1 arn=$2 region=$home_region
  [[ $name != wardensec-hub-global ]] || region=us-east-1
  [[ $name != wardensec-member-audit-* ]] || region=${name#wardensec-member-audit-}
  [[ $name != wardensec-defend-cluster-* ]] || region=$(cut -d: -f4 <<<"$arn")
  stack_read "$name" "$arn" >/dev/null || return 1
  aws cloudformation list-stack-resources --region "$region" --stack-name "$arn" --output json
}

stack_template() {
  local name=$1 arn=$2 region=$home_region
  [[ $name != wardensec-hub-global ]] || region=us-east-1
  [[ $name != wardensec-member-audit-* ]] || region=${name#wardensec-member-audit-}
  [[ $name != wardensec-defend-cluster-* ]] || region=$(cut -d: -f4 <<<"$arn")
  stack_read "$name" "$arn" >/dev/null || return 1
  aws cloudformation get-template --region "$region" --stack-name "$arn" --template-stage Original --output json
}

stack_child() {
  local name=$1 arn=$2 logical=$3 kind=$4
  stack_resources "$name" "$arn" |
    jq -er --arg logical "$logical" --arg kind "$kind" '
      [.StackResourceSummaries[] |
        select(.LogicalResourceId == $logical and .ResourceType == $kind)] |
      select(length == 1) | .[0].PhysicalResourceId | select(type == "string" and length > 0)'
}

read -r -p 'Stack name: ' stack_name
read -r -p 'Exact stack ARN: ' stack_arn
stack_read "$stack_name" "$stack_arn"
stack_resources "$stack_name" "$stack_arn"
stack_template "$stack_name" "$stack_arn"
```

Repeat the stack reads for every stack in the table. Save the AWS output in the removal record. Before retrying a
stack that is deleting, read its exact ARN and wait for its operation to finish. If the record reads `DELETE_COMPLETE`,
record completion and continue. If AWS refuses an identity read, resolve it before writing.

#### Check authority, workloads and customer traffic

Before any change, record the account owner's removal decision and verify whether setup reached its first signature.
If a signed removal is in progress, wait until it takes effect. Use your existing Defend records to verify that
every hold is resolved. If those records are missing or unreadable, save the stack inventory and pause removal.
Resolve any known holds using their recovery instructions before proceeding.

#### Freeze the verified writers

This exit uses the administrator's AWS and cluster authority. Once removal starts, continue the removal from the
saved inventory or finish it here; to use Warden again, install it again with fresh signatures. Earlier signed
records stay locked for ten years from each write. Run `warden footprint --after-uninstall` to check what stays. After verifying
terminal removal, move the setup machine's old install records to a private archive before reinstalling:
`mv "${XDG_DATA_HOME:-$HOME/.local/share}/warden/estate" "$HOME/warden-estate-removed"`.
 Before stopping delivery, send the removal notice to the
install's existing delivery topics and save the returned message IDs. If publication fails, record the refusal and continue
on your recorded removal authority.

Keep changes paused. Use the exact installed stack inventory saved above and the recorded Kubernetes UIDs. Read the
resource again before changing it. A missing permission, changed identity or unread writer stops the exit before any
delete. Freeze all writer entry points, including scheduled installation checks and reconciliation, checks, alarms and notices, scans,
live events and Defend. Save the commands, their outputs and the timed readbacks in the removal record.

Read the hub's `RegionalAuditRegions` parameter before proceeding. For each listed Region, verify and inventory the
exact `wardensec-member-audit-<region>` stack with `stack_read` and `stack_resources`. Disable and verify its
`wardensec-trail`, `wardensec-trail-ecr`, and `wardensec-trail-integrity` rules on the default bus in that Region.
An unread regional stack or rule stops the exit.

First disable every Scheduler schedule and every EventBridge rule other than direct SNS delivery from those stacks. Obtain each region, schedule
group and rule bus from the corresponding stack resource and template. Match the returned ARN with the approved
physical identity, resolving any name-only physical ID against the exact account, Region, group or bus. Run the
following for each entry, with the variables set to those recorded values.

```bash
check_account
schedule_json=$(aws scheduler get-schedule --region "$region" --group-name "$group" --name "$schedule")
jq -e --arg arn "$schedule_arn" '.Arn == $arn and (.Target | type == "object")' <<<"$schedule_json" >/dev/null
jq 'del(.Arn,.CreationDate,.LastModificationDate) | .State = "DISABLED"' <<<"$schedule_json" |
  aws scheduler update-schedule --region "$region" --cli-input-json file:///dev/stdin
aws scheduler get-schedule --region "$region" --group-name "$group" --name "$schedule" |
  jq -e --arg arn "$schedule_arn" '.Arn == $arn and .State == "DISABLED"'
aws events describe-rule --region "$region" --event-bus-name "$bus" --name "$rule" |
  jq -e --arg arn "$rule_arn" '.Arn == $arn'
aws events disable-rule --region "$region" --event-bus-name "$bus" --name "$rule"
aws events describe-rule --region "$region" --event-bus-name "$bus" --name "$rule" |
  jq -e --arg arn "$rule_arn" '.Arn == $arn and .State == "DISABLED"'
```

For every writer Lambda in the stack inventory, pass its exact unqualified function ARN. Set admission to zero,
verify the reservation, and record when you observed it. Read all the function versions, including the unpublished
version. The longest configured timeout bounds invocations admitted before the zero readback. If a function still
has an unproved invocation at five minutes, record its name and pause. Check again after its recorded timeout
has elapsed with admission held at zero. Keep the exit paused if admission changes. Missing metric samples provide
no proof of quiescence.

```bash
check_account
aws lambda put-function-concurrency --region "$region" --function-name "$function_arn" \
  --reserved-concurrent-executions 0
test "$(aws lambda get-function-concurrency --region "$region" --function-name "$function_arn" \
  --query ReservedConcurrentExecutions --output text)" = 0
fenced_at=$(date -u +%s)
timeout=$(aws lambda list-versions-by-function --region "$region" --function-name "$function_arn" --output json |
  jq -er '.Versions | select(([.[] | select(.Version=="$LATEST")] | length) == 1) | map(.Timeout) | max')
[[ $timeout =~ ^[1-9][0-9]*$ ]]
printf '%s %s %s\n' "$function_arn" "$fenced_at" "$timeout"
```

Repeat the following on readback, using the recorded values for this exact ARN.

```bash
test "$(aws lambda get-function-concurrency --region "$region" --function-name "$function_arn" \
  --query ReservedConcurrentExecutions --output text)" = 0
(( $(date -u +%s) >= fenced_at + timeout ))
```

Use the exact advisories bucket from the verified hub inventory to read `sbom/report-state.json` after the export
function has drained. A provider-confirmed missing record is clear only when the hub's `SbomExport` setting is off.
A reserved submission without an ID is unresolved. Read Inspector in the account and Region that submitted the report.

```bash
check_account
aws s3api get-object --region "$home_region" --bucket "$advisories_bucket" \
  --expected-bucket-owner "$account" --key sbom/report-state.json "$record_file"
report_id=$(jq -er 'select(.state == "started") | .reportId | select(test("^[A-Za-z0-9-]{1,128}$"))' "$record_file")
aws inspector2 get-sbom-export --region "$home_region" --report-id "$report_id" |
  jq -e --arg report "$report_id" '.reportId == $report and
    (.status == "SUCCEEDED" or .status == "FAILED" or .status == "CANCELLED")'
```

On ECS, obtain the cluster ARN and each service ARN from the exact runtime stack's resources. Check every service
response against both ARNs and set its desired count to zero. Repeat the final reads every 15 seconds until both
service and task checks pass. If a task is still running at five minutes, record its ARN and stop. Wait for it to
finish or investigate its owner and retry the reads. Leave any foreign task alone.

```bash
check_account
aws ecs describe-services --region "$region" --cluster "$cluster_arn" --services "$service_arn" |
  jq -e --arg cluster "$cluster_arn" --arg service "$service_arn" \
    '(.failures | length) == 0 and (.services | length) == 1 and
     (.services[0] | .clusterArn == $cluster and .serviceArn == $service)'
aws ecs update-service --region "$region" --cluster "$cluster_arn" --service "$service_arn" --desired-count 0
for try in {1..20}; do
  if aws ecs describe-services --region "$region" --cluster "$cluster_arn" --services "$service_arn" |
    jq -e --arg cluster "$cluster_arn" --arg service "$service_arn" \
      '(.failures | length) == 0 and (.services | length) == 1 and
       (.services[0] | .clusterArn == $cluster and .serviceArn == $service and
        .desiredCount == 0 and .runningCount == 0 and .pendingCount == 0)'; then break; fi
  [[ $try -lt 20 ]] || { printf 'Still running after five minutes: %s\n' "$service_arn" >&2; exit 1; }
  sleep 15
done
for desired in RUNNING STOPPED; do
  tasks=$(aws ecs list-tasks --region "$region" --cluster "$cluster_arn" --desired-status "$desired")
  jq -e '.taskArns | type == "array"' <<<"$tasks" >/dev/null
  jq -r '.taskArns[]' <<<"$tasks" | while IFS= read -r task; do
    for try in {1..20}; do
      if aws ecs describe-tasks --region "$region" --cluster "$cluster_arn" --tasks "$task" |
        jq -e --arg task "$task" --arg cluster "$cluster_arn" \
          '(.failures | length) == 0 and (.tasks | length) == 1 and
           (.tasks[0] | .taskArn == $task and .clusterArn == $cluster and .lastStatus == "STOPPED")'; then continue 2; fi
      sleep 15
    done
    printf 'Still running after five minutes: %s\n' "$task" >&2
    exit 1
  done
done
```

On EKS, bind the current context to the exact AWS EKS cluster ARN and the namespace UID in the setup record. Use
the existing cluster administration identity admitted to change the workloads, and the recorded UID of each
Deployment and CronJob. Suspend CronJobs first. Scale Deployments after the suspend readback. Repeat the final
reads every 15 seconds. If any writer remains unverified at five minutes, record its name and stop. Let active
Jobs finish and retry the reads. Keep the namespace and all customer resources in place during these checks.

```bash
check_account
test "$(aws eks describe-cluster --region "$region" --name "$cluster" --query cluster.arn --output text)" = "$cluster_arn"
test "$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" = \
  "$(aws eks describe-cluster --region "$region" --name "$cluster" --query cluster.endpoint --output text)"
test "$(kubectl get namespace wardensec -o jsonpath='{.metadata.uid}')" = "$namespace_uid"
# Set kind to cronjob, or deployment after all CronJobs are suspended.
test "$kind" = cronjob || test "$kind" = deployment
live=$(kubectl -n wardensec get "$kind" "$name" -o json)
test "$(jq -r .metadata.uid <<<"$live")" = "$approved_uid"
version=$(jq -er '.metadata.resourceVersion' <<<"$live")
change=$(jq -cn --arg uid "$approved_uid" --arg v "$version" --arg kind "$kind" '
  [{op:"test",path:"/metadata/uid",value:$uid},{op:"test",path:"/metadata/resourceVersion",value:$v}] +
  [if $kind=="cronjob" then {op:"add",path:"/spec/suspend",value:true}
   else {op:"replace",path:"/spec/replicas",value:0} end]')
if [[ $kind == deployment ]]; then
  kubectl -n wardensec patch "$kind" "$name" --subresource=scale --type=json -p "$change"
else
  kubectl -n wardensec patch "$kind" "$name" --type=json -p "$change"
fi
for try in {1..20}; do
  if kubectl -n wardensec get "$kind" "$name" -o json |
    jq -e --arg uid "$approved_uid" --arg kind "$kind" '.metadata.uid == $uid and
      (if $kind=="cronjob" then .spec.suspend==true and ((.status.active // [])|length)==0
       else .spec.replicas==0 and .status.observedGeneration==.metadata.generation and
         (.status.replicas // 0)==0 and (.status.readyReplicas // 0)==0 and (.status.availableReplicas // 0)==0 end)'; then break; fi
  [[ $try -lt 20 ]] || { printf 'Not verified after five minutes: %s\n' "$name" >&2; exit 1; }
  sleep 15
done
# The Pods of a running Deployment fail this check, so run it once, after the last Deployment is at zero.
read -r -p 'Is every CronJob suspended and every Deployment at zero? (yes/no) ' all_stopped
if [[ $all_stopped == yes ]]; then
  for try in {1..20}; do
    if kubectl -n wardensec get jobs,pods -o json |
      jq -e 'all(.items[]; if .kind=="Pod" then (.status.phase=="Succeeded" or .status.phase=="Failed")
        else any(.status.conditions[]?; .status=="True" and (.type=="Complete" or .type=="Failed")) end)'; then break; fi
    [[ $try -lt 20 ]] || { printf 'Jobs or Pods are still running after five minutes.\n' >&2; exit 1; }
    sleep 15
  done
fi
```

For each delivery topic recorded from the verified hub stack, use the existing topic ARN from the stack resource.
Save the message ID returned by the accepted publish. Use the recorded account administrator identity and time.

```bash
check_account
aws sns publish --region "$home_region" --topic-arn "$topic_arn" --subject 'Warden removal' \
  --message "Warden is being removed from $install by $administrator, approved $approval_time." \
  --query MessageId --output text
```

Use `aws events list-targets-by-rule --region "$region" --event-bus-name "$bus" --rule "$rule"` to identify
direct SNS delivery rules. Disable and reread those rules after the notice and the other writer checks.
Disable alarm actions at the same stage. Take each alarm name and ARN from the exact
installed stack inventory. Run these commands in that alarm's Region.

```bash
check_account
aws cloudwatch describe-alarms --region "$region" --alarm-names "$alarm" --alarm-types CompositeAlarm MetricAlarm |
  jq -e --arg arn "$alarm_arn" '[.CompositeAlarms[]?,.MetricAlarms[]?] | length == 1 and .[0].AlarmArn == $arn'
aws cloudwatch disable-alarm-actions --region "$region" --alarm-names "$alarm"
aws cloudwatch describe-alarms --region "$region" --alarm-names "$alarm" --alarm-types CompositeAlarm MetricAlarm |
  jq -e --arg arn "$alarm_arn" '[.CompositeAlarms[]?,.MetricAlarms[]?] |
    length == 1 and (.[0] | .AlarmArn == $arn and .ActionsEnabled == false)'
```

Before proceeding, reread the schedule and rule states, Lambda reservations and configured timeouts, and the runtime
workload state. Continue only with all writer controls verified against the recorded identities.

#### Restore shared EKS traffic

Run the same customer checks before changing anything and after each step. Use a workload in each affected
customer network to resolve the service names and call the APIs it uses. For load balancers, check customer
target health and keep a client connected through any Warden node registered as a target. Record results and
times. Compare target registrations, parent DNS records and customer role trust with the pre-install record.
Pause at an unread identity or failed check. These checks also apply before a signed removal deletes shared stacks.

1. **Restore AWS service routing.** Read `VpcId` from the exact hub stack and the endpoint IDs from its stack
   resources. For each ID, use `aws ec2 describe-vpc-endpoints --region "$home_region" --vpc-endpoint-ids "$endpoint"`
   and compare its ID, VPC, service and install tag with the saved stack record. Identify an alternate working
   path from each customer network before changing DNS. For each verified owned interface endpoint, one at a
   time, run `aws ec2 modify-vpc-endpoint --region "$home_region" --vpc-endpoint-id "$endpoint" --no-private-dns-enabled`.
   Wait for the exact endpoint to be available again, read back `PrivateDnsEnabled=false`, and test DNS and the
   API from the customer workloads. Keep the endpoint until cached answers and established connections have
   drained. Determine the wait from the effective DNS TTL and connection lifetime. Check ActiveConnections and
   BytesProcessed for the exact endpoint in CloudWatch. If there are no samples, use customer connection
   telemetry and workload probes to confirm the old route is idle. If a check fails, restore
   that endpoint's previous DNS setting and leave the hub in place. Check the route tables of the owned S3
   gateway endpoint separately. Keep the hub if customers still rely on its routes. Leave reused endpoints alone.
2. **Drain the owned node group.** Read `ClusterName` and `NodeGroupName` from the exact cluster stack. Match its
   `NodeGroup` resource to `aws eks describe-nodegroup`, including the node group ARN and the backing Auto
   Scaling group. Match the Kubernetes API endpoint in your kubeconfig to `aws eks describe-cluster`. Match each
   live Node UID and provider instance ID to that group. On each verified node, set
   `node.kubernetes.io/exclude-from-external-load-balancers=true` using `kubectl label node "$node" node.kubernetes.io/exclude-from-external-load-balancers=true`.
   Confirm the controller has removed the corresponding targets and that deregistration has settled. If the
   customer load balancer uses manual registration, its owner removes only the registrations whose instance ID,
   port and availability zone match the saved membership. Read the group's deregistration delay and connection
   termination attributes first. Wait for the full delay and verify the customer targets still serve traffic.
   Then cordon and drain each verified node with `kubectl cordon "$node"` and
   `kubectl drain "$node" --ignore-daemonsets`. Honor eviction and storage refusals. Recheck registrations before
   deleting the cluster stack. Leave shared controllers, access and the cluster in place.
3. **Remove the console's cluster attachment.** Match the saved chart identity and live UID of the Warden
   TargetGroupBinding and its referenced target group before removing it. Wait for the controller to remove
   its targets before deleting the console endpoint stack. Check the other target groups again. Use the same
   recorded-and-live identity comparison for the namespace and every chart object. Leave any object with a
   changed UID or unclear ownership in place.

#### Withdraw the console's delegation

If setup created a dedicated zone, read its exact ID and the four records from the address stack's `3RecordTable`
output. Ask the parent DNS owner to remove that NS record set. Query every authoritative server of the parent
with `dig +norecurse @"$server" "$zone" NS`. Record the UTC time and results. Require an authoritative negative
answer with the parent's SOA from every server. A referral, timeout, or refusal means the zone stays. Allow
the previous TTL to expire and verify that public recursive resolvers also return the parent's negative answer.

Before deleting the console endpoint stack, record the certificate's validation CNAME names and values from
`aws acm describe-certificate` on the exact stack child. After the console endpoint stack is gone, review those records with the DNS owner.
Use `aws route53 list-resource-record-sets --hosted-zone-id "$zone_id"` to read the current records.
Remove only unchanged CNAMEs created by this install that no other certificate needs. For each of those
records, put the complete live record set in a reviewed `DELETE` change. Submit the batch with
`aws route53 change-resource-record-sets --hosted-zone-id "$zone_id" --change-batch file://reviewed-delete.json`.
Wait for the change to reach `INSYNC` and list the records again. Leave records with unclear ownership in place.

For a Warden-created zone, require that only its apex NS and SOA remain and repeat the delegation check.
Then delete the zone with `aws route53 delete-hosted-zone --id "$zone_id"` and verify the exact zone ID returns
`NoSuchHostedZone`. The administrator base retains a Warden-created public zone. For a customer zone, end after the record check.

#### Fargate task definition revisions

Upgrades retain previous revisions. They run no tasks by themselves and are removed at uninstall. With the same administrator session, save the following functions in the shell used for the stack inventory. Use a private directory for this removal. Enter the exact ECS stack ARN from the signed install inventory.

```bash
ecs_revisions() {
  local status
  for status in ACTIVE INACTIVE DELETE_IN_PROGRESS; do
    aws ecs list-task-definitions --region "$home_region" --status "$status" --output json |
      jq -ec --arg s "$status" '[.taskDefinitionArns[] | {arn:.,status:$s}]' || return 1
  done
}
ecs_owned() {
  local tags
  tags=$(aws ecs list-tags-for-resource --region "$home_region" --resource-arn "$1" --output json) || return 2
  jq -e --arg i "$install" '[.tags[] | select(.key=="wardensec:install") | .value] == [$i]' <<<"$tags" >/dev/null
}
ecs_owned_revisions() {
  local families=$1 accepted=${2-} pages tags exact arn rows='[]' owner
  pages=$(ecs_revisions) || return 1
  tags=$(aws resourcegroupstaggingapi get-resources --region "$home_region" \
    --resource-type-filters ecs:task-definition --tag-filters "Key=wardensec:install,Values=$install" --output json) || return 1
  exact=$(jq -nrs --arg p "arn:aws:ecs:$home_region:$account:task-definition/" \
    --argjson f "$families" --argjson tags "$tags" '
    ([inputs[][].arn] + [$tags.ResourceTagMappingList[].ResourceARN]) | unique[] |
    select(startswith($p)) | . as $a | ltrimstr($p) | split(":") |
    select(length==2 and (.[1]|test("^[1-9][0-9]*$"))) | .[0] as $n |
    select($f | index($n)) | $a' <<<"$pages") || return 1
  while IFS= read -r arn; do
    [[ -n $arn ]] || continue
    if [[ -n $accepted && -r $accepted ]] && grep -Fxq -- "$arn" "$accepted" &&
       ! jq -es --arg a "$arn" 'add | any(.arn==$a)' <<<"$pages" >/dev/null; then continue; fi
    if ecs_owned "$arn"; then
      rows=$(jq -c --arg a "$arn" '.+[$a]' <<<"$rows") || return 1
    else
      owner=$?; [[ $owner == 1 ]] || return 1
    fi
  done <<<"$exact"
  echo "$rows"
}
ecs_snapshot() {
  local stack=$1 children families rows
  check_account || return 1
  children=$(stack_resources wardensec-ecs "$stack") || return 1
  families=$(jq -ec --arg p "arn:aws:ecs:$home_region:$account:task-definition/" '
    {"ConsoleTaskDefinition":"wardensec-console","ScannerTaskDefinition":"wardensec-scanner",
     "EgressTaskDefinition":"wardensec-egress","LaneTaskDefinition":"wardensec-lane",
     "PreviewTaskDefinition":"wardensec-preview"} as $expected |
    [.StackResourceSummaries[] | select(.ResourceType=="AWS::ECS::TaskDefinition") |
      $expected[.LogicalResourceId] as $f | .PhysicalResourceId as $a |
      if $f and ($a | startswith($p+$f+":")) and ($a | split(":") | last | test("^[1-9][0-9]*$"))
         and ($a | split("/") | last | split(":") | length==2)
      then $f else error("unverified family") end] | unique' <<<"$children") || return 1
  rows=$(ecs_owned_revisions "$families") || return 1
  jq -n --arg i "$install" --arg s "$stack" --argjson f "$families" --argjson r "$rows"     '{install:$i,stack:$s,families:$f,revisions:($r|unique)}'
}
ecs_retire_revision() {
  local arn=$1 snapshot=$2 response state p="arn:aws:ecs:$home_region:$account:task-definition/"
  check_account || return 1
  case "${arn%:*}" in
    "${p}wardensec-console"|"${p}wardensec-scanner"|"${p}wardensec-egress"|"${p}wardensec-lane"|"${p}wardensec-preview") ;;
    *) return 1 ;;
  esac
  jq -e --arg a "$arn" --arg i "$install" --arg s "$ecs_arn" --arg p "$p" '
    .install==$i and .stack==$s and (.revisions|index($a)!=null) and
    ($a|startswith($p)) and (($a|ltrimstr($p)|split(":")) as $parts |
      ($parts|length)==2 and ($parts[1]|test("^[1-9][0-9]*$")) and (.families|index($parts[0])!=null))' "$snapshot" >/dev/null || return 1
  if [[ -r $snapshot.accepted ]] && grep -Fxq -- "$arn" "$snapshot.accepted"; then return 0; fi
  state=$(aws ecs describe-task-definition --region "$home_region" --task-definition "$arn"     --query taskDefinition.status --output text) || state=UNREAD
  if [[ $state == ACTIVE ]]; then
    ecs_owned "$arn" || return 1
    response=$(aws ecs deregister-task-definition --region "$home_region" --task-definition "$arn" --output json) || return 1
    jq -e --arg a "$arn" '.taskDefinition.taskDefinitionArn==$a and .taskDefinition.status=="INACTIVE"' <<<"$response" >/dev/null || return 1
    state=INACTIVE
  fi
  if [[ $state == INACTIVE || $state == UNREAD ]]; then
    ecs_owned "$arn" || return 1
    response=$(aws ecs delete-task-definitions --region "$home_region" --task-definitions "$arn" --output json) || return 1
    jq -e --arg a "$arn" --arg state "$state" '
      ((.failures|length)==0 and [.taskDefinitions[].taskDefinitionArn]==[$a]) or
      ($state=="UNREAD" and (.taskDefinitions|length)==0 and [.failures[]|[.arn,.reason]]==[[$a,"MISSING"]])' <<<"$response" >/dev/null || return 1
  else
    [[ $state == DELETE_IN_PROGRESS ]] || return 1
  fi
  printf '%s\n' "$arn" >> "$snapshot.accepted"
}
ecs_verify_gone() {
  local snapshot=$1 families candidates pages left
  check_account || return 1
  families=$(jq -ec --arg i "$install" --arg s "$ecs_arn" 'select(.install==$i and .stack==$s) | .families' "$snapshot") || return 1
  candidates=$(ecs_owned_revisions "$families" "$snapshot.accepted") || return 1
  pages=$(ecs_revisions) || return 1
  left=$(jq -nrs --argjson owned "$candidates" --slurpfile plan "$snapshot" --rawfile accepted "$snapshot.accepted" '
    [inputs[][].arn] as $live | ($accepted|split("\n")) as $done |
    (($owned + $plan[0].revisions)|unique) |
    map(. as $a | select(($done|index($a))==null or ($live|index($a))!=null))' <<<"$pages") || return 1
  jq -e 'length==0' <<<"$left" >/dev/null || {
    jq -r '.[] | "Still unresolved: "+.' <<<"$left" >&2; return 1;
  }
}
```

Before stack removal, run `read -r -p 'Exact ECS stack ARN: ' ecs_arn`, then `ecs_snapshot "$ecs_arn" > revisions.json`, and review the five families against the signed plan. Save this file with the stack inventory. After deleting the workload stacks, use the following commands in that same directory. If a write fails, the printed command retries only that approved ARN after the access or workload issue is resolved.

```bash
touch revisions.json.accepted
approved=$(jq -er '[.revisions[]] | join("\n")' revisions.json)
while IFS= read -r arn; do
  [[ -n $arn ]] || continue
  ecs_retire_revision "$arn" revisions.json || { printf 'Retry: ecs_retire_revision %q revisions.json\n' "$arn" >&2; exit 1; }
done <<<"$approved"
ecs_verify_gone revisions.json
```

Repeat `ecs_verify_gone revisions.json` until the approved revisions are absent. It checks ACTIVE, INACTIVE and DELETE_IN_PROGRESS, exact families, install tags and accepted deletions. Keep the removal open while ECS lists an owned revision, even if deletion was accepted. A pending revision can remain while a task or deployment still references it. An unread status or an unconfirmed deletion remains unresolved.

#### Read deploy authority

A stack with a CloudFormation role still uses that role when an administrator requests deletion. The Warden deploy
role normally has no grants. A serial deploy role can retain its time-limit policy (`DeployFusePolicy`).
Check it against the base stack and look for an outstanding deploy window.

While `wardensec-gate-sweep` is enabled, it runs hourly. Once an unowned policy for this hosting is visible in IAM,
its next run requests a detach, pages the install administrator, and raises an alarm. Each run repeats
that response while a full IAM read still shows the policy without a live lease and its matching record. A policy
for the other hosting requires administrator reconciliation. A failed sweep or notification needs follow-up in the install service logs.

The release bucket holds the deployment journal at `deploy-window.json`. Uninstall freezes it before recording the
object versions approved for removal. Keep the original administrator workstation and its local removal journal.
If uninstall stops after it has disabled the schedule and set the install service's Lambda concurrency to zero, **resume
`warden uninstall` on that workstation**. The hourly cleanup has stopped. The administrator's removal reads the
deploy role again, detaches orphaned policies, and verifies cleanup before removing the deploy policies. An
unconfirmed IAM write keeps its marker. With the shared journal active, the last marker is released only after two
complete reads confirm the role is idle across the 60-second deployment window settle. The journal requires at least
61 seconds between its S3 server-time bounds to account for whole-second precision. A conditional write after the
first read supplies its bound. A conditional write before the second read supplies the second bound.

```bash
check_account
read -r -p 'Exact base stack ARN: ' base_arn
read -r -p 'Recorded sign-in stack ARN: ' sign_in_arn
read -r -p 'Exact base deploy stack ARN: ' base_deploy_arn
deploy_role=$(stack_child wardensec-base "$base_arn" DeployRole AWS::IAM::Role)
case "$deploy_role" in
  Wardensec-Deploy) serial=no ;;
  Wardensec-DeployV2) serial=yes ;;
  *) exit 1 ;;
esac
role_arn="arn:aws:iam::${account}:role/$deploy_role"
hosting=$(stack_read wardensec-base "$base_arn" | jq -er '[.Parameters[] | select(.ParameterKey=="Hosting").ParameterValue] | select(length==1) | first')
case "$hosting" in
  ecs) deploy_policy_prefix=Wardensec-Deploy-Ecs- ;;
  eks) deploy_policy_prefix=Wardensec-Deploy- ;;
  *) exit 1 ;;
esac
aws iam get-role --region "$home_region" --role-name "$deploy_role" --output json |
  jq -e --arg arn "$role_arn" '.Role | select(.Arn == $arn) | {Arn, RoleId, PermissionsBoundary}'
aws iam list-role-tags --region "$home_region" --role-name "$deploy_role"
aws iam list-attached-role-policies --region "$home_region" --role-name "$deploy_role"
aws iam list-role-policies --region "$home_region" --role-name "$deploy_role"
stack_resources wardensec-base-deploy "$base_deploy_arn"
```

Keep the role ID and managed policy ARNs in the record. Compare the policies and the role's trust and boundary with
the installed release before opening a window. If the deploy role has a lease or grant that you did not open, stop.
Leave the administrator stacks (`wardensec-base`, `wardensec-base-deploy`, `wardensec-boundaries`,
`wardensec-base-sign-in` and, on v2, `wardensec-release-foundation`) in place while any workload depends on them.

If all signing keys are lost, continue under the recorded account administrator decision. A working signing key is
not required for this path. In an organization, have the management account administrator confirm the approved
removal window permits the listed operations. Stop on a policy refusal. Freeze other changes and writers first.
Use one operator and one stack operation at a time. Never overlap a signed uninstall or another deploy window.

On v2, the foundation owns the versioned bucket and `deploy-window.json`. Use the original `SetupCustodianArn`
session for the foundation. For an assumed role, match its IAM role ARN including the path. Save a private,
durable copy of the following records. A changed or unbound admission, unresolved window, lost record or
unreadable resource stops this procedure. Retain the foundation and all evidence in that case.

```bash
umask 077
read -r -p 'Private absolute directory for this removal: ' evidence
[[ $evidence == /* && -d $evidence ]]
read -r -p 'Recorded deploy role ID: ' role_id
check_role() {
  aws iam get-role --region "$home_region" --role-name "$deploy_role" --output json |
    jq -e --arg id "$role_id" --arg arn "$role_arn" '
      .Role | select(.RoleId == $id and .Arn == $arn)'
}
check_role >/dev/null
release_bucket="wardensec-release-${account}-${install}"
store=(--region "$home_region" --bucket "$release_bucket" --expected-bucket-owner "$account")
journal="$evidence/deploy-window.json"
if [[ $serial == yes ]]; then
  read -r -p 'Exact release foundation stack ARN: ' foundation_arn
  [[ $(stack_child wardensec-release-foundation "$foundation_arn" ReleaseBucket AWS::S3::Bucket) == "$release_bucket" ]]
  stack_read wardensec-release-foundation "$foundation_arn" |
    jq -e 'select(.RoleARN == null) | .Parameters[] | select(.ParameterKey=="SetupCustodianArn")'
  admission=$(stack_read wardensec-base "$base_arn" | jq -er --arg arn "$role_arn" '
    select(.RoleARN==null and any(.Outputs[]; .OutputKey=="DeployRoleArn" and .OutputValue==$arn)) |
    [.Parameters[] | select(.ParameterKey=="DeployJournalVersion").ParameterValue] |
    select(length==1) | first | select(length>0)')
  aws s3api get-object "${store[@]}" --key deploy-window.json --version-id "$admission" \
    "$evidence/admission.json" > "$evidence/admission-meta.json"
  aws s3api get-object "${store[@]}" --key deploy-window.json "$journal" > "$evidence/head.json"
  journal_version=$(jq -er '.VersionId | select(type=="string" and length>0)' "$evidence/head.json")
  journal_etag=$(jq -er '.ETag | select(type=="string" and length>0)' "$evidence/head.json")
  node --input-type=module - "$account" "$home_region" "$install" "$role_arn" "$role_id" "$admission" "$evidence" <<'JS'
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
const [account, region, install, arn, id, admission, dir] = process.argv.slice(2);
const hash = fields => createHash("sha256").update(JSON.stringify(fields)).digest("hex");
const read = name => JSON.parse(readFileSync(dir + "/" + name, "utf8"));
const initial = read("admission.json"), head = read("deploy-window.json");
const scope = hash(["aws", account, region, install]);
assert.equal(read("admission-meta.json").VersionId, admission);
assert.equal(initial.protocol, 2);
assert.equal(initial.previous, null);
assert.equal(initial.phase, "admitted");
assert.equal(initial.scope, scope);
assert.equal(initial.role, hash(["2", arn, scope]));
assert.ok([2, 3].includes(head.protocol));
assert.equal(head.initialVersion, head.protocol === 3 ? Buffer.from(admission).toString("base64url") : admission);
assert.equal(head.scope, scope);
assert.equal(head.role, hash(["2", arn, id]));
assert.ok(["admitted", "released"].includes(head.phase));
assert.equal(head.pending, null);
assert.equal(head.lease, null);
assert.equal(head.frozen, null);
assert.deepEqual(head.claims, []);
assert.equal(head.baseUpdate, undefined);
JS
  if jq -e '.protocol==3 and .phase=="released"' "$journal" >/dev/null; then
    receipt=$(jq -er '.final | select(test("^[0-9a-f]{64}$"))' "$journal")
    aws s3api get-object "${store[@]}" --key "gate/window-receipts/$receipt" "$evidence/terminal" --output json |
      jq -e '.VersionId != null and .VersionId != "null"'
    [[ $(sha256sum < "$evidence/terminal" | cut -d' ' -f1) == "$receipt" ]]
  fi
fi
journal_unchanged() {
  [[ $serial == yes ]] || return 0
  aws s3api head-object "${store[@]}" --key deploy-window.json --output json |
    jq -e --arg version "$journal_version" --arg etag "$journal_etag" '
      .VersionId==$version and .ETag==$etag' >/dev/null
}
```

The manual windows below use the administrator's removal record. Keep the idle journal and its receipts intact
until the release stack is gone. If a read changes, stop and reconcile the original operation before proceeding.

#### Remove in dependency order

| In-account stack | Before or after its delete |
| --- | --- |
| `wardensec-member-audit-<region>` | One for each Region in the hub's `RegionalAuditRegions`. Delete these first, each in its own Region. |
| `wardensec-defend-cluster-<cluster>` | EKS with Defend only, one for each protected cluster, in that cluster's Region. Verify that all holds are clear, then delete it before the Defend stacks. |
| `wardensec-edge` | Verify the recorded firewall and load balancer, disable protection through the console endpoint stack, then delete the stack. Keep access logs. |
| `wardensec-address` | Save the zone ID and delegation records. Delete the retained empty zone only after the parent delegation and cached answers are gone. |
| `wardensec-cluster` | Wait for the cluster owner to confirm that traffic has drained from the owned node group. Leave the stack in place until confirmed. Remove the cluster stack and its Defend access entry before the Defend roles. Keep the customer cluster, administrator access entries, retained OIDC provider and Pod Identity agent. |
| `wardensec-member-defend` | Present only where Defend was installed. Leave the stack in place if a hold is unresolved or its status is unreadable. |
| `wardensec-defend` | Verify that all holds are clear. On EKS, check for and remove the cluster rule that references the verifier group before deleting its network. |
| `wardensec-hub-global` | Check in us-east-1. |
| `wardensec-hub` | Save the `FirstNoticeBucket` and `LedgerLogGroup` identities. Restore shared private DNS and verify customer reachability first. Keep locked buckets and the ledger key and alias. The signing profile remains as a canceled record. Check the ledger log group, other retained buckets and secrets key after the stack settles. |
| `wardensec-ecs` | Use ECS and Scheduler to verify that the owned tasks and schedules have stopped. Leave the stack in place if that state is unreadable. Record the approved revision inventory before deleting this stack. After its tasks and interfaces are gone, [retire the revisions](#fargate-task-definition-revisions). Keep the inactive cluster record and account service-linked role. |
| `wardensec-gate` | Preserve the release receipt evidence. Keep the stack if using the signed uninstall's receipt cleanup. |
| `wardensec-applier` | Record `DeploymentCustodianArn`, `DeploymentArtifacts` and `ApplierJournal`. Preserve their evidence before removing the function and roles. Keep the buckets until the last window closes. |
| `wardensec-release` | Empty the approved repositories. On a legacy estate also empty its versioned bucket. On a fresh v2 estate keep the foundation bucket and journal through verified terminal readback. |
| `wardensec-base-deploy` | On legacy installs, remove here after confirming all dependent stacks are gone and the deploy role has no attached or inline policies. On v2, defer removal until the base stack and its deploy role are gone. |
| `wardensec-boundaries` | Remove after the workloads and the last deploy window. Verify the recorded IDs of the owned wardensec-trail bus and wardensec-log-delivery policy. This stack removes them along with the saved queries and workload boundaries. The default bus policy is outside this removal. |
| `wardensec-base-sign-in` | After the boundaries and before the base, delete the approved stack ARN and verify its recorded web ACL is gone. |
| `wardensec-base` | Remove after the workload stacks. On v2, [freeze the journal and detach the time limit](#freeze-the-serial-journal-before-deleting-the-base) first. Keep the ledger key and its alias. Verify the recorded firewall and owned Fargate VPC are gone, then remove the retained sign-in pool. |
| `wardensec-release-foundation` | Fresh v2 only. Remove last, after the journal is frozen and both `wardensec-base` and `wardensec-base-deploy` are gone. [Enter final drain custody](#drain-the-release-foundation), empty the approved versions, and verify the bucket is empty before deleting the stack. |

For each stack in the table, finish its prerequisites before starting its delete. The following sequence is for a
single ready stack. It only uses the installed managed policies, while the selected stack is deleting. Keep the
terminal open and wait for AWS to settle before closing the window. If the session ends while AWS is deleting,
resume with the saved stack and role identities and close the same window after the delete settles.

For a role-backed delete, record the role ID from the previous section. Compare the currently installed managed
policy versions with the installed release before using these commands. Supply the saved exact stack ARN. For a
stack without a service role, the same sequence uses the administrator's CloudFormation session.

```bash
check_account
read -r -p 'Verified stack name: ' stack_name
read -r -p 'Recorded exact stack ARN: ' stack_arn
case "$stack_name" in
  wardensec-edge|wardensec-address|wardensec-member-defend|wardensec-defend|wardensec-cluster|wardensec-hub-global|wardensec-hub|wardensec-ecs|wardensec-gate|wardensec-applier|wardensec-release|wardensec-base-deploy|wardensec-boundaries|wardensec-base-sign-in|wardensec-base|wardensec-release-foundation) ;;
  wardensec-member-audit-*|wardensec-defend-cluster-*) ;;
  *) exit 1 ;;
esac
state=$(stack_read "$stack_name" "$stack_arn")
region=$home_region
[[ $stack_name != wardensec-member-audit-* ]] || region=${stack_name#wardensec-member-audit-}
[[ $stack_name != wardensec-defend-cluster-* ]] || region=$(cut -d: -f4 <<<"$stack_arn")
[[ $stack_name != wardensec-hub-global ]] || region=us-east-1
status=$(jq -er .StackStatus <<<"$state")
role=$(jq -r '.RoleARN // ""' <<<"$state")
case "$stack_name" in
  wardensec-base|wardensec-base-deploy|wardensec-boundaries|wardensec-base-sign-in|wardensec-applier) [[ -z $role ]] ;;
  wardensec-release-foundation) [[ -z $role && $serial == yes && $stack_arn == "$foundation_arn" ]] ;;
  *) [[ $role == "$role_arn" ]] ;;
esac
[[ $status != DELETE_COMPLETE && $status != DELETE_IN_PROGRESS ]]
case "$status" in
  CREATE_COMPLETE|ROLLBACK_COMPLETE|UPDATE_COMPLETE|UPDATE_ROLLBACK_COMPLETE|UPDATE_ROLLBACK_FAILED|DELETE_FAILED) ;;
  *) exit 1 ;;
esac
```

For `DELETE_FAILED`, first read the failure with
`aws cloudformation describe-stack-events --region "$region" --stack-name "$stack_arn"`. Correct the named failure
and repeat the checks. For `DELETE_IN_PROGRESS`, skip the
delete. Wait for the original ARN and then close the recorded window. For `DELETE_COMPLETE`, skip the delete and
close a window only if this removal opened it.

For a role-backed stack, open the window immediately before the delete. Record the stack ARN, role ID and policy
ARNs in your removal record before attaching anything. The same account administrator closes the window. The session needs permission to pass the recorded deploy
role to CloudFormation, to tag this role, and to attach and detach its recorded managed policies.

On v2 the hosting-specific time limit stays attached. Verify that only this role uses it and the default
is an expired deny. The administrator needs permission to create a temporary policy version, restore the
prior default and remove that temporary version. Review the document and record both version IDs. Only
the deadline changes. If no version slot is free or the limit is missing, stop for reconciliation. Never
detach the time limit while grants are attached. A deadline expiring during an operation requires a fresh
review of that same operation and its state before extending the deadline.

```bash
window_policies() {
  local key suffix policy
  local keys=(DeployPolicy1 DeployPolicy2 DeployPolicy3 DeployPolicy4 DeployPolicy5 DeployPolicy6)
  if [[ $stack_name == wardensec-defend || $stack_name == wardensec-member-defend ]]; then
    keys+=(DeployPolicyDefend1)
    if [[ $hosting == eks ]]; then keys+=(DeployPolicyDefend2); fi
  fi
  policies=()
  for key in "${keys[@]}"; do
    case "$key" in
      DeployPolicyDefend1) suffix=Defend-1 ;;
      DeployPolicyDefend2) suffix=Defend-2 ;;
      *) suffix=${key#DeployPolicy} ;;
    esac
    policy=$(stack_child wardensec-base-deploy "$base_deploy_arn" "$key" AWS::IAM::ManagedPolicy)
    [[ $policy == "arn:aws:iam::${account}:policy/${deploy_policy_prefix}$suffix" ]]
    policies+=("$policy")
  done
}
managed() {
  aws iam list-attached-role-policies --region "$home_region" --role-name "$deploy_role" --output json |
    jq -ce '.AttachedPolicies | map(.PolicyArn) | sort'
}
idle_role() {
  check_role >/dev/null
  aws iam list-role-tags --region "$home_region" --role-name "$deploy_role" --output json |
    jq -e '(.Tags // []) | all(.Key | startswith("wardensec:window:") | not)'
  aws iam list-role-policies --region "$home_region" --role-name "$deploy_role" --output json |
    jq -e '.PolicyNames == []'
  managed | jq -e --argjson idle "$idle" '. == $idle'
}
idle='[]'
if [[ $role == "$role_arn" ]]; then
  check_account
  journal_unchanged
  if [[ $serial == yes ]]; then
    fuse=$(stack_child wardensec-base-deploy "$base_deploy_arn" DeployFusePolicy AWS::IAM::ManagedPolicy)
    [[ $fuse == "arn:aws:iam::${account}:policy/${deploy_policy_prefix}Fuse" ]]
    idle=$(jq -cn --arg f "$fuse" '[$f]')
    aws iam list-role-tags --region "$home_region" --role-name "$deploy_role" --output json |
      jq -e --arg id "$install" '(.Tags | map({key:.Key,value:.Value}) | from_entries) |
        .product=="wardensec" and .["wardensec:install"]==$id'
  fi
  idle_role
  window_policies
  for policy in "${policies[@]}"; do
    version=$(aws iam get-policy --region "$home_region" --policy-arn "$policy" --query Policy.DefaultVersionId --output text)
    aws iam get-policy-version --region "$home_region" --policy-arn "$policy" --version-id "$version" --output json
  done
  nonce=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
  [[ $nonce =~ ^[0-9a-f]{16}$ ]]
  token="wardensec-$nonce"
  marker_value="$region $stack_name $token $install $stack_arn"
  marker_hash=$(printf '%s' "$marker_value" | sha256sum)
  marker_key="wardensec:window:stack:${marker_hash:0:16}"
  lease_key="wardensec:window:admin:$nonce"
  expires=$(( $(date +%s) + 3600 )) # The hub and Defend deletes can each take over 20 minutes.
  printf 'Record policy ARNs, keys, marker value and expiry:\n%s\n' \
    "${policies[@]}" "$marker_key" "$marker_value" "$lease_key" "$expires"
  read -r -p 'Type the window token to confirm that you saved this record: ' confirm_window
  [[ $confirm_window == "$token" ]]
  idle_role
  journal_unchanged
  if [[ $serial == yes ]]; then
    fuse_args=(--region "$home_region" --policy-arn "$fuse")
    prior=$(aws iam get-policy "${fuse_args[@]}" --output json |
      jq -er '.Policy | select(.AttachmentCount==1 and .PermissionsBoundaryUsageCount==0).DefaultVersionId')
    limit=$(date -u -d "@$expires" '+%Y-%m-%dT%H:%M:%SZ')
    read -r -p 'Policy language version from the approved DeployFusePolicy template: ' language
    document=$(aws iam get-policy-version "${fuse_args[@]}" --version-id "$prior" --output json |
      jq -ce --arg limit "$limit" --arg language "$language" '
        .PolicyVersion | select(.IsDefaultVersion).Document |
        .Statement[0].Condition.DateGreaterThan["aws:CurrentTime"] as $old |
        select(($old|fromdateiso8601) < now and . == {Version:$language,Statement:[
          {Sid:"FuseTime",Effect:"Deny",Action:"*",Resource:"*",Condition:{DateGreaterThan:{"aws:CurrentTime":$old}}},
          {Sid:"FuseMissing",Effect:"Deny",Action:"*",Resource:"*",Condition:{Null:{"aws:CurrentTime":"true"}}}
        ]}) | .Statement[0].Condition.DateGreaterThan["aws:CurrentTime"]=$limit')
    printf '%s\n' "$fuse" "$prior" "$document" | tee "$evidence/$nonce-limit"
    read -r -p 'Type the reviewed deadline in UTC: ' confirm_limit
    [[ $confirm_limit == "$limit" && $(date +%s) -lt $expires ]]
    idle_role
    temporary=$(aws iam create-policy-version "${fuse_args[@]}" --policy-document "$document" --set-as-default \
      --output json | jq -er '.PolicyVersion | select(.IsDefaultVersion).VersionId')
    printf '%s\n' "$temporary" >> "$evidence/$nonce-limit"
    aws iam get-policy-version "${fuse_args[@]}" --version-id "$temporary" --output json |
      jq -e --argjson doc "$document" '.PolicyVersion | .IsDefaultVersion and .Document==$doc'
  fi
  tags=$(jq -cn --arg marker "$marker_key" --arg value "$marker_value" --arg lease "$lease_key" \
    --arg expiry "$expires" '[{Key:$marker,Value:$value},{Key:$lease,Value:$expiry}]')
  aws iam tag-role --region "$home_region" --role-name "$deploy_role" --tags "$tags"
  for policy in "${policies[@]}"; do
    check_role >/dev/null
    journal_unchanged
    [[ $(date +%s) -lt $expires ]]
    aws iam attach-role-policy --region "$home_region" --role-name "$deploy_role" --policy-arn "$policy"
  done
  sleep 10
  managed | jq -e --argjson idle "$idle" --args '. == (($idle + $ARGS.positional) | sort)' "${policies[@]}"
fi
```

Immediately before deletion compare the live stack children to the saved list. Resolve a replacement, unread
child, retained object or shared dependency before proceeding. The base stacks must be roleless. AWS receives the
stack ARN and the observed role, never just the stack name.

```bash
check_account
case "$stack_name" in wardensec-base|wardensec-base-deploy|wardensec-boundaries|wardensec-base-sign-in|wardensec-release-foundation|wardensec-applier) [[ -z $role ]] ;; esac
if [[ $stack_name == wardensec-boundaries ]]; then
  bus=$(stack_child wardensec-boundaries "$stack_arn" TrailBus AWS::Events::EventBus)
  [[ $bus == wardensec-trail || $bus == "arn:aws:events:$home_region:$account:event-bus/wardensec-trail" ]]
  log_policy=$(stack_child wardensec-boundaries "$stack_arn" DeliveryPolicy AWS::Logs::ResourcePolicy)
  [[ $log_policy == wardensec-log-delivery ]]
  aws events describe-event-bus --region "$home_region" --name wardensec-trail --output json |
    jq -e --arg arn "arn:aws:events:$home_region:$account:event-bus/wardensec-trail" --arg sid "WardensecTrailForward$install" --arg deny "WardensecTrailDeny$install" '
      .Arn==$arn and (((.Policy // "{\"Statement\":[]}")|fromjson|.Statement) | all(.[]; .Sid==$sid or .Sid==$deny))' >/dev/null
fi
state=$(stack_read "$stack_name" "$stack_arn")
jq -e --arg role "$role" --arg status "$status" '(.RoleARN // "") == $role and .StackStatus == $status' <<<"$state"
stack_resources "$stack_name" "$stack_arn"
read -r -p 'If the live children match, type the exact stack ARN to delete: ' confirm
[[ $confirm == "$stack_arn" ]]
role_option=()
if [[ -n $role ]]; then
  check_role >/dev/null
  [[ $(date +%s) -lt $expires ]]
  aws iam list-role-tags --region "$home_region" --role-name "$deploy_role" --output json |
    jq -e --arg marker "$marker_key" --arg value "$marker_value" --arg lease "$lease_key" --arg expiry "$expires" '
      [.Tags[] | select(.Key | startswith("wardensec:window:"))] |
      length == 2 and any(.Key == $marker and .Value == $value) and any(.Key == $lease and .Value == $expiry)'
  journal_unchanged
  role_option=(--role-arn "$role" --client-request-token "$token")
fi
if [[ $stack_name == wardensec-release ]]; then
  [[ $stack_arn == "$release_arn" ]]
  release_empty
fi
if [[ $serial == yes && $stack_name == wardensec-base ]]; then
  [[ $stack_arn == "$base_arn" ]]
  journal_unchanged
  jq -e '.phase=="frozen"' "$evidence/frozen.json"
  [[ $(jq -er .VersionId "$evidence/freeze-meta.json") == "$journal_version" ]]
  idle='[]'
  idle_role
fi
if [[ $serial == yes && $stack_name == wardensec-base-deploy ]]; then
  [[ $stack_arn == "$base_deploy_arn" ]]
  stack_read wardensec-base "$base_arn" | jq -e '.StackStatus=="DELETE_COMPLETE"'
fi
if [[ $stack_name == wardensec-release-foundation ]]; then
  verify_drain
  aws s3api list-object-versions "${store[@]}" --max-keys 1 --no-paginate --output json |
    jq -e '.IsTruncated == false and ((.Versions // []) + (.DeleteMarkers // []) | length == 0)'
fi
if [[ $(jq -r '.EnableTerminationProtection // false' <<<"$state") == true ]]; then
  aws cloudformation update-termination-protection --region "$region" --stack-name "$stack_arn" \
    --no-enable-termination-protection --output json |
    jq -e --arg arn "$stack_arn" '.StackId == $arn'
fi
stack_read "$stack_name" "$stack_arn" |
  jq -e --arg role "$role" --arg status "$status" '
    (.RoleARN // "") == $role and .StackStatus == $status and (.EnableTerminationProtection // false) == false'
aws cloudformation delete-stack --region "$region" --stack-name "$stack_arn" "${role_option[@]}"
if aws cloudformation wait stack-delete-complete --region "$region" --stack-name "$stack_arn" &&
  stack_read "$stack_name" "$stack_arn" | jq -e '.StackStatus == "DELETE_COMPLETE"'; then
  printf 'Deleted %s\n' "$stack_name"
else
  printf 'Not deleted yet. Keep this shell open, wait for AWS to settle, then close the window below.\n' >&2
fi
```

For a role-backed operation only, close its window before continuing, including after a settled failure. After a lost session, restore the
variables from the removal record, including the marker and lease keys and values. Recheck the original ARN and its
operation events. If a delete was submitted, wait for the terminal event for your token. If AWS is still deleting
or its status is unread, keep the window open. After any interruption, verify the role has returned to its recorded idle state and the original time limit is back.

```bash
check_account
check_role >/dev/null
stack_read "$stack_name" "$stack_arn" |
  jq -e '.StackStatus | test("_COMPLETE$|_FAILED$")'
aws iam list-role-tags --region "$home_region" --role-name "$deploy_role" --output json |
  jq -e --arg marker "$marker_key" --arg value "$marker_value" --arg lease "$lease_key" --arg expiry "$expires" '
    [.Tags[] | select(.Key | startswith("wardensec:window:"))] |
    length == 2 and any(.Key == $marker and .Value == $value) and any(.Key == $lease and .Value == $expiry)'
window_policies
managed | jq -e --argjson idle "$idle" --args '
  (. - ($ARGS.positional + $idle) | length == 0) and (($idle - .) | length == 0)' "${policies[@]}"
for policy in "${policies[@]}"; do
  check_role >/dev/null
  if aws iam list-attached-role-policies --region "$home_region" --role-name "$deploy_role" --output json |
    jq -e --arg policy "$policy" '.AttachedPolicies | any(.PolicyArn == $policy)'; then
    aws iam detach-role-policy --region "$home_region" --role-name "$deploy_role" --policy-arn "$policy"
  fi
done
managed | jq -e --argjson idle "$idle" '. == $idle'
aws iam list-role-policies --region "$home_region" --role-name "$deploy_role" --output json |
  jq -e '.PolicyNames == []'
check_role >/dev/null
if [[ $serial == yes ]]; then
  [[ $(aws iam get-policy "${fuse_args[@]}" --query Policy.DefaultVersionId --output text) == "$temporary" ]]
  aws iam set-default-policy-version "${fuse_args[@]}" --version-id "$prior"
  [[ $(aws iam get-policy "${fuse_args[@]}" --query Policy.DefaultVersionId --output text) == "$prior" ]]
  aws iam delete-policy-version "${fuse_args[@]}" --version-id "$temporary"
fi
aws iam untag-role --region "$home_region" --role-name "$deploy_role" --tag-keys "$marker_key" "$lease_key"
aws iam list-role-tags --region "$home_region" --role-name "$deploy_role" --output json |
  jq -e '(.Tags // []) | all(.Key | startswith("wardensec:window:") | not)'
```

For the console endpoint stack, complete this protection update before its delete. Use the approved stack ARNs and the
same six verified deploy policies and window procedure above. Save the recorded ACL ID and load balancer ARN for
the independent read after each owning stack is gone.

```bash
check_account
[[ $stack_name == wardensec-edge && $role == "$role_arn" ]]
edge_arn=$stack_arn
read -r -p 'Recorded load balancer ARN: ' saved_alb
read -r -p 'Recorded regional web ACL ARN: ' saved_acl
verify_edge_pair() {
  local physical attached prefix
  [[ $(stack_child wardensec-edge "$edge_arn" Alb AWS::ElasticLoadBalancingV2::LoadBalancer) == "$saved_alb" ]] || return 1
  prefix="arn:aws:elasticloadbalancing:${home_region}:${account}:loadbalancer/app/wardensec-${install}-e"
  [[ $saved_alb == "$prefix"* && ${saved_alb#"$prefix"} =~ ^[1-9][0-9]{0,11}/[a-f0-9]{16}$ ]] || return 1
  physical=$(stack_child wardensec-base-sign-in "$sign_in_arn" WebAcl AWS::WAFv2::WebACL) || return 1
  IFS='|' read -r acl_name acl_id acl_scope <<<"$physical"
  [[ $acl_name == wardensec-edge && $acl_scope == REGIONAL && $saved_acl == "arn:aws:wafv2:${home_region}:${account}:regional/webacl/wardensec-edge/${acl_id}" ]] || return 1
  attached=$(aws wafv2 get-web-acl-for-resource --region "$home_region" --resource-arn "$saved_alb" --query WebACL.ARN --output text) || return 1
  [[ $attached == "$saved_acl" ]]
}
verify_edge_pair
protection() {
  aws elbv2 describe-load-balancer-attributes --region "$home_region" --load-balancer-arn "$saved_alb" --output json |
    jq -er '[.Attributes[] | select(.Key=="deletion_protection.enabled").Value] | select(length==1) | first'
}
before=$(protection)
[[ $before == true || $before == false ]]
if [[ $before == true ]]; then
  state=$(stack_read wardensec-edge "$edge_arn")
  jq -e --arg role "$role_arn" '.RoleARN==$role and any(.Parameters[]; .ParameterKey=="EdgeDeletionProtection" and .ParameterValue=="on")' <<<"$state" >/dev/null
  params=$(jq -ce '[.Parameters[] | if .ParameterKey=="EdgeDeletionProtection" then {ParameterKey,ParameterValue:"off"} else {ParameterKey,UsePreviousValue:true} end]' <<<"$state")
  made=$(aws cloudformation create-change-set --region "$home_region" --stack-name "$edge_arn" \
    --change-set-name "wd-unprotect-$nonce" --change-set-type UPDATE --use-previous-template --role-arn "$role_arn" \
    --capabilities CAPABILITY_NAMED_IAM --parameters "$params" --output json)
  cs=$(jq -er --arg arn "$edge_arn" 'select(.StackId==$arn).Id' <<<"$made")
  aws cloudformation wait change-set-create-complete --region "$home_region" --stack-name "$edge_arn" --change-set-name "$cs"
  aws cloudformation describe-change-set --region "$home_region" --stack-name "$edge_arn" --change-set-name "$cs" \
    --include-property-values --output json | jq -e --arg arn "$edge_arn" --arg cs "$cs" --arg lb "${saved_alb%/*}" '
    select(.StackId==$arn and .ChangeSetId==$cs and .ExecutionStatus=="AVAILABLE" and (.Changes|length)==1)
    | .Changes[0].ResourceChange | select(.LogicalResourceId=="Alb" and .ResourceType=="AWS::ElasticLoadBalancingV2::LoadBalancer" and .Action=="Modify" and .Replacement=="False")
    | (.BeforeContext|fromjson) as $b | (.AfterContext|fromjson) as $a
    | ($b.Properties.Name==($lb|split("/")|last)) and
      ([$b.Properties.LoadBalancerAttributes[] | select(.Key=="deletion_protection.enabled").Value]==["true"]) and
      (($b | (.Properties.LoadBalancerAttributes[] | select(.Key=="deletion_protection.enabled").Value)="false")==$a)'
  verify_edge_pair
  check_role >/dev/null
  [[ $(date +%s) -lt $expires ]]
  journal_unchanged
  aws cloudformation execute-change-set --region "$home_region" --stack-name "$edge_arn" --change-set-name "$cs" --client-request-token "$token"
  aws cloudformation wait stack-update-complete --region "$home_region" --stack-name "$edge_arn"
fi
[[ $(protection) == false ]]
```

Close this window with the block above. Then select `wardensec-edge` again, open a new window and delete the stack.
The update changed the stack's status, and the delete needs its own request token.

After the console endpoint stack is deleted, an exact load balancer read must return `LoadBalancerNotFound`. Its association ends with it.
After the boundaries stack removes the pool association and the sign-in stack removes the web ACL, the exact WAF read
must return `WAFNonexistentItemException`. An access refusal or a successful read leaves removal open.

```bash
check_account
gone() {
  local want=$1 out
  shift
  if out=$("$@" 2>&1); then printf 'Still present\n' >&2; return 1; fi
  [[ $out == *"($want)"* ]] || { printf '%s\n' "$out" >&2; return 1; }
}
gone LoadBalancerNotFound aws elbv2 describe-load-balancers --region "$home_region" --load-balancer-arns "$saved_alb"
aws wafv2 list-resources-for-web-acl --region "$home_region" --web-acl-arn "$saved_acl" --resource-type APPLICATION_LOAD_BALANCER --output json |
  jq -e --arg alb "$saved_alb" '(.ResourceArns|type)=="array" and (.ResourceArns|index($alb))==null'
```

After the sign-in stack is deleted, run:

```bash
gone WAFNonexistentItemException aws wafv2 get-web-acl --region "$home_region" --name "$acl_name" --id "$acl_id" --scope REGIONAL
```

Use the exact retained `UserPool` ID from the original base stack after its deletion. The Cognito console can
deactivate deletion protection and delete the pool in one confirmation. Check the account, Region and pool ID.
If the pool is absent, record that. Keep the access-log bucket as the console access record. [User pool deletion protection](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-deletion-protection.html)

```bash
check_account
read -r -p 'Recorded UserPool ID: ' pool
[[ $pool == "${home_region}_"* ]]
[[ $(stack_child wardensec-base "$base_arn" UserPool AWS::Cognito::UserPool) == "$pool" ]]
aws cognito-idp describe-user-pool --region "$home_region" --user-pool-id "$pool" --output json |
  jq -e --arg arn "arn:aws:cognito-idp:${home_region}:${account}:userpool/${pool}" '
    .UserPool | select(.Arn == $arn) | {Id, Arn, DeletionProtection}'
```

#### Empty an owned image repository

Define this helper before removing the release store. It verifies the owning stack, repository ARN and install tag.
If image indexes reference other digests, it empties the indexes first and retries the referenced digests. It
stops if the repository changes or a pass makes no progress.

```bash
empty_repository() {
  local owner_stack=$1 owner_arn=$2 logical=$3 expected_repo=$4
  local repo repo_arn list digests count progress offset batch result
  check_account
  repo=$(stack_child "$owner_stack" "$owner_arn" "$logical" AWS::ECR::Repository)
  [[ $repo == "$expected_repo" ]]
  repo_arn="arn:aws:ecr:${home_region}:${account}:repository/${repo}"
  aws ecr describe-repositories --region "$home_region" --registry-id "$account" --repository-names "$repo" --output json |
    jq -e --arg arn "$repo_arn" '[.repositories[].repositoryArn] == [$arn]'
  aws ecr list-tags-for-resource --region "$home_region" --resource-arn "$repo_arn" --output json |
    jq -e --arg install "$install" '[.tags[] | select(.Key == "wardensec:install") | .Value] == [$install]'
  while :; do
    list=$(aws ecr list-images --region "$home_region" --registry-id "$account" --repository-name "$repo" --output json)
    digests=$(jq -ce '.imageIds | map({imageDigest}) | unique |
      select(all(.imageDigest | test("^sha256:[0-9a-f]{64}$")))' <<<"$list")
    count=$(jq 'length' <<<"$digests")
    [[ $count != 0 ]] || break
    progress=0
    for ((offset=0; offset<count; offset+=100)); do
      batch=$(jq -c --argjson offset "$offset" '.[$offset:$offset+100]' <<<"$digests")
      [[ $(stack_child "$owner_stack" "$owner_arn" "$logical" AWS::ECR::Repository) == "$repo" ]]
      result=$(aws ecr batch-delete-image --region "$home_region" --registry-id "$account"       \
  --repository-name "$repo" --image-ids "$batch" --output json)
      jq -e '(.failures // []) | all(.failureCode == "ImageReferencedByManifestList")' <<<"$result"
      progress=$((progress + $(jq '(.imageIds // []) | length' <<<"$result")))
    done
    [[ $progress -gt 0 ]]
  done
}
```

#### Release store when the uninstall function is unavailable

The release bucket protects receipt versions and the repositories restrict image deletion. A populated store also
needs image permissions that the deployed service role lacks. Use the account administrator's own image and
object permissions. The following procedure prepares a change set on the verified release stack which exempts
only your administrator session from the two repository deletion denies and, on legacy installs, the receipt
version deny. On v2 the release stack owns only the repositories. Its conditional bucket resources are absent.
Leave the separate foundation and its policy untouched. The other policy restrictions stay in effect.
The change leaves the service role's policies in place. The administrator session's exception expires even if cleanup
is interrupted.

Use the same dedicated AWS administrator session, with a unique role session name, for preparation and cleanup.
Make sure it has
`s3:ListBucketVersions`, `s3:DeleteObjectVersion`, `s3:GetBucketTagging`, `s3:GetBucketObjectLockConfiguration`,
`ecr:ListImages`, `ecr:DescribeRepositories`, `ecr:ListTagsForResource`, and `ecr:BatchDeleteImage` for these resources. Keep Warden and other writers stopped
until the release stack is gone. Preserve the receipts required by your removal record. Run the table steps
through `wardensec-applier` first. Do not change policies on a store still in use.

**Prepare the change set.** Use yq v4 and a private local working directory on Linux. Select `wardensec-release` in the
stack checks above and open its scoped deploy window. Keep the release ARN and the verified resource IDs for
the two repositories and, on legacy installs, the bucket. If an earlier run set `Retiring=yes`, this change set restores `no` so the
administrator can empty the repositories directly. Keep every other parameter at its previous value.

```bash
[[ $stack_name == wardensec-release && $role == "$role_arn" ]]
release_dir=$(mktemp -d)
cd "$release_dir"
release_arn=$stack_arn
if [[ $serial == yes ]]; then
  journal_unchanged
  stack_read wardensec-release "$release_arn" |
    jq -e 'any(.Parameters[]; .ParameterKey=="DeployRoleSuffix" and .ParameterValue=="V2")'
  bucket=$(stack_child wardensec-release-foundation "$foundation_arn" ReleaseBucket AWS::S3::Bucket)
  expected_changes='["ChartRepository","ImageRepository"]'
else
  bucket=$(stack_child wardensec-release "$release_arn" ReleaseBucket AWS::S3::Bucket)
  expected_changes='["ChartRepository","ImageRepository","ReleaseBucketPolicy"]'
fi
images=$(stack_child wardensec-release "$release_arn" ImageRepository AWS::ECR::Repository)
charts=$(stack_child wardensec-release "$release_arn" ChartRepository AWS::ECR::Repository)
[[ $bucket == "wardensec-release-${account}-${install}" ]]
[[ $images == "wardensec/${install}/wardensec" && $charts == "wardensec/${install}/charts/wardensec" ]]
stack_read wardensec-release "$release_arn" |
  jq -ce '
    .Parameters | [.[] | select(.ParameterKey == "Retiring") | .ParameterValue] as $retiring |
    select($retiring == ["no"] or $retiring == ["yes"]) |
    map(if .ParameterKey == "Retiring" and .ParameterValue == "yes" then
      {ParameterKey,ParameterValue:"no"} else {ParameterKey,UsePreviousValue:true} end)' > previous-parameters.json
remover=$(aws sts get-caller-identity --region "$home_region" --query UserId --output text)
[[ $remover =~ ^[A-Z0-9]+:[A-Za-z0-9_.@+=,-]+$ ]]
aws cloudformation get-template --region "$home_region" --stack-name "$release_arn" \
  --template-stage Original --query TemplateBody --output text > release-original.yaml
yq -e '
  (.Transform == null) and
  ((.Resources | keys | sort | join(",")) == "ChartRepository,ImageRepository,ReleaseBucket,ReleaseBucketPolicy") and
  (([.Resources.ReleaseBucketPolicy.Properties.PolicyDocument.Statement[] | select(kind == "map") |
     select((.Sid == "ProtectOriginalCreateVersions") and (.Effect == "Deny") and (.Condition.ArnNotEquals != null))] | length) == 1) and
  (([.Resources.ImageRepository.Properties.RepositoryPolicyText.Statement[] | select(kind == "map") |
     select((.Sid == "OnlyRetireOrDeployDeletesImages") and (.Effect == "Deny") and (.Condition.ArnNotEquals != null))] | length) == 1) and
  (([.Resources.ChartRepository.Properties.RepositoryPolicyText.Statement[] | select(kind == "map") |
     select((.Sid == "OnlyRetireOrDeployDeletesImages") and (.Effect == "Deny") and (.Condition.ArnNotEquals != null))] | length) == 1)
' release-original.yaml
until=$(date -u -d '+2 hours' '+%Y-%m-%dT%H:%M:%SZ')
WD_REMOVER="$remover" WD_UNTIL="$until" yq '
  (.Resources.ReleaseBucketPolicy.Properties.PolicyDocument.Statement,
   .Resources.ImageRepository.Properties.RepositoryPolicyText.Statement,
   .Resources.ChartRepository.Properties.RepositoryPolicyText.Statement) |= (
    map(select((kind != "map") or (select(kind == "map") | .Sid != "AdministratorReleaseCleanupExpired"))) |
    map(with(select(kind == "map") |
      select((.Sid == "ProtectOriginalCreateVersions") or (.Sid == "OnlyRetireOrDeployDeletesImages"));
      .Condition.StringNotEquals."aws:userid" = strenv(WD_REMOVER))) |
    . + [ .[] | select(kind == "map") | select((.Sid == "ProtectOriginalCreateVersions") or (.Sid == "OnlyRetireOrDeployDeletesImages")) |
      pick(["Effect", "Principal", "Action", "Resource"]) *
      {"Sid": "AdministratorReleaseCleanupExpired", "Condition": {"ArnNotEquals": .Condition.ArnNotEquals,
        "DateGreaterThanEquals": {"aws:CurrentTime": strenv(WD_UNTIL)}}} ]
  )
' release-original.yaml > release-removal.yaml
yq '.' release-original.yaml > release-before-review.yaml
diff -u release-before-review.yaml release-removal.yaml || [[ $? == 1 ]]
```

Review the diff before submitting it. Each policy must add the check against your own `UserId` and
restore the original deny at expiry. On v2 the template still includes the conditional legacy bucket policy.
The change set must show only the two repositories. Reject changes to the foundation or bucket. If any other change appears, stop.

```bash
check_account
change=$(aws cloudformation create-change-set --region "$home_region" --stack-name "$release_arn" \
  --change-set-name "$token" --change-set-type UPDATE --role-arn "$role_arn" \
  --template-body file://release-removal.yaml --parameters file://previous-parameters.json --query Id --output text)
aws cloudformation wait change-set-create-complete --region "$home_region" --change-set-name "$change"
aws cloudformation describe-change-set --region "$home_region" --change-set-name "$change" --output json |
  jq -e --arg arn "$release_arn" --argjson expected "$expected_changes" '
    select(.StackId == $arn and .Status == "CREATE_COMPLETE" and .ExecutionStatus == "AVAILABLE") |
    [.Changes[].ResourceChange] |
    select((map(.LogicalResourceId) | sort) == $expected) |
    select(all(.Action == "Modify" and .Replacement == "False" and .Scope == ["Properties"]))'
read -r -p 'Type the exact reviewed change set ARN to apply: ' confirm_change
[[ $confirm_change == "$change" ]]
check_role >/dev/null
[[ $(date +%s) -lt $expires ]]
aws iam list-role-tags --region "$home_region" --role-name "$deploy_role" --output json |
  jq -e --arg marker "$marker_key" --arg value "$marker_value" --arg lease "$lease_key" --arg expiry "$expires" '
    [.Tags[] | select(.Key | startswith("wardensec:window:"))] |
    length == 2 and any(.Key == $marker and .Value == $value) and any(.Key == $lease and .Value == $expiry)'
journal_unchanged
aws cloudformation execute-change-set --region "$home_region" --change-set-name "$change" \
  --client-request-token "$token"
aws cloudformation wait stack-update-complete --region "$home_region" --stack-name "$release_arn"
stack_read wardensec-release "$release_arn" | jq -e '.StackStatus == "UPDATE_COMPLETE"'
```

Close that deploy window before emptying the store. Recheck the current caller ID on retries. After switching
sessions, prepare a new reviewed change set for the new caller. If the update fails, close the window after AWS
settles and leave the store intact. If you stop before emptying the store, the exception expires and the
original deny resumes. Restart from the change set if the session or exception has expired.

**Empty the store.** On v2, skip bucket cleanup here. Keep the journal through release deletion, terminal readback
and base removal. On legacy installs use the verified `ReleaseBucket` name with the bucket confirmation,
version batching, and Object Lock checks below. Stop after the empty bucket check so CloudFormation can still
remove the policy and the bucket. For the repositories, confirm the two exact names and the install tags.

```bash
check_account
[[ $(aws sts get-caller-identity --region "$home_region" --query UserId --output text) == "$remover" ]]
[[ $(date -u '+%Y-%m-%dT%H:%M:%SZ') < $until ]]
empty_repository wardensec-release "$release_arn" ImageRepository "$images"
empty_repository wardensec-release "$release_arn" ChartRepository "$charts"
```

Run these checks immediately before the release stack delete. Use the verified IDs from release preparation.

```bash
release_child_status() {
  local logical=$1 physical=$2
  stack_resources wardensec-release "$release_arn" |
    jq -er --arg logical "$logical" --arg physical "$physical" '
      [.StackResourceSummaries[] |
        select(.LogicalResourceId == $logical and .PhysicalResourceId == $physical)] |
      select(length == 1) | .[0].ResourceStatus | select(type == "string")'
}

release_empty() {
  local status logical repo
  if [[ $serial == yes ]]; then
    journal_unchanged || return 1
    [[ $(stack_child wardensec-release-foundation "$foundation_arn" ReleaseBucket AWS::S3::Bucket) == "$release_bucket" ]] || return 1
  else
    status=$(release_child_status ReleaseBucket "$bucket") || return 1
    if [[ $status != DELETE_COMPLETE ]]; then
      aws s3api list-object-versions --region "$home_region" --bucket "$bucket" --expected-bucket-owner "$account" \
        --max-keys 1 --no-paginate --output json |
        jq -e '.IsTruncated == false and ((.Versions // []) + (.DeleteMarkers // []) | length == 0)' || return 1
    fi
  fi
  for logical in ImageRepository ChartRepository; do
    if [[ $logical == ImageRepository ]]; then repo=$images; else repo=$charts; fi
    status=$(release_child_status "$logical" "$repo") || return 1
    if [[ $status != DELETE_COMPLETE ]]; then
      aws ecr list-images --region "$home_region" --registry-id "$account" --repository-name "$repo" --output json |
        jq -e '.imageIds | type == "array" and length == 0' || return 1
    fi
  done
}
release_empty
```

Once these checks pass, use the stack delete sequence for the exact release ARN. Open a fresh scoped window for that delete. A failure leaves the
remaining stack children available for review. Keep all administrator stacks until the release deletion settles.

#### Freeze the serial journal before deleting the base

Skip this section for legacy installs. On v2, first verify the original release ARN reached `DELETE_COMPLETE`
with the final event for your delete token. Close its window. Save the release events, admission, receipts,
original journal, policy versions and complete bucket inventory outside the installation. Check for a replacement
stack by name. Only an explicit stack-does-not-exist response proves absence. Stop on any unresolved change.

Immediately before base removal, verify no grants, inline policies or window tags remain. Save the inventory of
versions and delete markers for approval. The only permitted addition is the conditional freeze below. It uses
the current ETag, the prior revision and a digest of the approved key and version pairs.

```bash
check_account
[[ $serial == yes ]]
stack_read wardensec-release "$release_arn" | jq -e '.StackStatus=="DELETE_COMPLETE"'
fuse=$(stack_child wardensec-base-deploy "$base_deploy_arn" DeployFusePolicy AWS::IAM::ManagedPolicy)
[[ $fuse == "arn:aws:iam::${account}:policy/${deploy_policy_prefix}Fuse" ]]
idle=$(jq -cn --arg f "$fuse" '[$f]')
idle_role
journal_unchanged
release_inventory() {
  aws s3api list-object-versions "${store[@]}" --output json |
    jq -ce '[(.Versions // [])[], (.DeleteMarkers // [])[] | {Key, VersionId}] |
      select(all(.[]; (.Key | type)=="string" and (.VersionId | type)=="string")) | sort_by(.Key,.VersionId)'
}
release_inventory > "$evidence/versions.json"
jq -e --arg v "$journal_version" 'any(.[]; .Key=="deploy-window.json" and .VersionId==$v)' "$evidence/versions.json"
node --input-type=module - "$evidence" <<'JS'
import { readFileSync, writeFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
const dir = process.argv[2];
const read = name => JSON.parse(readFileSync(dir + "/" + name, "utf8"));
const hash = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const versions = read("versions.json").map(v => hash([v.Key, v.VersionId])).sort();
const head = read("deploy-window.json");
const frozen = { ...head, previous: head.revision, revision: randomUUID(), transition: randomUUID(),
  phase: "frozen", final: null, sample: null, frozen: { id: randomUUID(), inventory: hash(versions) } };
const bytes = JSON.stringify(frozen, (_, value) => value && typeof value === "object" && !Array.isArray(value)
  ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]])) : value);
if (Buffer.byteLength(bytes) + (head.protocol === 3 ? 768 : 0) > 4096) throw Error("Journal too large");
writeFileSync(dir + "/freeze.json", bytes, { flag: "wx" });
JS
jq . "$evidence/versions.json" "$evidence/freeze.json"
read -r -p 'Type the approved release bucket to freeze this inventory: ' approval
[[ $approval == "$release_bucket" ]]
idle_role
journal_unchanged
release_inventory > "$evidence/current.json"
cmp "$evidence/versions.json" "$evidence/current.json"
aws s3api put-object "${store[@]}" --key deploy-window.json --if-match "$journal_etag" \
  --body "$evidence/freeze.json" --output json > "$evidence/freeze-meta.json"
journal_version=$(jq -er '.VersionId | select(type=="string" and length>0)' "$evidence/freeze-meta.json")
journal_etag=$(jq -er '.ETag | select(type=="string" and length>0)' "$evidence/freeze-meta.json")
aws s3api get-object "${store[@]}" --key deploy-window.json "$evidence/frozen.json" --output json |
  jq -e --arg v "$journal_version" '.VersionId==$v'
cmp "$evidence/freeze.json" "$evidence/frozen.json"
jq -c --arg v "$journal_version" '. + [{Key:"deploy-window.json",VersionId:$v}] | sort_by(.Key,.VersionId)' \
  "$evidence/versions.json" > "$evidence/approved.json"
release_inventory > "$evidence/current.json"
cmp "$evidence/approved.json" "$evidence/current.json"
idle_role
journal_unchanged
stack_read wardensec-release "$release_arn" | jq -e '.StackStatus=="DELETE_COMPLETE"'
aws iam detach-role-policy --region "$home_region" --role-name "$deploy_role" --policy-arn "$fuse"
idle='[]'
idle_role
```

If the write is uncertain, compare the live version and bytes with the saved proposal before resuming. Never
replace a conflicting head. Preserve the frozen version ID and ETag with the approval. Open no more windows.
Use the roleless stack sequence to remove `wardensec-base`, then `wardensec-base-deploy`.

#### Drain the release foundation

For v2 only, use the recorded foundation custodian. Check that the original release, base and deploy-policy
stacks are gone. Confirm no replacements or other dependent stacks exist. Update the roleless foundation with
its previous template. The only parameter change is `ReleaseCustodyStage=drain`. This blocks new objects and
allows the custodian to remove the protected journal and receipt versions. Keep the approval outside the bucket.

```bash
check_account
[[ $serial == yes ]]
foundation_state() {
  stack_read wardensec-release-foundation "$foundation_arn" |
    jq -e 'select(.RoleARN==null and (.StackStatus=="CREATE_COMPLETE" or .StackStatus=="UPDATE_COMPLETE"))'
}
verify_drain() {
  check_account
  [[ $(stack_child wardensec-release-foundation "$foundation_arn" ReleaseBucket AWS::S3::Bucket) == "$release_bucket" ]]
  foundation_state | jq -e 'any(.Parameters[]; .ParameterKey=="ReleaseCustodyStage" and .ParameterValue=="drain")'
}
stack_read wardensec-release "$release_arn" | jq -e '.StackStatus=="DELETE_COMPLETE"'
stack_read wardensec-base "$base_arn" | jq -e '.StackStatus=="DELETE_COMPLETE"'
stack_read wardensec-base-deploy "$base_deploy_arn" | jq -e '.StackStatus=="DELETE_COMPLETE"'
params=$(foundation_state | jq -ce '
  .Parameters | select(any(.[]; .ParameterKey=="ReleaseCustodyStage" and
    (.ParameterValue=="sealed" or .ParameterValue=="stocked"))) |
  map(if .ParameterKey=="ReleaseCustodyStage" then {ParameterKey,ParameterValue:"drain"}
      else {ParameterKey,UsePreviousValue:true} end)')
journal_unchanged
drain=$(aws cloudformation create-change-set --region "$home_region" --stack-name "$foundation_arn" \
  --change-set-type UPDATE --change-set-name "wd-drain-$(date +%s)" --use-previous-template \
  --parameters "$params" --query Id --output text)
aws cloudformation wait change-set-create-complete --region "$home_region" --change-set-name "$drain"
aws cloudformation describe-change-set --region "$home_region" --change-set-name "$drain" --output json |
  jq -e --arg arn "$foundation_arn" --arg cs "$drain" '
    select(.StackId==$arn and .ChangeSetId==$cs and .ExecutionStatus=="AVAILABLE" and (.Changes|length)==1) |
    .Changes[0].ResourceChange | select(.LogicalResourceId=="ReleaseBucketPolicy" and
      .ResourceType=="AWS::S3::BucketPolicy" and .Action=="Modify" and .Replacement=="False")'
read -r -p 'Type the reviewed drain change set ARN: ' confirm
[[ $confirm == "$drain" ]]
journal_unchanged
aws cloudformation execute-change-set --region "$home_region" --stack-name "$foundation_arn" --change-set-name "$drain"
aws cloudformation wait stack-update-complete --region "$home_region" --stack-name "$foundation_arn"
verify_drain
release_inventory > "$evidence/current.json"
cmp "$evidence/approved.json" "$evidence/current.json"
```

If already in drain, restore the saved record and functions, run `verify_drain` and compare the remaining
versions with the unremoved entries in the approval. Skip the update. Use **Empty a verified bucket** below,
then the stack deletion sequence for `wardensec-release-foundation` last. CloudFormation deletes the empty bucket.

#### Empty a verified bucket

Select `ReleaseBucket` on the legacy release stack during its cleanup exception, or on the v2 foundation only
after drain. For retained hub buckets, including `FirstNoticeBucket`, wait for the original hub's
`DELETE_COMPLETE`. For `DeploymentArtifacts` and `ApplierJournal`, use the original `DeploymentCustodianArn`
after the applier is gone and all deploy windows are closed. Preserve the templates and replay evidence first.
Their retained policies restrict cleanup to that custodian. Keep locked State and Authority buckets, the ledger
key, and access logs.

```bash
check_account
read -r -p 'Bucket logical ID from the saved inventory: ' logical
bucket_stack=wardensec-hub
suffix="${account}-${install}"
case "$logical" in
  ReleaseBucket)
    expected_bucket=$release_bucket
    if [[ $serial == yes ]]; then bucket_stack=wardensec-release-foundation; else bucket_stack=wardensec-release; fi ;;
  SpoolBucket) expected_bucket="wardensec-spool-$suffix" ;;
  AdvisoriesBucket) expected_bucket="wardensec-advisories-$suffix" ;;
  FirstNoticeBucket) expected_bucket="wardensec-advisories-$suffix-n" ;;
  SignedCodeBucket) expected_bucket="wardensec-signed-$suffix" ;;
  DeploymentArtifacts) bucket_stack=wardensec-applier; expected_bucket="wardensec-templates-${account}-${home_region}-${install}" ;;
  ApplierJournal) bucket_stack=wardensec-applier; expected_bucket="wardensec-apply-${account}-${home_region}-${install}" ;;
  *) exit 1 ;;
esac
read -r -p 'Recorded exact stack ARN: ' bucket_stack_arn
read -r -p 'Recorded physical bucket name: ' bucket
[[ $bucket == "$expected_bucket" ]]
case "$bucket_stack" in
  wardensec-hub|wardensec-applier)
    stack_read "$bucket_stack" "$bucket_stack_arn" | jq -e '.StackStatus == "DELETE_COMPLETE"' ;;
  wardensec-release-foundation)
    [[ $bucket_stack_arn == "$foundation_arn" ]]
    verify_drain ;;
  wardensec-release)
    [[ $bucket_stack_arn == "$release_arn" ]]
    [[ $(aws sts get-caller-identity --region "$home_region" --query UserId --output text) == "$remover" ]]
    [[ $(date -u '+%Y-%m-%dT%H:%M:%SZ') < $until ]] ;;
esac
[[ $(stack_child "$bucket_stack" "$bucket_stack_arn" "$logical" AWS::S3::Bucket) == "$bucket" ]]
s3_bucket=(--region "$home_region" --bucket "$bucket" --expected-bucket-owner "$account")
verify_bucket() {
  aws s3api get-bucket-tagging "${s3_bucket[@]}" --output json |
    jq -e --arg install "$install" '
      [.TagSet[] | select(.Key == "wardensec:install") | .Value] == [$install]' || return 1
  local lock
  if lock=$(aws s3api get-object-lock-configuration "${s3_bucket[@]}" 2>&1); then
    return 1
  fi
  [[ $lock == *"(ObjectLockConfigurationNotFoundError)"* ]]
}
verify_bucket
```

If a retry cannot find the bucket, verify absence with
`aws s3api list-buckets --region "$home_region" --output json | jq -e --arg bucket "$bucket" '.Buckets | all(.Name != $bucket)'`.
Stop for any other failure. Review the bucket name and its version list before removing it. Leave the bucket in place if it has received data from another workload. Then run the
following in the same session. The verification repeats before each write. A partial batch is safe to retry
after its failure is resolved.

```bash
read -r -p 'Type the verified bucket name to empty and delete it: ' confirm_bucket
[[ $confirm_bucket == "$bucket" ]]
batch_file=$(mktemp)
trap 'rm -f -- "$batch_file"' EXIT
while :; do
  page=$(aws s3api list-object-versions "${s3_bucket[@]}" --max-keys 1000 --no-paginate --output json)
  batch=$(jq -ce '
    {Objects: [(.Versions // [])[], (.DeleteMarkers // [])[] | {Key, VersionId}], Quiet: false} |
    select(.Objects | length <= 1000 and all(
      (.Key | type) == "string" and (.VersionId | type) == "string" and (.VersionId | length) > 0
    ))' <<<"$page")
  count=$(jq '.Objects | length' <<<"$batch")
  if [[ $count == 0 ]]; then
    jq -e '.IsTruncated == false' <<<"$page"
    break
  fi
  verify_bucket
  if [[ $bucket_stack == wardensec-release-foundation ]]; then
    verify_drain
    jq -e --slurpfile approved "$evidence/approved.json" '(.Objects - $approved[0]) | length == 0' <<<"$batch"
  fi
  printf '%s\n' "$batch" > "$batch_file"
  aws s3api delete-objects "${s3_bucket[@]}" --delete "file://$batch_file" --output json |
    jq -e --argjson count "$count" '((.Errors // []) | length) == 0 and ((.Deleted // []) | length) == $count'
done
rm -f -- "$batch_file"
trap - EXIT
if [[ $bucket_stack == wardensec-hub || $bucket_stack == wardensec-applier ]]; then
  verify_bucket
  aws s3api delete-bucket "${s3_bucket[@]}"
fi
```

#### Remove the retained ledger log group

After the original hub reaches `DELETE_COMPLETE`, preserve the log evidence required by your retention policy.
If log retention or a legal hold still applies, keep the group and its ledger key. Otherwise use the recorded
`LedgerLogGroup` physical ID and creation time. Confirm the account, Region, name and original key, disable
deletion protection, verify the same group again and delete it. Leave the ledger key and its alias in place.

```bash
check_account
read -r -p 'Recorded hub stack ARN: ' hub_arn
read -r -p 'Recorded log group creationTime in milliseconds: ' created
[[ $created =~ ^[0-9]+$ ]]
stack_read wardensec-hub "$hub_arn" | jq -e '.StackStatus=="DELETE_COMPLETE"'
group=$(stack_child wardensec-hub "$hub_arn" LedgerLogGroup AWS::Logs::LogGroup)
[[ $group == "/wardensec/ledger/$install" ]]
ledger_key=$(stack_child wardensec-base "$base_arn" LedgerKey AWS::KMS::Key)
read_group() {
  aws logs describe-log-groups --region "$home_region" --log-group-name-prefix "$group" --output json |
    jq -ce --arg g "$group" '[.logGroups[] | select(.logGroupName==$g)]'
}
check_group() {
  read_group | jq -e --argjson created "$created" --arg key "arn:aws:kms:$home_region:$account:key/$ledger_key" '
    select(length==1) | .[0] | select(.creationTime==$created and .kmsKeyId==$key)'
}
check_group
read -r -p 'Type the exact approved ledger log group name to delete: ' confirm
[[ $confirm == "$group" ]]
check_account
check_group >/dev/null
aws logs put-log-group-deletion-protection --region "$home_region" --log-group-identifier "$group" \
  --no-deletion-protection-enabled
check_group | jq -e '.deletionProtectionEnabled==false'
aws logs delete-log-group --region "$home_region" --log-group-name "$group"
read_group | jq -e 'length==0'
```

If the first read returns an empty list, record absence and skip the writes. A refused or incomplete read
leaves the cleanup open.

#### Schedule deletion of the retained secrets key

After the base stack is deleted, compare the saved `SecretsKey` physical ID with the exact deleted stack's record.
This key is distinct from the ledger key. Keep the ledger key and its alias. Check for other uses of the secrets key before scheduling its deletion. The locked buckets use S3 encryption.
If the secrets key is already `PendingDeletion`, record its existing deletion date.

```bash
check_account
read -r -p 'Recorded exact base stack ARN: ' base_arn
read -r -p 'Recorded SecretsKey ID: ' key_id
[[ $key_id =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]
stack_read wardensec-base "$base_arn" | jq -e '.StackStatus == "DELETE_COMPLETE"'
[[ $(stack_child wardensec-base "$base_arn" SecretsKey AWS::KMS::Key) == "$key_id" ]]
ledger_key=$(stack_child wardensec-base "$base_arn" LedgerKey AWS::KMS::Key)
[[ $ledger_key != "$key_id" ]]
key_arn="arn:aws:kms:${home_region}:${account}:key/${key_id}"
key_alias="alias/wardensec-secrets-${install}"
[[ $(stack_child wardensec-base "$base_arn" SecretsKeyAlias AWS::KMS::Alias) == "$key_alias" ]]
key_state=$(aws kms describe-key --region "$home_region" --key-id "$key_arn" --output json |
  jq -er --arg arn "$key_arn" '.KeyMetadata | select(.Arn == $arn) | .KeyState')
if [[ $key_state != PendingDeletion ]]; then
  [[ $key_state == Enabled || $key_state == Disabled ]]
  aws kms describe-key --region "$home_region" --key-id "$key_alias" --output json |
    jq -e --arg arn "$key_arn" '.KeyMetadata.Arn == $arn'
  read -r -p 'Type the verified secrets key ARN to schedule deletion: ' confirm_key
  [[ $confirm_key == "$key_arn" ]]
  aws kms schedule-key-deletion --region "$home_region" --key-id "$key_arn" --pending-window-in-days 30
fi
aws kms describe-key --region "$home_region" --key-id "$key_arn" --output json |
  jq -e --arg arn "$key_arn" '.KeyMetadata | select(.Arn == $arn and .KeyState == "PendingDeletion") |
    {Arn, KeyState, DeletionDate}'
```

Keep the alias with the pending key. AWS removes associated aliases when it deletes the key.

For the reserved SBOM key, check the physical key ID recorded for `wardensec-base/SbomKey`. On a Defend installation also check the physical key ID recorded for `wardensec-boundaries/ConfirmKey`. Each owning stack schedules its key for deletion. Record the exact ARN and KMS deletion date for each surviving key.

```bash
check_account
check_scheduled_key() {
  local owner=$1 original=$2 logical=$3 saved=$4 key
  key=$(stack_child "$owner" "$original" "$logical" AWS::KMS::Key) || return 1
  [[ $key == "$saved" && $key =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ ]] || return 1
  aws kms describe-key --region "$home_region" --key-id "arn:aws:kms:${home_region}:${account}:key/$key" --output json |
    jq -e --arg id "$key" '.KeyMetadata | select(.KeyId==$id and .KeyState=="PendingDeletion" and .DeletionDate!=null) | {Arn,DeletionDate}'
}
read -r -p 'Recorded SbomKey ID (empty if none): ' sbom_key
[[ -z $sbom_key ]] || check_scheduled_key wardensec-base "$base_arn" SbomKey "$sbom_key"
read -r -p 'Recorded ConfirmKey ID (empty if none): ' confirm_key_id
if [[ -n $confirm_key_id ]]; then
  read -r -p 'Recorded boundaries stack ARN: ' boundaries_arn
  check_scheduled_key wardensec-boundaries "$boundaries_arn" ConfirmKey "$confirm_key_id"
fi
```

#### Verify what is left

Use `stack_read "$stack_name" "$stack_arn"` on each original stack ARN and record its terminal status. Compare customer
network and cluster health with the baseline. `warden footprint --after-uninstall` can supplement this check if the
machine has a saved signed removal approval. The AWS reads work independently of that approval.

For each locked bucket, copy its exact name from the saved hub resource list. Use the install's account as the
expected owner. Read the version IDs first. For a version whose retention or legal hold you need to verify, copy its
key and version ID from that output. The bucket's default retention alone cannot establish when its last version
expires. A denied read is unresolved. Leave locked buckets, the ledger key, and any holds in place.

```bash
check_account
read -r -p 'Recorded StateBucket or AuthorityBucket name: ' bucket
[[ $bucket == "wardensec-state-${account}-${install}" ||
   $bucket =~ ^wardensec-authority-${account}-${install}-g[0-9]{1,3}$ ]]
aws s3api get-bucket-tagging --region "$home_region" --bucket "$bucket" --expected-bucket-owner "$account" \
  --output json | jq -e --arg install "$install" '.TagSet | any(.Key == "wardensec:install" and .Value == $install)'
aws s3api get-object-lock-configuration --region "$home_region" --bucket "$bucket" --expected-bucket-owner "$account"
aws s3api list-object-versions --region "$home_region" --bucket "$bucket" --expected-bucket-owner "$account"
```

Use the same session to read a particular version's real deadline and hold.

```bash
read -r -p 'Recorded object key: ' key
read -r -p 'Recorded object version: ' version
[[ -n $key && -n $version ]]
aws s3api get-object-retention --region "$home_region" --bucket "$bucket" --expected-bucket-owner "$account" \
  --key="$key" --version-id="$version"
aws s3api get-object-legal-hold --region "$home_region" --bucket "$bucket" --expected-bucket-owner "$account" \
  --key="$key" --version-id="$version"
```

Record the CloudFormation creation event for each original bucket name. S3's listed timestamp can change when a
bucket policy changes. The report labels the two readings separately. For large buckets, request an all-versions
S3 Inventory with retention, legal-hold and event-hold fields so you can check the entire bucket together. A size or
object count from CloudWatch is dated and may lag the last write.

After every version is past its retention date and the evidence is cleared for disposal, use **Empty** on the exact
bucket in the S3 console. Verify that no versions or delete markers remain before deleting the bucket. Keep the ledger
key until all evidence that depends on it has been disposed of. Retain the console access log bucket for review and allow
for deliveries that arrive after the endpoint is removed. AWS keeps the canceled signing profile at no running cost.
The account's ECR pull-through cache service-linked role can survive the cache rule and remains available to other rules.

To finish:

- Record every resource that stays and every resource you could not read. Leave both in place.
- Check AWS billing for storage, key and log charges.
- Leave service-linked roles to the account owner.
- Organization stacks and member StackSets need the management account's approved removal procedure.

## Enroll or remove Defend in a member account

Use the verified release's `wardensec-member-defend.yaml` and the hub's
administrator base. Configure the self-managed `wardensec-member-defend`
StackSet with the following values, where `INSTALL_ID` is the hub's install ID:

| StackSet setting | Value |
| --- | --- |
| Administration role | `arn:aws:iam::HUB_ACCOUNT:role/Wardensec-MemberAdmin` |
| Member execution role | `Wardensec-MemberExec` |
| Tag | `wardensec:member-executor=INSTALL_ID` |

Use the current organization guard where one applies. The member administrator
can apply the standalone administrator stack under the customer's existing service
role where the organization guard requires it. The hub administrator installs the exact verified StackSet template with the roles above and sets the admission tag.
The member administrator's stack exports the Lambda code signing configuration for that install. The StackSet names the
approved Signer output from the protected store by content address, S3 version and digest. The independent applier
checks the signed deployment and the admission tag before updating instance overrides.

In the verified release directory, run:

```bash
bash enroll-member-defend.sh enroll HUB_PROFILE MEMBER_PROFILE HOME_REGION
```

Use the hub StackSet administrator profile and the member account administrator's
profile. Enrollment verifies the configured roles and template, applies the
administrator's policy and executor stack, simulates its custody denials, then
creates missing home and global instances with Defend off. A rerun checks existing member enrollment and leaves the
held overrides in place. Signed release review carries the full parameter set of each instance separately.

For removal, run the same command with `plan-removal` to read the member account's
attachments. Supply the original install ID as the last argument if its hub StackSet is gone. The `remove` operation names the principals still held by
`Wardensec-Defend-Fence-<install id>` and prints the release command for each attachment. Once the policy is unused and
the administrator has removed the member Defend instances, the member administrator's
command can delete the retained policy and its owning stack.
