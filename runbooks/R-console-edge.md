# R-console-edge — console access, sessions, keys, tampering and removal

The console endpoint is `wardensec-edge`: one internet-facing load balancer, a Cognito user pool with MFA always on, a web
firewall, two DNS records and the change alerts. Cognito controls sign-in. The ledger roster controls who can approve changes.
An approver signs roster changes with a passkey under [Settings, People](/settings#people).
The install service creates sign-ins for invited users and removes them when they leave the roster.

Check each person's sign-in status under [Install, Sign-in](/install#door). The first line of
[Install, Health](/install#health) gives the overall verdict: whether Warden is working. Each check tile below shows "OK",
"Look", "Failing" or "Not checked". A tile can also show "Not due yet", "Running", "No current list" or "no data".
An AWS administrator performs any manual AWS steps under their own identity. Neither the console nor CI changes
the endpoint directly.

Every command in this page is folded under an **Expert commands** note. Open it only when the console cannot be reached,
or when the page tells you to. Set once per shell: `R=<home region>`, `POOL=<UserPoolId output>`,
`STACK=wardensec-edge`. A command is read-only unless the note says it writes.

## Invite someone

1. **An approver invites them**, under [Settings, People](/settings#people): Invite, as an approver (who approves with a
   passkey) or as a viewer (who reads). They type the person's name for Warden and the e-mail address;
   the ledger keeps only a keyed fingerprint of the address, and the address goes to the install service alone. The approver
   signs the invitation with their passkey.
2. **The install service makes the sign-in and mails a temporary password.** The person's row on
   [Install, Sign-in](/install#door) reads "Invited" until they use it. The password expires in 7 days; the person sets
   their own at first sign-in and enrols an authenticator app. Every one of those steps pages the alert address:
   expected, and worth confirming it was you. A row that reads "Did not accept in time" or "No address is stored" means
   invite them again under Settings, People.
3. **A passkey, for an approver**: they accept the invitation under Settings, People and make their passkey on the signing
   address; an existing approver confirms them by comparing the fingerprint words.

A reader approves nothing. Until the invitation takes effect the console answers "Ask an approver to invite you", whatever the
user pool says.

Passkey sign-in is on by default on new installs (`PasskeySignIn=on`). Existing installs keep their installed setting
until an approver signs `PasskeySignIn=on` under [Install, Parameters](/install#parameters). Finish the invitation with
a password and authenticator app, then open `/sign-in/passkey` on your console (or the link under
[Settings, People](/settings#people)) to add a sign-in passkey. A password of at least 16 characters is still
required. Keep the password and authenticator app for recovery. Approvers make a separate signing passkey on the signing
page.

Every install serves its sign-in page on Amazon Cognito's default domain (`wardensec-edge-<InstallId>.auth.<Region>.amazoncognito.com`) with Warden branding and the console's sign-in help page at `/sign-in-help`, so installation never waits on custom-domain certificate provisioning. There is no custom sign-in hostname setting: the sign-in page always answers on the default domain, and the console's own address stays the address a person opens.

**Confirming a second approver raises the signature floor for `quiet`, `access`, `root` and `defend` decisions.**
These classes require `min(2, K)` signatures, where `K` is the number of confirmed approvers. With one approver,
the applicable solo locks and waits apply. With two or more, the floor is two signatures automatically. A signed
approvals-needed record can raise a floor.

<details>
<summary>Expert commands: a sign-in that the install service cannot make</summary>

When the install service cannot be reached, an AWS administrator with MFA makes the sign-in by hand in Cognito: the pool, Users,
*Create user*, with **Don't send an invitation**, **Generate a password** and **Mark e-mail as verified**. Relay the
password out of band. The roster step above is still the approver's, and nothing here gives anyone a vote.

```sh
aws cloudformation describe-stacks --stack-name "$STACK" --region "$R" \
  --query 'Stacks[0].{Status:StackStatus,Outputs:Outputs[?OutputKey==`UserPoolId`||OutputKey==`AlbArn`||OutputKey==`CognitoDomain`]}'
aws cognito-idp admin-create-user --user-pool-id "$POOL" --username <email> --message-action SUPPRESS \
  --user-attributes Name=email,Value=<email> Name=email_verified,Value=true --region "$R"   # WRITES
```

</details>

## Offboard someone

In this order, because the first step is the one that takes effect immediately:

1. **An approver removes them**, under [Settings, People](/settings#people): Remove for an approver (the page names why), or
   take away a viewer's reading. The ledger records it; it is not undone by anything less than another signed record.
2. **The install service removes their sign-in.** [Install, Sign-in](/install#door) reads "Their sign-in was removed". A load balancer
   refreshes its five-minute token, so a live session ends within about five minutes of the sign-in going.
3. **A disabled sign-in is enough**; keep the audit trail rather than deleting the user.

<details>
<summary>Expert commands: end a session now, before the roster record takes effect</summary>

```sh
# WRITES. Ends every session within about five minutes.
aws cognito-idp admin-disable-user --user-pool-id "$POOL" --username <email> --region "$R"
aws cognito-idp admin-user-global-sign-out --user-pool-id "$POOL" --username <email> --region "$R"
```

Delete the Cognito user only once the roster record has taken effect.

</details>

## Reset a lost factor

| What is lost | What to do |
|---|---|
| The sign-in passkey | Sign in with your password and authenticator app, then visit `/sign-in/passkey` to add a replacement. |
| The password or authenticator app, with a sign-in passkey registered | Use the passkey to sign in. Ask your administrator to restore the password and authenticator app fallback. |
| Every sign-in factor | After verifying your identity, an AWS administrator runs `warden door reissue <e-mail> --reset-used` to reset the password and authenticator and send a new seven-day invitation. Without `--reset-used` the command only renews an unused invitation. |
| The signing passkey | add a new one under [Settings, People](/settings#people) from a passkey you still hold, then freeze or remove the old one ([`R-freeze`](R-freeze.md)); with none left, another approver removes it, or the account administrator removes Warden and reinstalls it ([`R-lost-key`](R-lost-key.md)). Signed records stay locked for ten years. See [what stays after removal](R-new-generation.md). |

## Restart a first sign-in

If a second console tab opens during sign-in, finish in the original tab. If the browser stops at the sign-in
return, use the restart link or open the console address from the invitation in a new browser session. If it
repeats, an AWS administrator can check the load balancer access log for the authentication reason.

## Locked out

| Symptom | What it is | What to do |
|---|---|---|
| Cognito refuses a correct password | the pool's own lockout after repeated failures, or the firewall's rate rule | wait it out (minutes), then try once. Confirm the firewall is attached in the note below |
| Everyone gets the sign-in page in a loop | the app client or the pool changed outside the stack, so the console refuses the token it is handed | read the change alert, then ask an AWS administrator to run `warden refresh`, which puts the console endpoint back to what approvers signed |
| A signed-in request answers 503, "Warden cannot check your sign-in" | the console could not fetch the load balancer's signing key through the egress proxy | read the proxy's `egress.refused` lines in the note below: `EGRESS_HOST_REFUSED` is the allowlist, `EGRESS_RESOLVE_FAILED` is DNS, `EGRESS_UPSTREAM_FAILED` is the connection to AWS, the CIDR pins included |
| Everyone gets 503 behind sign-in | no healthy target: the console has no healthy targets | [Install, Health](/install#health) names the console row; the note below reads the target group |
| Everyone in one office gets 403 | the firewall's rate rule counts the whole office as one address | wait five minutes with fewer tabs open, or approve from another network |
| "Sign out" ends on "Page not found" | the signing address answers only the networks set in `SignerIngressCidrs`, and this browser is outside them, so the sign-in page still remembers the session | sign out again from one of those networks, or clear this browser's cookies for the sign-in page's address |
| Nobody can reach the address at all | the four name-server records, or the console endpoint stopped (`warden edge stop`) | [Install, AWS checks](/install#checks) runs the DNS delegation check; [Install, Parameters](/install#parameters) shows the switch, and an approver starts a reopening plan with `warden edge start` |
| Your own AWS console is locked out too | this page needs an AWS administrator with MFA; Warden cannot help | AWS account recovery |

<details>
<summary>Expert commands: the firewall, the proxy, the targets and the name servers</summary>

```sh
aws wafv2 get-web-acl-for-resource --resource-arn <alb arn> --region "$R"
<!-- hosting:eks -->
kubectl -n wardensec logs deploy/wardensec-egress --tail=20
<!-- /hosting:eks -->
<!-- hosting:ecs -->
aws logs tail /wardensec/ecs/egress --since 20m
<!-- /hosting:ecs -->
aws elbv2 describe-target-health --target-group-arn <ConsoleTargetGroupArn> --region "$R"
dig NS <zone> @1.1.1.1
aws cloudformation detect-stack-drift --stack-name "$STACK" --region "$R"
```

`dig` is compared with the stack's `ZoneNameServers` output.

</details>

## The console stopped answering

Before setup connects the console, its target group can have no healthy target. Check the alarm state in CloudWatch
while setup is in progress. Look for healthy targets once setup connects the console.

Four alarms page for this, and which one fired says how bad it already is: `wardensec-edge-console-no-healthy-targets`
and `wardensec-edge-signer-no-healthy-targets` mean that half of the console endpoint is serving nothing;
`wardensec-edge-console-unhealthy-targets` means one console replica is failing while the other still serves, the
warning before the outage. The signer pair matters as much as the console pair: with the signer gone the console still
renders, and no decision can be recorded at all.

The signer runs as the function `wardensec-signer` in the console endpoint stack, behind its `live` alias. Its target
group holds that alias and nothing else, and its pair fires together when the function fails the load balancer's check.
The function needs its configuration to serve the load balancer's health check.

Start at [Install, Health](/install#health): it names the row that is not "OK" with one sentence and one fix. The table
says what the commonest readings mean.

<!-- hosting:eks -->
| What you see | What it is | What to do |
|---|---|---|
| No targets at all | the target group binding is gone, or the load balancer controller cannot reach the pods | a missing binding is a sync problem, not something to recreate by hand: `warden refresh` |
| `Target.ResponseCodeMismatch` | the pod answered, but not with 421 | expected only if the Host gate changed. 421 is what "no route answers before sign-in" looks like from outside |
| `Target.Timeout` or `Target.FailedHealthChecks` | the pod is up and not serving | a console that cannot fetch the load balancer's signing key answers 503 and fails its check: read the egress proxy log next |
| Pods `Pending` | the `wardensec` node group has no room, or the namespace quota is full | the note below describes the pod and the quota |
| One replica down and staying down | a drained node with nowhere else to go | the disruption budgets keep the last replica alive, so a drain will **stall** rather than take the console down. Give the `wardensec` node group a second node |

The scanner is unaffected by all of this: it runs in the `wardensec` namespace, it keeps posting, and every decision
already recorded keeps applying. While the console is closed the board is unavailable. The signing page stays reachable
so reopening can be signed.

<details>
<summary>Expert commands: the targets, the pods and the signer function</summary>

```sh
aws elbv2 describe-target-health --region "$R" --target-group-arn <ConsoleTargetGroupArn> \
  --query 'TargetHealthDescriptions[].{Target:Target.Id,State:TargetHealth.State,Why:TargetHealth.Reason,Desc:TargetHealth.Description}'
aws elbv2 describe-target-health --region "$R" --target-group-arn <SignerTargetGroupArn>
kubectl -n wardensec get pods -o wide
kubectl -n wardensec get deployment,poddisruptionbudget,targetgroupbinding
kubectl -n wardensec logs deploy/wardensec-console -c container --tail=100
kubectl -n wardensec describe pod <name>
kubectl -n wardensec get resourcequota -o yaml
```

For the signer, read the function's `Errors` and `Throttles` in `AWS/Lambda` and its log group
`/aws/lambda/wardensec-signer`.

</details>
<!-- /hosting:eks -->
<!-- hosting:ecs -->
In the AWS console, open the load balancer's console target group. Read the health reason for each target, then check the `wardensec-console` service in the `wardensec` ECS cluster. Compare the number of running and desired tasks. Check the service events for placement failures and the console's CloudWatch log group for startup failures.

<details>
<summary>Expert commands: the console service, the targets and the signing function</summary>

```sh
aws ecs describe-services --cluster wardensec --services wardensec-console
aws elbv2 describe-target-health --target-group-arn <ConsoleTargetGroupArn>
aws logs tail /wardensec/ecs/console --since 30m
```

For the signing endpoint, check the Lambda function's `Errors` and `Throttles` metrics and its `/aws/lambda/wardensec-signer` log group.

</details>
<!-- /hosting:ecs -->


## The certificate is close to expiry

`wardensec-edge-certificate-expiry` fires at 21 days, or after three days with no reading at all. One certificate
carries both host names, so when it goes, the console and the signer go together and the first thing anybody sees is a
browser interstitial. ACM publishes `DaysToExpiry` once a day from issuance, so three days of nothing is not a quiet
metric: it means the certificate is gone, replaced, or no longer one this account can read. Check that before you check
the date.

ACM renews on its own **only while the validation CNAMEs still resolve** in the zone this stack created. Almost every
failure here is the delegation: the four name-server records at the parent were changed, the zone was re-delegated, or
the parent domain moved registrar. Put the four records back to the stack's `ZoneNameServers`, confirm from outside
([Install, AWS checks](/install#checks) runs the delegation check from two public resolvers), and ACM completes the
renewal without anything else being done; the renewal status moves to `SUCCESS` within hours. If the validation records
themselves are missing from the zone, ask an AWS administrator to run `warden refresh`: the stack owns them.

Do not issue a replacement certificate by hand and attach it to the listener. The listener's certificate is a stack
property; a hand-attached one is drift, it pages, and the stack puts it back on the next update.

<details>
<summary>Expert commands: the certificate, its validation records and the delegation</summary>

```sh
aws acm describe-certificate --region "$R" --certificate-arn <the arn in the alarm's dimension> \
  --query 'Certificate.{Status:Status,NotAfter:NotAfter,Renewal:RenewalSummary,Validation:DomainValidationOptions[].{D:DomainName,S:ValidationStatus,R:ResourceRecord.Name}}'
aws route53 list-resource-record-sets --hosted-zone-id <ZoneId> --query "ResourceRecordSets[?Type=='CNAME'].Name"
dig NS <zone> @1.1.1.1 +short
```

</details>

## Rotate the app client

The client secret never leaves Cognito and the load balancer, so rotation is a stack update, not a copy. An AWS
administrator runs `warden refresh` after the client is replaced in the console endpoint stack's template update. Every session
ends when the client changes: expected, and the reason to do it in a quiet hour. Nothing in git holds the secret;
nothing needs re-rendering afterwards.

## A form was refused: "This form came from another console"

The console signs every form token with one key the whole install shares, read at boot from the state bucket's
`console/intent-key.json`. This page means the replica that received the form does not hold the key the replica that
rendered it signed with. During a rolling update that is expected and one reload fixes it; at any other time the
replicas are not reading one key.

1. **Read the log line.** The refusal logs `intent: other_key` with `intent_key` (the key the replica holds) and
   `intent_issued_key` (the key the form was signed with). A genuinely forged form is `intent: mismatch` (this replica's
   key, signing another person or another form) and never reaches this page.
2. **Compare the replicas.** Each replica logs one `console.intent_key` line at boot with `intent_key` and `source`
   (`read`, `written` or `adopted`). Every replica of one install prints the same `intent_key`. Two ids means two keys. A
   replica that could not read the object does not start at all, so check for a crash loop before anything else.
3. **If the ids differ**, one replica is on an older image, or a replica is pointed at another bucket or instance id. Ask an
   AWS administrator to run `warden refresh` and compare again.
4. **To rotate the key deliberately**, delete the object between runs and restart the console. Every open form is
   refused once and a reload issues a new one; nothing recorded is affected, since the key signs forms and nothing else.

<!-- hosting:eks -->
<details>
<summary>Expert commands: compare the replicas and restart the console</summary>

```sh
kubectl -n wardensec logs -l app=wardensec-console --tail=-1 | grep "console.intent_key"
kubectl -n wardensec rollout status deploy/wardensec-console
```

A rollout restart is reverted within a second on a self-healing application; delete the pods one at a time instead.

</details>
<!-- /hosting:eks -->
<!-- hosting:ecs -->
<details>
<summary>Expert commands: compare the console replicas</summary>

```sh
aws logs tail /wardensec/ecs/console --since 30m
aws ecs describe-services --cluster wardensec --services wardensec-console
```

</details>
<!-- /hosting:ecs -->


## Tampering: a page arrived

The alert names only the watcher, for example "Warden: edge-w1-load-balancer.", and carries no caller or account
detail. It is expected on a deploy only if you just changed the console endpoint. The same alert shape covers a change
to the signer function, the user pool, the app client and the firewall.

1. **Read the event**: CloudTrail, Event history, filtered to the time of the alert. Who, when, from where.
2. **Compare with the stack.** [Install, Health](/install#health) shows a failed check as "Failing". Drift on a
   listener rule, the pool, the client or the security group is the finding.
3. **Check the console endpoint from outside**: an unknown host name answers 404; both addresses answer 302 to the sign-in
   domain the stack printed; every forwarding rule authenticates first.
4. **If the signing address was re-routed**, a rule, a target or a DNS record pointing somewhere else, treat every
   decision recorded since the change as unverified: the scanner verifies signatures against the signing address, so a
   forged page could have collected one. Look at [the Ledger](/ledger) for what was signed since, and revoke what is in
   doubt through the console. Then rotate the client.
5. Run `warden edge stop`. Open the link for your approver on the signing page and sign with your passkey.
   Run `warden authority submit --closing <signed-file>` and then `warden edge stop` again. Once the required approvals
   and wait have cleared, the applier updates the three console listener rules. The console is closed. The signing
   page stays reachable so reopening can be signed. The scanner continues running and recorded decisions stay in force.
   Run `warden edge start` and follow the same signing steps to reopen the console. Send that file with
   `warden authority submit <signed-file>`, without `--closing`.
6. Then [`SELF-revoke`](SELF-revoke.md) if the principal had more than the console endpoint.

<details>
<summary>Expert commands: drift, the rules and the emergency stop</summary>

```sh
aws cloudformation detect-stack-drift --stack-name "$STACK" --region "$R"
aws cloudformation describe-stack-resource-drifts --stack-name "$STACK" --region "$R"
aws elbv2 describe-rules --listener-arn <443 listener arn> --region "$R" \
  --query 'Rules[].{P:Priority,Actions:Actions[].Type}'
aws cloudformation describe-stacks --stack-name "$STACK" --region "$R" \
  --query 'Stacks[0].Parameters[?ParameterKey==`EdgeEnabled`].ParameterValue'   # the switch as the stack holds it
warden edge stop    # Draft or check the signed closure plan
warden edge start   # Draft or check the signed reopening plan
```

</details>

## Turn the console off

- To close the console, sign and submit the plan from `warden edge stop`. To reopen it, sign and submit the plan from `warden edge start`.
- `warden edge stop` also works when the release index has ended, or when the installed release was revoked as broken.
  Submit the signed file with `warden authority submit --closing <signed-file>`, as the command prints. It takes only the
  signed plan from `warden edge stop`, or a second approver's signature on that plan. Every other command waits for a
  current index and a release that is still supported, `warden edge start` too.
- Nothing runs on a release that was withdrawn, also when it was revoked as broken before, or on one that was revoked
  for a security flaw. Move to the release that the refusal names first, then close the console.
- During an unfinished upgrade the console can still run the earlier release. A console setting signed then is a record
  that the earlier console cannot read, and it can sign nothing after that. So `warden edge start` drafts nothing until
  the upgrade is finished, and `warden edge stop` drafts nothing either. To close the console anyway, run
  `warden edge stop --during-upgrade`. Only finishing the upgrade or returning first keeps the console able to sign.
  This command runs with the approved release that this machine recorded. If it says that this machine ran it with the
  earlier release, or does not know the option, run `warden refresh` and then the command again.
- `warden edge stop --during-upgrade` gives a signing link only once the console endpoint holds the approved release. The
  install service applies a switch only then. Before that it drafts nothing and names the command that continues the
  upgrade. To close the console at once, the account administrator signs in to AWS and follows the **Alb** resource in the
  **wardensec-edge** CloudFormation stack to its HTTPS listener. Add a priority 4 rule for the exact console hostname that
  returns a fixed HTTP 503. Delete that rule after the signed switch is applied, or to open the console again.
- The console stays closed during release upgrades. Reopening requires its own signed plan.
- To close signing too, the account administrator signs in to AWS and follows the **Alb** resource in the **wardensec-edge** CloudFormation stack to its HTTPS listener. Add a priority 19 rule for the exact signing hostname that returns a fixed HTTP 503. Delete that rule to reopen signing.
- **The console in the cluster**: it stays on; [Install, Placement and console](/install#placement) shows it as a read
  fact. The signed switch closes access at the listener.

## Remove the console endpoint

An AWS administrator runs it as two commands with two steps outside AWS between them, in this order, or a delegation
is left pointing at a zone that no longer exists, which is an invitation to take the name:

1. `warden edge remove` stops the console unless the switch already reads `no`. It disables load balancer deletion
   protection and holds a deploy window until the endpoint stack is gone. On current installs `wardensec-base`
   owns the Cognito user pool, which stays until full uninstall. Only legacy installs with an edge-owned pool
   disable its protection in two updates and remove that pool. The command prints the next two steps and stops.
2. remove the four NS records at the parent's DNS provider;
3. confirm from outside that the name no longer answers with the Route 53 name servers;
4. only then `warden edge remove --address`. It refuses while a public lookup of the name still returns the zone's
   Route 53 name servers; then it deletes the address stack and its retained zone the same way.

Each command runs the uninstall's own steps for the console endpoint, and `warden footprint --uninstall-plan` prints the
same order without doing anything. Neither a hand delete of the console endpoint stack nor of the address stack works: both run as
`Wardensec-Deploy` or `Wardensec-DeployV2`, with no grants outside a deploy window. In an organization, see below first.

The console endpoint's access logs stay in their bucket, and the ledger keeps every decision ever recorded: removing the console endpoint
removes no evidence. [Install, Uninstall](/install#uninstall) carries the same order for the whole install.

## In an organization

The organization's install policy admits the applier for signed console switches. For `warden edge remove`, an
administrator of the management account runs `warden --root-sha256=<root-sha256> org --to <release> --admin-door` first,
which opens the time-boxed administrator access for two hours. Refused by the guard, `warden edge` says so, names that command and submits nothing.

What is left while administrator access is open: while it is open, any principal of Warden's account may change
`wardensec-hub`, `wardensec-gate` and `wardensec-edge` and delete the `wardensec-edge` and `wardensec-address`
stacks through a window; each call pages. Warden does not watch the management account, so its opening is
recorded in the organization's own CloudTrail.

## Numbers to fill in on your own install

| Question | Measured on your install |
|---|---|
| How long after a sign-in is disabled both addresses refuse a live session | _(record it: expected about five minutes)_ |
| How long a delegation change takes to show in `EDGE_DELEGATION_DRIFT` | _(record it: at most one run)_ |
| Time between the approved closure taking effect and HTTP 503 on the console hostname | Check the signing page can still sign and download a reopening record. |
