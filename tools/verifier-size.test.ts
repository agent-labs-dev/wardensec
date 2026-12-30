import { readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ROOT, trustPathBuild } from "./build-lambda.js";

// The verifier is small enough to read. It folds the authority ledger with the one kernel fold (a reduced Defend-only
// copy would be two folds that must agree), so the zip holds the kernel's whole fold closure, and with it the plan
// judge and executor, every hand but IAM's, night watch, the follow clause, the words its pages and mail use and the
// closed event list.
//
// The count is of every source line that lands in the zip, read from the zip's emitted closure (tools/release/zip.ts),
// not of src/verifier/** alone: whatever the verifier imports is code a reviewer must read too. A line counts when it
// holds anything but whitespace and comments (a JSDoc comment is trivia too); a JSON file's every non-blank line
// counts. Each pin is a ratchet set at the measure: growth past it needs the pin changed in review, and the change that
// raises it says why. The kernel holds the owner address at root with the long lock, refuses it empty, keeps the
// notice address off it, seals the genesis facts and the administrator's front door switch by stack and name before a
// release's params.json is read, and its warrant says what a class pass cut at its list limit and an extension quiet.
// +1 total, the closed event list's install_gate.base_admin_pending line.
// +449 kernel: the kernel carries its own copy of the Bedrock model-serving table (src/authority/kernel/data/model-serving.json,
// with the profile-aware choice in its intel policy key), so the agents' model judgement reads no file
// outside the kernel's closure.
// +1 total, the never-quiet list's AGENT_ROUTE_OPEN line and the closed event list's agents.route_proof line.
// +1 kernel, +14 total: the never-quiet list's VPCE_PATH_FOREIGN_INTERFACE line beside AGENT_ROUTE_OPEN's (the kernel
// had one line spare); the closed event list's install_gate.deploy_window_stale line; the EC2 client's endpoint route
// tables and its every-endpoint-of-one-VPC read (11), which the S3 path judge reads; the gate's Lambda answer's
// controllers field.
// +1 total, the closed event list's install_gate.stack_policy_failed line.
// +1 total, the closed event list's agents.call_denied line.
// +152 kernel, +152 total: the serving table's rows for the Claude 5.5 models the roles now prefer, beside the
// models they keep as fallbacks.
// +514 total, +424 of it kernel: the Proof lane. The verifier folds the whole ledger with the one kernel fold, so it has to
// read the proof.* records or it would refuse any ledger that holds them. Kernel: kinds/proof.ts +180 (the proof.order,
// publish and withdraw kinds), fold.ts +157 (their fold into proof_records), describe.ts +66 (their words), body.ts +10,
// kinds/index.ts +5, licstate.ts +5 and license.ts +1 (the proof entitlement). Outside the kernel, +90: the CloudTrail
// client (+66) and the KMS client (+24) the attestor's signing path shares with the verifier's closure. The verifier's
// own lines are unchanged. Measured against origin/main at 0def4bb (50,437 / 20,903 / 19,903).
// +7 total, +7 kernel: the proof.order kind's lake_line_cents field (kinds/proof.ts reader and describe.ts row), the signed
// order's one Lake ingestion line the meter and the runner's state read. The verifier's own lines are unchanged.
// +11 total, +11 verifier: a fence's revert lifts its hold tag before the fence writer removes the fence
// (inverseRunOrder in actions/table.ts, +6, and its use in reconcile.ts's compensate, +3), and the fence hand's
// unconfirmed answer, which keeps the intent open (hands/iam-fence.ts, +2). Measured at 50,969 / 20,914.
// +127 total, +124 verifier, +1 kernel: re-assertion reads the default version of each fixed policy a live act holds
// with and pages on any difference from the template's document. actions/held-docs.ts +37 (the two deny-all documents,
// which op puts which policy, the compare), reassert.ts +45 (the read once per policy per sweep, the `policy_tampered`
// entry once per act, item and step, the item left alone), transport.ts +16 (the read under the item's observe
// session), the action table +16 (the quarantines' two policy reads, the entry kind and finding), session-policy.ts +3
// (each action's own fixed policies), echo.ts, steps.ts, steps-hold.ts and reconcile.ts +8 (the mail and its log line);
// the mail's words +2; the never-quiet list's DEFEND_POLICY_TAMPERED line. Measured at 51,096 / 21,038 / 20,335.
// +29 total, +5 kernel: the first signature shows an install setting left empty, and only a clear value that is its
// hash. describe.ts and genesis.ts in the kernel +5 net (the blank rule, the hash check, the field path a refusal
// carries), and the rest of the zip +24 (the obs catalogue and the files that import the kernel's words: the event, its
// contract entry, the field-path id). Measured at 51,125 / 21,038 / 20,340.
// +215 total: the AWS client reaches the egress proxy as the scanner does. proxy.ts (the shared NO_PROXY resolver moved
// from the scanner's handler, and a CONNECT tunnel agent on node:net and node:tls), http.ts (the agent choice and the
// typed refusal), and the obs catalogue's decide event and host id. The verifier itself and the kernel are unchanged.
// Measured at 51,369 / 21,038 / 20,342.
// +2 total: the obs catalogue's two ids for an AWS error code and request id (aws_error_code, aws_request_id in
// src/obs/fields.ts), which the console's decide line writes when its invoke fails. Measured at 51,371 / 21,038 / 20,342.
// +3 total: the egress allowlist leaves out the global hosts an interface endpoint serves (gate-docs.ts), the obs
// catalogue's two lane events and the ipv4 id. Measured at 51,374 / 21,038 / 20,342.
// +7 total: a session token may be up to 32 KiB: the shared AWS client's signer and transport (sigv4.ts, http.ts)
// name the 32 KiB cap for the x-amz-security-token header. The verifier and the kernel are unchanged. Measured at
// 51,381 / 21,038 / 20,342.
// +67 total, +67 kernel: the fold names why the ledger is degraded (the verifyGenesis reason behind genesis_mismatch and each
// failed read with its AWS code: read.ts +45, fold.ts +22 net), so a refused first signature is diagnosable from the refusal
// itself. Measured at 51,448 / 21,038 / 20,409.
// +117 total, +10 verifier (Defend uplift): the mail draws an action's signed words through display-words.ts, a
// pure table the console and the signer already share; and defend/words.ts gains earlyUndoWords and undoTodayWords, so
// the HOLD mail names the undo that works today instead of a cancel. The ENDING notice was held back. The kernel is
// unchanged. Measured at 51,565 / 21,048 / 20,409.
// +287 total, +277 verifier (Defend requests): the plan step answers the console's undo and renew requests
// from the ledger (plan-refs.ts, the reader and the write in steps-plans.ts, the port in main.ts), a signed revert or
// renew is held to that answer (steps-acts.ts), three refusal codes and their words; U-END comes back with the lead in
// defend/ending.ts, the box measured from the latest renewal and a plan's ENDING mail (revert.ts, echo.ts, steps.ts).
// The kernel is unchanged: every class and hold rule used is already its. Measured at 51,852 / 21,325 / 20,409.
// +7 total, +7 verifier (Defend requests): an answer ages out an hour after it is written,
// a plan's end words read box ends only, and one ENDING per act or plan and box. Measured at 51,859 / 21,332 / 20,409.
// +1 total, +1 verifier: plan-refs.ts reads the stored reference through parseUnknown, the one JSON.parse
// owner the layer gates require, so it imports it. Measured at 51,860 / 21,333 / 20,409.
// +8 total, +6 kernel: genesis refuses a snapshot whose sealed hub GenesisCommitment is not its
// own commitment (genesis.ts +5: the refusal, the check and the body refusals the fold names; install-params.ts +1, the
// word in the fold's refusals; fold.ts net 0), and the obs catalogue's commitment_print id and install_gate.fold_degraded
// event (+2). The verifier's own lines are unchanged. Measured at 51,868 / 21,333 / 20,415.
// +1 total: the closed event list's install_gate.param_not_read line. Measured at 51,869 / 21,333 / 20,415.
// +1 total: the closed event list's agents.grant.unread line. Measured at 51,870 / 21,333 / 20,415.
// +1 total, +1 kernel: the never-quiet list's DEFEND_DEPLOYING line. Measured at 51,871 / 21,333 / 20,416.
// +197 total, +197 verifier: the plan step answers a finding page's one-action request instead of
// refusing every one `not_allowed` (plan-refs.ts answerApply: the action, its fit and box, the live pin and observation,
// the protected list, the frozen class, the plan builder; steps-plans.ts reads each item live and logs the refusal's
// field), the plan builder names which field misfits (judge/plan.ts misfit), and a passed single-act dry run is recorded
// as `drill_passed` (steps-acts.ts) instead of failing its `accepted` entry. The kernel is unchanged. Measured at
// 52,068 / 21,530 / 20,416.
// +26 total, +26 verifier: every signed new act is held to the verifier's stored answer
// (steps-acts.ts `bound` for apply, plan-refs.ts refBinding's class and record kind), and a one-action request's checks
// that read nothing run before its live reads (plan-refs.ts applyMisfit, steps-plans.ts out_of_scope). Measured at
// 52,094 / 21,556 / 20,416.
// +1 total: the closed event list's collect.events.read line. Measured at 52,095 / 21,556 / 20,416.
// +24 total, +24 kernel: genesis's owner channel (genesis.ts ownerNotice, genesisChannels; fold.ts
// reads it as the effective set and names position 0's body hash), and the never-quiet list's
// DEFEND_CONFIRM_UNSUBSCRIBED line. Measured at 52,119 / 21,556 / 20,440.
// +2 total, +2 verifier: a dry run's CONFIRM mail says so in its subject and first line (echo.ts
// DRY_RUN_TAG). Measured at 52,121 / 21,558 / 20,440.
// +21 total, +21 verifier: the hands read through the observe session and write through the
// step's (iam.ts, ec2.ts, asg.ts), the reads two actions' observe sessions now admit (actions/table.ts), and a refused
// one-write step's failing undo ends the item instead of retrying every sweep (reconcile.ts). Measured at 52,142 /
// 21,579 / 20,440.
// +8 total, +8 verifier: a refused step counts as having written nothing only when it was
// called once (a re-issue over an unanswered call may have landed), and the undo it skips keeps its answer on
// `compensated` (reconcile.ts intents, skippedUndo). Measured at 52,150 / 21,587 / 20,440.
// +2 total (lane-fast): the run profile dials the lane-sourced change check (model/profile.ts) and the request
// words follow the 5-minute tick (model/run-request.ts); obs-series.json carries the collect.lane.read and
// collect.lane.unread series in the same number of formatted lines. Measured at 52,152 / 21,587 / 20,440.
// +8 total, +8 verifier: an undo or renewal short of its quorum gets the new act's pending_quorum
// entry and CONFIRM mail (steps-acts.ts awaitQuorum), and CONFIRM says it is an undo or a renewal, never a dry run's
// (echo.ts). Measured at 52,160 / 21,595 / 20,440 on top of lane-fast.
// +145 total, +144 verifier, +1 kernel: the intake reads the lane's newest cycle receipts and pages a
// lane failing to read its queues as LANE_RECEIVE_FAULT, once per episode, holding LANE_SUPPRESSED meanwhile
// (event-index.ts laneReceiveFaults and the notice state, index.ts laneFaultHold), and the never-quiet list's
// LANE_RECEIVE_FAULT line. Measured at 52,305 / 21,739 / 20,441.
// +5 total, +5 verifier: while no order is in force, step 9 deletes the order queues' events unread, ten
// to a call and past the judging cap while the sweep has time (standing/step.ts drainNight, the ports' `discard`), so a
// healthy estate's routed writes never age into the orders-stalled page. Measured at 21,744 verifier lines.
// +2 total, +2 kernel: the decision view names whether a sole approver's notice has gone out under a bound
// Witness (fold.ts: one optional field, one line beside notice_held), so the console offers a veto exactly while the
// kernel would count it instead of inferring it from the lock's end. Measured at 52,312 / 21,744 / 20,442.
// +37 total, +37 verifier: a keeper signing a response plan sees no check-in warning while Defend's
// verifier runs, and an unstarted plan blames Defend only when it was silent. The verifier writes its check-in after
// every healthy sweep by a conditional write (ports.ts heartbeatWriter), reads its check-in's versions for the
// unstarted-plan notice (store.ts newestWrites, plan/at-rest.ts), and holds the freshness bound's two constants
// (heartbeat.ts SWEEP_INTERVAL_S, SWEEP_TIMEOUT_S); the signer's page reads that one object, and only the verifier can
// write it. Measured at 52,349 / 21,781 / 20,442 from 52,312 / 21,744 / 20,442.
// The shared event list records an unavailable account-read projection and a failed projection write (+2).
// +69 total and verifier: standalone actions re-read the signed target identity before mutation and retain
// a closed refusal in reconciliation, including failed prior reads and resumed or inverse calls.
// +327 total and verifier: standalone dispatch deadlines, signed identity and read-back checks at the write
// boundary, fence delegation, and durable, bounded recovery with a ledger reason for an unverified undo.
// +197 total and verifier: signed-only compensation tasks, qualified fence protocol checks, and verified, scoped
// removal of mismatched policies. Previously verified holds use the signed warrant and box for reassertion.
// +2 total: the shared Lambda response decoder admits release hash and workload proof fields.
// +1,765 total, +1,291 verifier, +120 kernel: managed standing orders,
// raised once after the template and predicate readers, the
// template data and the caller templates' parked rules left the verifier. Measured at 54,711 / 23,665 / 20,562.
// +163 total, +145 verifier: judge/created-resource.ts binds a case citation to an IAM creation response,
// steps-plans.ts checks the retained CloudTrail record and builds one held action, and defend/case-input.ts
// defines the unsigned request. Measured at 55,278 / 24,180 / 19,288.
// Signed listener settings add 448 verifier lines and 601 total lines, including the scoped AWS client and
// shared signing words. Measured at 24,628 verifier lines, 55,879 total and 19,288 kernel lines.
// Signed model targets add 539 kernel lines for route and grant validation, historical model data, and ledger admission.
// Measured at 56,418 total, 24,628 verifier, and 19,827 kernel lines.
// +477 total (+497 verifier, removing 20 lines of prior total slack): installed EC2 host-isolation observation,
// exact VPC/interface/group/standby scoping, verified undo readback, and standby CloudTrail confirmation.
// hands/ec2.ts +149 (VPC-scoped prepare, per-ENI isolate/restore, fail-closed undo + readback for ENI groups and
// applied IMDS, tag-only compensation for refused forward isolate_enis), steps-plans.ts +142 (fail-closed scoped EC2
// observer with case-vs-live VPC match, empty existing group rule, and paginated ASG membership), hands/asg.ts +63
// (paginated membership, detached-host standby satisfaction, and full ASG ARN verification), judge/plan.ts +48 (exact
// VPC ARN on prepare, per-ENI ARNs on isolate_enis, exact ASG ARN or omitted standby), trail-confirm.ts +39 (exact
// group and single-instance confirmation for EnterStandby/ExitStandby), session-policy.ts +24 (split VPC vs tagged-SG
// prepare, exact-SG sealing, per-ENI isolation-group binding, instance-wide and caller-Groups refusals), tags.ts +11
// (isolation_group propagation), hands/transport.ts +11 (instanceId and verified isolation group on prepare/act
// sessions), reconcile.ts +8 (inverseReadBack for EC2 undo, compensation restore flag, prior on session),
// main.ts +2 (wire ec2 and asg read ports to planSteps). Kernel unchanged.
// Measured at 56,895 total, 25,125 verifier, and 19,827 kernel lines (zero slack on total and verifier).
// +6 total over that pin, kernel and verifier within theirs: the closed event list's five lines for the console and lane records
// the verifier never writes (preview.requests.incomplete, lane.counted.result, push.delivery.record,
// console.check.record, cases.blast.record) and the known-good expiry check that takes a date or a date-time
// (policykeys/row.ts). Measured at 56,901 total.
// ECS containment adds the signed task and network binding, ownership checks, readback and inverse,
// the scoped sessions and trail comparison, and the task attachment and rule clients.
// +15 total (verifier and kernel stay within their pins): licstate.ts carries defend_expired_at across
// Watch licences for the 72-hour renewal grace and verifier/store.ts walks buried head delete markers.
// The fold distrusts cloned credentials and reads Defend counter floors. Terminal pastes use the verifier's
// enrolled key type directly. Removing the passkey conversion saves 16 lines in both the verifier and its closure.
// +2 total for the local data directory and Node runtime refusals in the shared exit table.
// Measured after merging main at 57,544 total, 25,686 verifier and 19,836 kernel lines.
// +1,807 total (+979 verifier, consuming two lines of prior verifier slack), 18 December 2026. Five signed
// containment actions with scoped sessions and verified undo. Kernel unchanged.
// hands/kube.ts +235 (pod policy and label, dedicated group and field ownership checks), hands/entry.ts +246
// (access-entry hold, paged policy snapshots and scope restoration), hands/bucket.ts +85 (four settings or absence),
// hands/containment.ts +99 (shared target guards, receipt and readback), hands/routed.ts +4 (operation routing),
// hands/transport.ts +125 (session and ledger binding, live identity and scope), steps-plans.ts +57 (observations and hosting),
// judge/plan.ts +36 and judge/plan-judge.ts +5 (exact step bindings), session-policy.ts +14 and tags.ts +3 (session
// scope), trail-confirm.ts +36 (bucket and policy evidence), ports.ts +25 and main.ts +9 (clients and signed group).
// AWS client closure: svc/eks.ts +465 (existing cluster and entry reads plus scoped writes), svc/eks-token.ts +141
// (regional presigning and endpoint checks), svc/eks-kube.ts +143 (private interface discovery and pinned TLS),
// svc/ec2.ts +8 (cluster client wiring), s3.ts +71 (owner-bound public access block requests).
// Measured at 59,351 total, 26,663 verifier and 19,836 kernel lines (zero slack).
// +41 total, +43 verifier. actions/family.ts +5 binds the five actions to signed classes. judge/actor-acts.ts +9
// and plan-refs.ts +7 share hosting eligibility, judge/response-plan.ts +1 keys live pod checks by exact target,
// and steps-plans.ts +21 retains manual and node isolation when a pod is not observable. Kernel unchanged.
// Main changed the AWS clients by -2 lines (svc/cloudtrail-lookup.ts +7, svc/lambda.ts -21, svc/sqs.ts +12).
// Measured at 59,392 total, 26,706 verifier and 19,836 kernel lines (zero slack).
// +644 total and +697 verifier. Case plans resolve key ownership, installed IP sets, sharing and cluster grants,
// compare signed settings and live inventory again at execution, and bind follow-up to verified EC2 interfaces.
// The kernel reads the signed block-set switch. Measured at 60,036 total, 27,403 verifier and 19,835 kernel.
// +349 total, +328 verifier. Retain and read bounded mutation evidence, match each change to live facts,
// recheck deferred EC2 items, verify the scan's administrator candidates and reject non-public addresses.
// Measured at 60,385 total, 27,731 verifier and 19,835 kernel.
// +38 total from the shared AWS and Kubernetes target descriptions in defend/plan-words.ts on main.
// Measured at 60,423 total, 27,731 verifier and 19,835 kernel.
// +1,310 total. The kernel adds 111 lines for paired issuer trust and both WDL2 signatures. The verifier
// adds 1,107 for settled caller history, policy evidence, account coverage, trail binding and recovery.
// Measured at 61,733 total, 28,838 verifier and 19,946 kernel lines.
// +33 total. The verifier resolves owner-bound key references and shares the ledger's open-tranche read
// with setup. The kernel captures public-key export without a fixture. Measured at 61,766 / 28,857 / 19,948.
// Signed decoy controls and policy readers add 11 kernel lines to the verifier package.
// Measured at 61,777 total, 28,857 verifier and 19,959 kernel lines with no slack.
// The verifier bounds intake and ledger reads, refreshes creator history on scope changes, and
// checks live containment evidence before recovery. The kernel checks channel coverage, passkey
// extensions, recovery deadlines and signed scope. The shared clients handle paginated reads.
// Measured at 62,400 total, 29,310 verifier and 20,120 kernel lines with no slack.
// +179 total, +178 verifier: a standing-order batch kept by a lost undo-ledger race is judged again in the same
// wake on a fresh tip (main.ts ordersStep and sweepStandingStep, the shared ledger's reopen in steps-acts.ts), a
// firing whose hand the ledger stopped is kept and never counted (main.ts executeFiring, standing/step.ts), the
// drain line names why an append failed, and a signed act's cap slots are keyed to its hash so a retry reuses them.
// Measured at 62,579 total, 29,488 verifier and 20,120 kernel lines with no slack.
// +4 total, +3 verifier: the ledger listing refreshes before every (re)open and its entries are read through the
// loaded tip, a replayed manifest re-checks each target live, a signed act's cap slots name the act so a retry
// reuses them, and the entry-refused log event joins the catalogue.
// Measured at 62,583 total, 29,491 verifier and 20,120 kernel lines with no slack.
// +94 total, one of them in the verifier. The shared AWS clients send a throttled or failed read again inside the
// caller's own deadline, signed afresh (awslite/retry.ts), and send every write once. The verifier's paced trail
// lookups turn that off. Measured at 62,677 total, 29,492 verifier and 20,120 kernel lines with no slack.
// +758 kernel, all in the total: the release archive now holds v0.1.0's six trust files (data, 757 lines with their
// index and manifest), so a later release still reads an install that adopted v0.1.0, and the fold takes a release's
// params.json hash from its verified release.txt when no adoption signed one.
// Measured at 63,429 total, 29,486 verifier and 20,878 kernel lines.
// +97 total: awslite VPC endpoint policy bounds, proxy TLS connect deadline, and retry budget caps across
// src/awslite/{http,proxy,retry,protocol,s3}.ts and src/net/http.ts. Verifier and kernel lines are unchanged.
// Measured at 63,526 total, 29,486 verifier and 20,878 kernel lines.
// +76 verifier: an undo restores the network and metadata before the instance goes back into service
// (reconcile.ts serviceLast), restores the security groups that are left and names the deleted ones (hands/ec2.ts),
// waits for a draining instance and names a group at its maximum size (hands/asg.ts), and the trail check reads a
// scaling group's write only when it moves this instance (hands/transport.ts).
// Measured at 63,602 total, 29,568 verifier and 20,878 kernel lines with no slack.
// +83 total, +76 verifier: a pod's isolation is offered, made and confirmed only while no other network policy admits the
// pod's traffic. hands/kube.ts +72 (the namespace's policies read, one selector judged against the pod's labels, the
// same check before each write and before a confirmation), hands/containment.ts +4 (the check a confirmation asks, which
// an undo never does), and the words for each refusal and for a hold someone lifts (defend/words.ts, plan-words.ts) +7.
// Measured at 63,685 total, 29,644 verifier and 20,878 kernel lines with no slack.
// +20, all in the verifier: a pod whose isolation cannot be shown to hold is refused for that reason and never as gone,
// for one action and for a case with no step left. plan-refs.ts +8 (the closed reasons), steps-plans.ts +12 (the hand's
// answer read as one of them, on both paths).
// Measured at 63,705 total, 29,664 verifier and 20,878 kernel lines with no slack.
// +34, all in the verifier: a live isolation pages when its shared group is opened or its host gains an interface, and
// is put back from a third group once it was read back (hands/ec2.ts +2, reassert.ts +21); an overdue box gets one undo
// before it is given up (revert.ts +2); and a plan step's or firing's refused rollback ends within ten minutes, read as
// failed only once nothing of it is left (reconcile.ts +9).
// Measured at 63,739 total, 29,698 verifier and 20,878 kernel lines with no slack.
// +137 total, +123 verifier: a hold lost and not put back, and an undo that is late, each reach a person as an alert.
// reassert.ts +34 (the three losses, each paged once; an opened group ends no other host's hold), hands/ec2.ts +20 (the
// group and the interfaces read around an isolated host, a terminated host read as gone), hands/common.ts and
// hands/transport.ts +1 each; reconcile.ts +33 and revert.ts +13 (a late undo recorded once and still tried, an undo
// given up only after a call was made or its checks had their time); undone-by.ts +5 (an interface move that stands is
// not hidden by a later write); echo.ts +12 and steps.ts +4 (the alert mail). The words are defend/words.ts +14.
// Measured at 63,876 total, 29,821 verifier and 20,878 kernel lines with no slack.
//
// An undo and a hold say what really happened, and each inverse has one sender: reassert.ts +85 (three rounds per item
// with an unanswered call counted once, each step judged alone, losses kept beside a failed read, a page for a hold not
// read); undone-by.ts +39 (which writes can undo a step, from their parameters); hands/ec2.ts +28, hands/transport.ts
// +12, hands/asg.ts +3 and hands/common.ts +3 (a host read back before it leaves standby, each interface of a gone host
// read by id, protection by this install's own id); revert.ts +16, reconcile.ts +11 and plan/execute.ts +1 (what a run
// came to decides late or stuck, and a step given up on settles its plan); echo.ts +16 and steps.ts +7 (a plan's hold
// mail); steps-plans.ts +12 (a protected host's refusal pages); steps-hold.ts +7 (one trail lookup per item). The words
// are defend/words.ts +4.
// Measured at 64,120 total, 30,061 verifier and 20,878 kernel lines with no slack.
//
// +200 verifier, all in the total: live holds are undone, renewed and checked between a release's adoption and its stack
// step; the verifier's own pause stops acts, plans, follow items and standing orders until a signed resume ends it; a
// firing's slots name their claimant, so a lost record is finished or paged and a spent order leaves the event to the
// next; and an access entry's principal is checked against the protected list by its unique id.
// Measured at 63,905 total, 29,864 verifier and 20,878 kernel lines with no slack.
// +141 total, +132 verifier: recovery makes no first call for an act, a plan step or a firing under any pause, and says
// so by mail and in the plan's outcome (steps-acts.ts -2, steps.ts +12, echo.ts +3, plan/execute.ts +4); a hold undone or
// an order left waiting in an unfinished upgrade pages once (upgrade-gap.ts +48, notice-claim.ts +15, main.ts +4,
// reassert.ts +4, steps-hold.ts +3); a follow clause's closing check goes on past one sweep's reads (follow/step.ts +16);
// another principal's use of a fence policy is counted (hands/iam-fence.ts +5, trail-confirm.ts +2); and the console
// reads the end of the verifier's own pause from the verifier's rule (authority.ts +18). Outside it +9: the words
// (defend/words.ts +8) and the closed event list's defend.fence.outside line.
// Measured at 64,046 total, 29,996 verifier and 20,878 kernel lines with no slack.
// +80 total, +78 verifier: an event a pause discards is recorded, so no later delivery of it fires, and paged with a
// count (standing/firing.ts +25, standing/step.ts +28, upgrade-gap.ts +25, and the words in defend/words.ts +2);
// recovery sends a first call again only when nothing new is barred or a change of its own is proven (reconcile.ts +11,
// steps-hold.ts +1, steps-acts.ts -11); and the orders function reads the authority again after each wait on its queue,
// before it replays or judges anything (main.ts -1).
// Measured at 64,126 total, 30,074 verifier and 20,878 kernel lines with no slack.
// The two sets of changes above were each measured from 63,705 total and 29,664 verifier lines; together they add up,
// with no line of either lost.
// Measured at 64,541 total, 30,471 verifier and 20,878 kernel lines with no slack.
// +46 total, all verifier. Stop a changed restore before a rollback can return the host to service, and
// index paused events before discarding them so a lost count can be recovered.
// Measured at 64,587 total, 30,517 verifier and 20,878 kernel lines with no slack.
// +6 total, all verifier. Recheck the host within the restore read-back window before a mismatch stops the undo.
// Measured at 64,593 total, 30,523 verifier and 20,878 kernel lines with no slack.
// +18, all in the verifier: a Defend event that needs a person and cannot be worded pages with fixed words instead of
// nothing, decided by the ledger entry (echo.ts unwordedAlert, steps.ts NEEDS_PERSON and needsPerson), and the console
// origin that no mail reads is gone with its refusal.
// Measured at 64,611 total, 30,541 verifier and 20,878 kernel lines with no slack.
// +1 total: the log event for a health file a worker could not touch joins the catalogue (src/obs/events.ts).
// Measured at 64,612 total, 30,541 verifier and 20,878 kernel lines with no slack.
// +13 total, all verifier. A discard under a pause fills the event's slot too, up to 10,000 slots, so v0.1.0 never acts
// on it after a rollback (standing/firing.ts +4, main.ts +3), and a lost count still knows such a slot from a claim
// (upgrade-gap.ts -3); and a call CloudFormation makes for a caller without history is held for a person, never acted on
// (standing/trigger.ts +9).
// Measured at 64,625 total, 30,554 verifier and 20,878 kernel lines with no slack.
// +38 total, all verifier. A discard takes a numbered place below the cap, so concurrent wakes never fill past it, and
// an event whose slot write failed stays on its queue until the slot is filled (standing/firing.ts +20, main.ts -1); a
// discard is counted only once it reads back as its own (standing/step.ts +10); and T3 and T4 hold a call CloudFormation
// made for its caller (standing/trigger.ts +9).
// Measured at 64,663 total, 30,592 verifier and 20,878 kernel lines with no slack.
// +10 total, all verifier. A discard is recorded before its place is taken and names where that search began, so an event
// whose write failed finds its own place again below the slots held by then (standing/firing.ts +10).
// Measured at 64,673 total, 30,602 verifier and 20,878 kernel lines with no slack.
// +13 total, +13 kernel: the fold keeps the order it applied the adoptions in, and names the two releases each setting
// is judged by, the one it names and the one in force where it was signed, so a return is held when an older release
// could not read one.
// +8 total, +8 kernel: a vetoed decision says until when a countermand can restore it, by the same rule the stand-down's
// own view uses, so a return is held while a vetoed adoption can still come back.
// -1 total, -1 kernel: a vetoed decision always carries the end of its countermand window, and each reader compares it
// with its own reading of the time, so a clock that runs ahead cannot hide a veto that can still be reversed.
// Measured at 64,693 total, 30,602 verifier and 20,898 kernel lines with no slack.
// +5 total, all verifier: a plan step's write that met a server error stays unanswered unless a retry succeeds, so its
// undo is never skipped as if nothing had been written (plan/retry.ts).
// Measured at 64,698 total, 30,607 verifier and 20,898 kernel lines with no slack.
// +22 total, all verifier: any 5xx leaves a plan step's write unanswered, a throttling code on one included, and no
// retry is sent at or after the box's end (plan/retry.ts +5); recovery sends no forward call past the box
// (reconcile.ts +1); and a step left in flight keeps its throttle wait for recovery to record (plan/execute.ts +16).
// Measured at 64,720 total, 30,629 verifier and 20,898 kernel lines with no slack.
// +35 total, all verifier: a plan step's box is measured by a monotonic clock and its own sleeps beside the wall clock,
// so a wall clock set back never gives a write more time (plan/retry.ts +20, steps-plan-acts.ts +1, plan/execute.ts
// +2); and a wait that ended before the step had a session is recorded too (plan/execute.ts +12).
// Measured at 64,755 total, 30,664 verifier and 20,898 kernel lines with no slack.
// +11 total, all verifier: the hands ask a plan step's deadline again before each write, so a wall clock set back while
// they read gives that write no more time (plan/retry.ts +6, hands/transport.ts +3, reconcile.ts +1); and a step whose
// box ends before its first call says why it was not started (plan/execute.ts +1).
// Measured at 64,766 total, 30,675 verifier and 20,898 kernel lines with no slack.
const BUDGET = Object.freeze({ total: 64_766, verifier: 30_675, kernel: 20_898 });

/** The lines of a TypeScript source that hold a token: comments and whitespace are trivia, so they never count. */
function codeLines(text: string): number {
  const source = ts.createSourceFile("x.ts", text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const lines = new Set<number>();
  const visit = (node: ts.Node): void => {
    // A doc comment is trivia too: its tokens never count, however a rewrap changes its lines.
    if (node.kind >= ts.SyntaxKind.FirstJSDocNode && node.kind <= ts.SyntaxKind.LastJSDocNode) return;
    const children = node.getChildren(source);
    if (children.length === 0) {
      if (node.kind === ts.SyntaxKind.EndOfFileToken) return;
      const start = node.getStart(source);
      const end = Math.max(start, node.getEnd() - 1);
      // A token spanning lines (a template part, a string with continuations) counts every line it covers.
      const first = source.getLineAndCharacterOfPosition(start).line;
      const last = source.getLineAndCharacterOfPosition(end).line;
      for (let l = first; l <= last; l++) lines.add(l);
      return;
    }
    for (const child of children) visit(child);
  };
  visit(source);
  return lines.size;
}

function fileLines(path: string, text: string): number {
  if (path.endsWith(".json")) return text.split("\n").filter((l) => l.trim() !== "").length;
  return codeLines(text);
}

describe("counting a line", () => {
  it("counts code and skips blanks and comments of both kinds", () => {
    const text = [
      "// a comment",
      "",
      "/* a block",
      "   still the block */",
      "const a = 1; // trailing",
      "/** doc */ const b = 2;",
      "   ",
      'const s = "// not a comment";',
      "const t = `line one",
      "line two /* not a comment */",
      // biome-ignore lint/suspicious/noTemplateCurlyInString: the text is a TypeScript template under test.
      "${a}`;",
    ].join("\n");
    expect(codeLines(text)).toBe(6);
  });

  it("counts every line a template covers, through its substitutions", () => {
    // biome-ignore lint/suspicious/noTemplateCurlyInString: the text is a TypeScript template under test.
    expect(codeLines("const x = `a ${1 + {}.toString().length} b\n${`c`}\nd`;\n")).toBe(3);
  });

  it("counts a JSON file's non-blank lines", () => {
    expect(fileLines("d.json", '{\n  "a": 1,\n\n  "b": 2\n}\n')).toBe(4);
  });
});

describe("the verifier's size", () => {
  it("is within budget, counting every source line in its zip", { timeout: 180_000 }, () => {
    const { inputs } = trustPathBuild("verifier", ROOT);
    let total = 0;
    let verifier = 0;
    let kernel = 0;
    for (const path of inputs) {
      // The pinned address lists (src/verifier/data/) are generated data, fixed by the hashes in steps.ts BAKED and
      // checked by releaseListIssues: a reviewer reads their pin and their generator, not 15,000 lines of networks.
      if (path.startsWith("src/verifier/data/")) continue;
      const n = fileLines(path, readFileSync(join(ROOT, path), "utf8"));
      total += n;
      if (path.startsWith("src/verifier/")) verifier += n;
      if (path.startsWith("src/authority/kernel/")) kernel += n;
    }
    // Every input counts, including the obs writer and anything the verifier comes to import.
    // The verifier folds passkey facts without the console and signer's warrant rendering.
    expect(inputs).toContain("src/authority/kernel/key-class-words.ts");
    expect(inputs).not.toContain("src/authority/kernel/describe.ts");
    expect(inputs.length).toBeGreaterThan(1);
    expect(total).toBeGreaterThan(verifier);
    expect(verifier, "src/verifier/** in the zip").toBeLessThanOrEqual(BUDGET.verifier);
    expect(kernel, "src/authority/kernel/** in the zip").toBeLessThanOrEqual(BUDGET.kernel);
    expect(total, "every line in the zip").toBeLessThanOrEqual(BUDGET.total);
  });
});
