import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ExitCode } from "../model/exit.js";
import { readShares, shareKey, shareKindOf, UNSHARE_TAG } from "../verifier/actions/unshare.js";
import { ASG_OPS, asgHand } from "../verifier/hands/asg.js";
import { type Hand, routeHands } from "../verifier/hands/common.js";
import { EC2_OPS, ec2Hand, ISOLATED_KEY } from "../verifier/hands/ec2.js";
import { SHARE_OPS, shareHand } from "../verifier/hands/ec2-share.js";
import { IAM_OPS, iamHand } from "../verifier/hands/iam.js";
import { FENCE_OPS, fenceHand } from "../verifier/hands/iam-fence.js";
import { PERIMETER_OPS, perimeterHand } from "../verifier/hands/iam-perimeter.js";
import { WAF_OPS, wafHand } from "../verifier/hands/wafv2.js";
import { ChainError, type DefendEntry, EMPTY_STATE, fold, type LedgerState } from "../verifier/ledger.js";
import { type CallDraft, itemViews } from "../verifier/reconcile.js";
import type { DefendStore } from "../verifier/store.js";
import { type AnchorJudge, defendLifeLine, readDefendTexts, verifyDefendEntries } from "./defend-judge.js";
import { APPROVAL_RECORDS_UNREAD, READER_ROLE } from "./words.js";

// The printing half of `warden defend undo --print`, package-free so the setup tree prints the same undo;
// src/cli/defend-undo.ts is the CLI command over it. Warden never runs them.

type Obj = { readonly [key: string]: Json };

// The hands' inverse is pure: it reads the forward call and its recorded prior, never a port. Ports that throw make
// sure of it.
const NO_PORTS = new Proxy(
  {},
  {
    get() {
      throw new Error("printing an inverse reads no AWS");
    },
  },
);
const HANDS: Hand = routeHands([
  [IAM_OPS, iamHand(NO_PORTS as never) as unknown as Hand],
  [EC2_OPS, ec2Hand(NO_PORTS as never) as unknown as Hand],
  [ASG_OPS, asgHand(NO_PORTS as never) as unknown as Hand],
  [FENCE_OPS, fenceHand(NO_PORTS as never) as unknown as Hand],
  [PERIMETER_OPS, perimeterHand(NO_PORTS as never) as unknown as Hand],
  [WAF_OPS, wafHand(NO_PORTS as never) as unknown as Hand],
  [SHARE_OPS, shareHand(NO_PORTS as never) as unknown as Hand],
]);

const SHARED = /^arn:aws(?:-[a-z]+)*:ec2:[a-z0-9-]+::(snapshot|image)\/((?:snap|ami)-[0-9a-f]{8,17})$/;

/** A re-share's one AWS CLI line: exactly the recorded outside entries, added back. Null when any is off its shape. */
function reshareLine(d: CallDraft, region: string): string | null {
  const kind = shareKindOf(d.op);
  const m = SHARED.exec(d.resource_arn);
  const prior = d.recorded_prior as { readonly [k: string]: Json } | undefined;
  const removed = kind === null ? null : readShares(prior?.Removed, kind);
  if (kind === null || m === null || m[1] !== kind || removed === null || removed.length === 0) return null;
  // Every value is an account id, `all` or an organisation ARN (unshare.ts readShare), so it is safe inside quotes.
  const list = removed
    .map((e) => {
      const [k, v] = shareKey(e).split(/:(.*)/s) as [string, string];
      const name = { account: "UserId", group: "Group", org: "OrganizationArn", ou: "OrganizationalUnitArn" }[k];
      return `{${name}=${v}}`;
    })
    .join(",");
  return kind === "snapshot"
    ? `aws ec2 modify-snapshot-attribute --region ${region} --snapshot-id ${m[2]} --attribute createVolumePermission --create-volume-permission 'Add=[${list}]'`
    : `aws ec2 modify-image-attribute --region ${region} --image-id ${m[2]} --launch-permission 'Add=[${list}]'`;
}

/** A shell word: single-quoted, and only from a closed set (ARN, id and tag characters). Null otherwise. */
export function shellArg(v: Json | undefined): string | null {
  if (typeof v !== "string" || v.length === 0 || v.length > 2048) return null;
  return /^[A-Za-z0-9_+=,.@:/-]+$/.test(v) ? `'${v}'` : null;
}

const IAM_NAME =
  /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:(role|user)\/(?:[A-Za-z0-9_+=,.@/-]*\/)?([A-Za-z0-9_+=,.@-]{1,128})$/;
const INSTANCE = /^arn:aws(?:-[a-z]+)*:ec2:[a-z0-9-]+:[0-9]{12}:instance\/(i-[0-9a-f]{8,17})$/;

/** The commands for one inverse step, or the reason none is printed. */
export function inverseCommands(d: CallDraft, act12: string): { readonly lines: string[] } | { readonly why: string } {
  const p = d.params;
  const prior = (d.recorded_prior ?? null) as Obj | null;
  const region = shellArg(d.region);
  const iam = IAM_NAME.exec(d.resource_arn);
  const kind = iam?.[1] === "role" ? "role" : "user";
  const name = shellArg(iam?.[2]);
  const flag = `--${kind}-name ${name}`;
  const unsafe = { why: "a value in this step is outside the characters a printed command may carry" };
  switch (d.op) {
    case "detach_role_policy":
    case "detach_user_policy":
    case "detach_perimeter":
    case "remove_role_fence":
    case "remove_user_fence": {
      const arn = shellArg(p.PolicyArn);
      if (name === null || arn === null) return unsafe;
      return { lines: [`aws iam detach-${kind}-policy ${flag} --policy-arn ${arn}`] };
    }
    case "untag_role":
    case "untag_user": {
      const key = shellArg(p.Key);
      if (name === null || key === null) return unsafe;
      return { lines: [`aws iam untag-${kind} ${flag} --tag-keys ${key}`] };
    }
    case "restore_role_permissions_boundary":
    case "restore_user_permissions_boundary": {
      if (name === null) return unsafe;
      if (prior === null || !Object.hasOwn(prior, "PermissionsBoundary")) return { why: "no prior was recorded" };
      if (prior.PermissionsBoundary === null) return { lines: [`aws iam delete-${kind}-permissions-boundary ${flag}`] };
      const was = shellArg(prior.PermissionsBoundary);
      if (was === null) return unsafe;
      return { lines: [`aws iam put-${kind}-permissions-boundary ${flag} --permissions-boundary ${was}`] };
    }
    case "reactivate_access_key": {
      const key = shellArg(p.AccessKeyId);
      if (name === null || key === null) return unsafe;
      if (prior === null || !Object.hasOwn(prior, "Status")) return { why: "no prior was recorded" };
      if (prior.Status !== "Active") return { why: "the key was not active before, so nothing is turned back on" };
      return { lines: [`aws iam update-access-key ${flag} --access-key-id ${key} --status Active`] };
    }
    case "untag_instance": {
      const id = shellArg(INSTANCE.exec(d.resource_arn)?.[1]);
      if (id === null || region === null) return unsafe;
      return {
        lines: [`aws ec2 delete-tags --region ${region} --resources ${id} --tags 'Key=${ISOLATED_KEY},Value=${act12}'`],
      };
    }
    case "restore_metadata": {
      const id = shellArg(INSTANCE.exec(d.resource_arn)?.[1]);
      if (id === null || region === null) return unsafe;
      const was = prior?.HttpEndpoint;
      if (was !== "enabled" && was !== "disabled") return { why: "no prior was recorded" };
      if (was === "disabled") return { why: "the metadata endpoint was off before, so nothing is turned back on" };
      return {
        lines: [
          `aws ec2 modify-instance-metadata-options --region ${region} --instance-id ${id} --http-endpoint enabled`,
        ],
      };
    }
    case "restore_eni_groups": {
      const enis = Array.isArray(prior?.Enis) ? (prior.Enis as readonly Obj[]) : null;
      if (enis === null || region === null) return { why: "no prior was recorded" };
      const lines: string[] = [];
      for (const e of enis) {
        const eni = shellArg(e.NetworkInterfaceId);
        const groups = Array.isArray(e.Groups) ? e.Groups.map((g) => shellArg(g)) : [null];
        if (eni === null || groups.length === 0 || groups.some((g) => g === null)) return unsafe;
        lines.push(
          `aws ec2 modify-network-interface-attribute --region ${region} --network-interface-id ${eni} --groups ${groups.join(" ")}`,
          `aws ec2 delete-tags --region ${region} --resources ${eni} --tags 'Key=${ISOLATED_KEY},Value=${act12}'`,
        );
      }
      return { lines };
    }
    case "exit_standby": {
      const id = shellArg(INSTANCE.exec(d.resource_arn)?.[1]);
      if (id === null || region === null) return unsafe;
      if (prior === null || !Object.hasOwn(prior, "AutoScalingGroupName")) return { why: "no prior was recorded" };
      if (prior.AutoScalingGroupName === null || prior.LifecycleState === "Standby") {
        return { why: "the instance was not in service in a group before, so nothing is put back" };
      }
      const group = shellArg(prior.AutoScalingGroupName);
      if (group === null) return unsafe;
      return {
        lines: [
          `aws autoscaling exit-standby --region ${region} --auto-scaling-group-name ${group} --instance-ids ${id}`,
        ],
      };
    }
    // the re-share is what an early revert would do; the box's end never does it by itself.
    case "reshare_snapshot":
    case "reshare_image": {
      const line = region === null ? null : reshareLine(d, region);
      return line === null ? unsafe : { lines: [line] };
    }
    case "untag_snapshot":
    case "untag_image": {
      const id = shellArg(SHARED.exec(d.resource_arn)?.[2]);
      if (id === null || region === null) return unsafe;
      return {
        lines: [`aws ec2 delete-tags --region ${region} --resources ${id} --tags 'Key=${UNSHARE_TAG},Value=${act12}'`],
      };
    }
    default:
      return { why: "this release prints no command for this step" };
  }
}

export interface UndoStep {
  readonly item: number;
  readonly step: number;
  readonly op: string;
  readonly account: string;
  readonly target: string;
  readonly receipt: "applied" | "failed" | "open";
  readonly result: { readonly lines: string[] } | { readonly why: string };
}

export type UndoPlan =
  | { readonly kind: "none" }
  | { readonly kind: "nothing_left"; readonly drill: boolean }
  | { readonly kind: "nothing_ran" }
  | { readonly kind: "scope_mismatch"; readonly item: number; readonly step: number }
  | { readonly kind: "steps"; readonly act12: string; readonly steps: readonly UndoStep[] };

/** The remaining inverse of the act a 12-character id names. Pure; entries are the whole chain, oldest first. */
export function undoPlan(entries: readonly DefendEntry[], act12: string): UndoPlan {
  let state: LedgerState = EMPTY_STATE;
  for (const e of entries) state = fold(state, e);
  const accepted = entries.find((e) => e.kind === "accepted" && e.act === act12);
  if (accepted === undefined) return { kind: "none" };
  const body = (accepted.request as Obj).body as Obj;
  const active = new Set([...state.active.keys()].filter((k) => k.startsWith(`${act12}.`)));
  if (active.size === 0) return { kind: "nothing_left", drill: body.drill === true };
  const steps: UndoStep[] = [];
  let ran = false;
  for (const v of itemViews(entries, active)) {
    for (const bound of [...v.forward].reverse()) {
      const slot = v.fwd.get(bound.step);
      if (slot === undefined) continue;
      ran = true;
      const f = slot.first;
      if (
        f.op !== bound.op ||
        f.account !== bound.account ||
        f.region !== bound.region ||
        f.resource_arn !== bound.resource_arn ||
        canon(f.params ?? null) !== canon(bound.params)
      ) {
        return { kind: "scope_mismatch", item: v.item, step: bound.step };
      }
      if (v.inv.get(bound.step)?.state === "applied") continue;
      const step = {
        item: v.item,
        step: bound.step,
        op: bound.op,
        account: bound.account,
        target: bound.resource_arn,
        receipt: slot.state,
      };
      let draft: CallDraft | null;
      try {
        draft = HANDS.inverse(v.act_hash, f);
      } catch {
        steps.push({ ...step, result: { why: "this release prints no command for this step" } });
        continue;
      }
      if (draft === null) continue;
      steps.push({ ...step, op: draft.op, result: inverseCommands(draft, act12) });
    }
  }
  if (!ran) return { kind: "nothing_ran" };
  return steps.length === 0 ? { kind: "nothing_left", drill: false } : { kind: "steps", act12, steps };
}

const safe = (t: string): string => t.replace(/[^\x20-\x7e]/g, "?");

export function renderUndo(plan: UndoPlan, act12: string): string {
  if (plan.kind === "none") return `No act ${act12} was accepted in this Defend ledger. Nothing to print.\n`;
  if (plan.kind === "scope_mismatch")
    return `The receipt for act ${act12} item ${plan.item} step ${plan.step} differs from the signed operation. Run warden verify --defend.\n`;
  if (plan.kind === "nothing_ran") return `No step of act ${act12} has run yet, so there is nothing to undo.\n`;
  if (plan.kind === "nothing_left") {
    return plan.drill
      ? `Action ${act12} was a test run and changed nothing.\n`
      : `Action ${act12} has nothing left to undo: every item is undone, moot or put back.\n`;
  }
  const out = [
    `# The remaining undo of act ${act12}, newest step first.`,
    "# Warden never runs these. Run them yourself only if the verifier is gone, with credentials in the named account.",
    "# Each undoes only Warden's own change: check the target still carries it before you run a line.",
  ];
  let account = "";
  for (const st of plan.steps) {
    if (st.account !== account) {
      account = st.account;
      out.push(`# account ${account}`);
    }
    const receipt = { applied: "applied", failed: "failed", open: "no outcome recorded" }[st.receipt];
    out.push(
      `# item ${st.item} step ${st.step}: ${st.op}`,
      `# signed target ${st.target}; forward receipt: ${receipt}`,
    );
    if ("lines" in st.result) out.push(...st.result.lines);
    else out.push(`# not printed: ${st.result.why}`);
  }
  return `${out.map(safe).join("\n")}\n`;
}

/**
 * The undo for one act, from a Defend ledger and an anchor judge: the ledger must verify, the act's signatures must
 * verify at their anchors, and only then are the commands printed.
 */
export async function undoFromLedger(
  store: DefendStore,
  judge: () => Promise<AnchorJudge>,
  act12: string,
  // What to do when the ledger is unread, for the session this caller reads it with.
  unread = `The Defend ledger could not be read with this session. ${READER_ROLE}`,
): Promise<{ readonly text: string; readonly code: number }> {
  const failed = (text: string) => ({ text, code: ExitCode.FAILED });
  const read = await readDefendTexts(store).catch(() => null);
  if (read === null) return failed(`${unread}\n`);
  if (!read.ok) {
    return failed(
      `The Defend ledger does not verify (${read.reason}), so no undo is printed from it. Run warden verify --defend.\n`,
    );
  }
  // The commands are built from the recorded priors of an accepted act, so the act's authority is checked first, as
  // verify --defend checks it: a chain that links is not enough, every signature must verify against the keepers at its
  // anchor, with the scanner's anchor judge: an anchor the recompute would split is refused here too.
  let anchors: AnchorJudge;
  try {
    anchors = await judge();
  } catch {
    return failed(`${APPROVAL_RECORDS_UNREAD}\n`);
  }
  const v = verifyDefendEntries(read.texts, anchors);
  if (v.verdict === "unread") return failed(`${APPROVAL_RECORDS_UNREAD}\n`);
  if (v.verdict === "broken" || v.verdict === "tampered") {
    return failed(
      `The Defend ledger does not verify (${v.verdict}), so no undo is printed from it. Run warden verify --defend.\n`,
    );
  }
  const act = v.acts.find((a) => a.act12 === act12);
  if (act !== undefined && (act.signatures.length === 0 || act.signatures.some((x) => x.result !== "verified"))) {
    return failed(
      `The signatures on act ${act12} do not verify, so no undo is printed for it. Run warden verify --defend.\n`,
    );
  }
  const entries = read.texts.map((t) => JSON.parse(t) as DefendEntry);
  let plan: UndoPlan;
  try {
    plan = undoPlan(entries, act12);
  } catch (e) {
    // The bucket changed between the load and this read: refuse rather than print from a chain that did not hold.
    if (!(e instanceof ChainError)) throw e;
    return failed("The Defend ledger changed while it was read, so no undo is printed. Run it again.\n");
  }
  const recorded = (act?.life ?? [])
    .filter((entry) => ["reverted", "compensated", "moot", "undone_externally", "revert_failed"].includes(entry.kind))
    .map(defendLifeLine)
    .flatMap((line) => (line === null ? [] : [`# ${safe(line)}\n`]))
    .join("");
  return {
    text: recorded + renderUndo(plan, act12),
    code: plan.kind === "none" || plan.kind === "scope_mismatch" ? ExitCode.FAILED : ExitCode.OK,
  };
}
