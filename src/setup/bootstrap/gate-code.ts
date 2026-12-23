import { createHash } from "node:crypto";
import { z } from "zod";
import { templateUrl } from "../../gate/apply/copies.js";
import { bootstrapWindow } from "../../gate/mode.js";
import { verifyStocked } from "../../gate/release-load.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { guardedCloudFormationSend } from "../../install/cfn-guarded-send.js";
import { CloudFormationOutcomeUnknown } from "../../install/cfn-reconciliation.js";
import { isGateZipVersion, releaseObjectKey, STACK_NAMES } from "../../install/contract.js";
import { inProgress, type WindowPort, windowDeployRoleName } from "../../install/deploy-window.js";
import { type InWindow, inCreateWindow, inOperationWindow } from "../../install/deploy-window-caller.js";
import { deploymentCodeLocation } from "../../install/deployment-intent.js";
import { gateArchiveStore } from "../../install/gate-archive.js";
import { parseTemplateStrict } from "../../release/canon.js";
import { releaseCommand } from "../../release/command.js";
import { readStockedFacts, type StockedFacts } from "../../release/text.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { semverStrict } from "../../vulns/versions/semver.js";
import { type ChangeRow, replacedRows, rowWords } from "../changeset.js";
import { type GateGenesisStatus, readChangeSet, readLedger } from "../gate-client.js";
import { readPositionZero } from "../genesis.js";
import { logEncryptionUpdate, logKeyUpgradeRequired, readInstallLogSettings, stackOutput } from "../log-key-upgrade.js";
import { formatSetupRefusal, raiseSetupRefusal } from "../refusal.js";
import { verifiedDeploymentArchive } from "../release-code.js";
import { windowRefusalLines } from "../window.js";
import { type Described, describe, firstFailure, GATE_TEMPLATE, GATE_ZIP, STACK_POLLS } from "./index.js";

// Before genesis, the gate's code moves to the stored release only by the administrator: A02 creates the gate on its
// release and never updates it, A03 stocks every later release, and the gate's own pre-genesis plans keep its code
// (mode.ts gateStackPins). So `warden base-update` brings it along: one UPDATE change set of wardensec-gate on the
// release's verified template, read by CloudFormation from the release bucket at its content address, with the
// release's stocked zip at the version S3 holds and every other parameter its live value, run as Wardensec-Deploy
// inside the administrator's deploy window. After genesis the gate's code moves only by a signed release.adopt, so
// genesis is read from the ledger itself: the gate's GenesisHash is filled in only at A13, after genesis is written.
// It never moves the gate to an older release.

export const GATE_STACK = STACK_NAMES.gate;
const SETTLED = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]);

const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const HEX64 = /^[0-9a-f]{64}$/;
/** As many stocked releases as the gate itself reads (head-wiring.ts MAX_STOCKED_RELEASES). */
const MAX_STOCKED_RELEASES = 32;
const MAX_LIST_PAGES = 8;
const MAX_RELEASE_TEXT_BYTES = 1024 * 1024;
/** The three parameters the move sets; every other one keeps its live value. */
export const GATE_CODE_PARAMETERS = ["GateZipKey", "GateZipSha256", "GateZipVersion"] as const;
const TemplateOut = z.object({ TemplateBody: z.string().optional() });
const HeldChangeSet = z.object({
  ChangeSetId: z.string().optional(),
  ChangeSetName: z.string().optional(),
  StackId: z.string().optional(),
  ExecutionStatus: z.string().optional(),
});
const goneChangeSet = (e: unknown) =>
  e instanceof AwsCallError && ["ChangeSetNotFound", "ChangeSetNotFoundException"].includes(e.code);
const CreateOut = z.object({ Id: z.string().optional() });
const HeadOut = z.object({ ChecksumSHA256: z.string().optional(), VersionId: z.string().optional() });
const ListOut = z.object({
  Contents: z.array(z.object({ Key: z.string().optional() })).optional(),
  IsTruncated: z.boolean().optional(),
  NextContinuationToken: z.string().optional(),
});
const GetOut = z.object({ Body: z.unknown() });
const sha256 = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
const short = (hex: string) => hex.slice(0, 12);

export type GateCodeCode =
  | "BASE_UPDATE_NOT_SETTLED"
  // Whether genesis is written was not read: the move is refused rather than taken as pre-genesis.
  | "BASE_UPDATE_GENESIS_UNREAD"
  // The gate runs a newer release than the target, or its own cannot be read.
  | "BASE_UPDATE_DOWNGRADE"
  | "BASE_UPDATE_TEMPLATE_REFUSED"
  | "BASE_UPDATE_GATE_NOT_STOCKED"
  | "BASE_UPDATE_CHANGE_SET_FAILED"
  | "BASE_UPDATE_CHANGE_REFUSED"
  | "BASE_UPDATE_FAILED"
  // The gate stack's install identity could not be verified for its V2 marker.
  | "stale";

/** What the gate runs against what the release ships: the zip's and the template's SHA-256 each. */
export interface GateCodeRead {
  readonly zip: { readonly live: string; readonly release: string };
  /** `live` is null when the template was not read (the installer's row reads parameters only). */
  readonly template: { readonly live: string | null; readonly release: string };
  readonly genesis: boolean;
}

export type GateCodePlan =
  | { state: "absent" }
  | { state: "current"; read: GateCodeRead }
  | { state: "after_genesis"; read: GateCodeRead }
  | {
      state: "planned";
      read: GateCodeRead;
      changeSetId: string;
      stackId: string;
      logsKey?: string;
      name: string;
      rows: readonly ChangeRow[];
      /** The stored release's name, for the commands its refusals print. */
      release: string;
    }
  | { state: "refused"; code: GateCodeCode; detail: string };

export interface GateCodeDeps {
  aws: AwsCaller;
  window: WindowPort;
  region: string;
  sleep(ms: number): Promise<void>;
  pollMs?: number;
  trust?: { readonly builtInRoot: Uint8Array; readonly allowTestRoots?: boolean } | null;
  /**
   * The live gate's `status` (src/setup/gate-client.ts readGateStatus); null when it cannot be invoked. Absent, the
   * ledger is read directly. The authority bucket admits the gate and reader roles alone, so an administrator's own
   * session cannot read position 0, and the gate is the one that knows.
   */
  gateStatus?: () => Promise<GateGenesisStatus | null>;
  /** The second now, for the gate stack's bootstrap window. */
  now?: () => number;
  /** Records an exact request before it is sent; false when an earlier run already recorded it. */
  recordIntent?(request: Readonly<Record<string, unknown>>): boolean | void;
}

const liveOf = (d: Described): Record<string, string> =>
  Object.fromEntries((d.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""]));

/** The gate's code against the release's; null when there is no gate yet. Reads only. */
export async function readGateCode(
  aws: AwsCaller,
  release: VerifiedRelease,
  withTemplate = true,
): Promise<GateCodeRead | null> {
  const d = await describe(aws, GATE_STACK);
  if (d === null) return null;
  const live = liveOf(d);
  const t = withTemplate
    ? await aws.call("cloudformation", "GetTemplate", { StackName: GATE_STACK, TemplateStage: "Original" }, TemplateOut)
    : null;
  const line = (name: string) => release.text.files.find((f) => f.name === name)?.sha256 ?? "";
  return {
    zip: { live: live.GateZipSha256 ?? "", release: line(GATE_ZIP) },
    template: {
      live: t === null ? null : t.TemplateBody === undefined ? "" : sha256(t.TemplateBody),
      release: line(GATE_TEMPLATE),
    },
    genesis: (live.GenesisHash ?? "") !== "",
  };
}

/** One line for the walk when the gate runs other code than the stored release; null when it runs the release's. */
export function gateBehindLine(r: GateCodeRead | null, release: string): string | null {
  const template = r?.template.live ?? null;
  if (r === null || (r.zip.live === r.zip.release && (template === null || template === r.template.release)))
    return null;
  const what =
    template === null
      ? `The install service runs wardensec-gate.zip ${short(r.zip.live) || "unread"}; the stored release ships ${short(r.zip.release)}.`
      : `The install service runs wardensec-gate.zip ${short(r.zip.live) || "unread"} on template ${short(template) || "unread"}; the stored release ships ${short(r.zip.release)} on ${short(r.template.release)}.`;
  return r.genesis
    ? `${what} After the first signature it moves only by a signed release.adopt.`
    : `${what} Before the first signature the AWS administrator moves it: ${releaseCommand("base-update", undefined, ["--plan"], release)}, then ${releaseCommand("base-update", undefined, [], release)}.`;
}

/** Null when AWS's change list for the move only adds or modifies in place, a Lambda version aside. */
export function gateRowRefusal(rows: readonly ChangeRow[]): string | null {
  const replaced = new Set(replacedRows(rows));
  const bad = rows.filter(
    (r) =>
      r.action === "Remove" ||
      (replaced.has(r) && r.resourceType !== "AWS::Lambda::Version") ||
      (r.logicalId === "GateLogGroup" && !logEncryptionUpdate(r, "GateLogGroup")),
  );
  if (bad.length === 0) return null;
  return `AWS would ${bad.map((r) => rowWords(r, replaced.has(r))).join(", ")}; moving the install service's code may only add or modify in place`;
}

async function stocked(
  aws: AwsCaller,
  bucket: string,
  account: string,
  hex: string,
): Promise<{ ok: true; key: string; version: string } | { ok: false }> {
  const key = releaseObjectKey(hex);
  try {
    const head = await aws.call(
      "s3",
      "HeadObject",
      { Bucket: bucket, Key: key, ChecksumMode: "ENABLED", ExpectedBucketOwner: account },
      HeadOut,
    );
    const version = head.VersionId ?? "";
    if (head.ChecksumSHA256 !== Buffer.from(hex, "hex").toString("base64") || !isGateZipVersion(version)) {
      return { ok: false };
    }
    return { ok: true, key, version };
  } catch (e) {
    if (e instanceof AwsCallError && (e.httpStatus === 404 || e.httpStatus === 403 || e.code === "NotFound")) {
      return { ok: false };
    }
    throw e;
  }
}

/**
 * What the live gate says about genesis, as far as it is believed. The gate is the authority on whether genesis is
 * written, and the direction it errs matters: "written" (a genesis hash, or post_genesis) only narrows what this
 * command may do, so it is believed as said. "Not written" widens it, so a replaced gate must not be able to say it:
 * it is taken only while the gate stack's own parameters, read from CloudFormation by this session, keep the
 * bootstrap window open (GateBootstrap yes, within 72 hours of the stack's creation; src/gate/mode.ts). Anything else,
 * including a gate that cannot be invoked, is no answer, with the reason when the gate did say pre_genesis.
 */
async function gateSays(
  deps: Pick<GateCodeDeps, "gateStatus" | "now">,
  live: Record<string, string>,
  created: Date | undefined,
): Promise<{ answer: boolean } | { answer: null; why: string | null }> {
  let said: GateGenesisStatus | null = null;
  try {
    said = (await deps.gateStatus?.()) ?? null;
  } catch {
    said = null;
  }
  if (said === null) return { answer: null, why: null };
  if (said.genesis_hash !== null || said.mode === "post_genesis") return { answer: true };
  if (said.mode !== "pre_genesis") return { answer: null, why: null };
  const window = bootstrapWindow(
    { params: live, created_ms: created?.getTime() ?? Number.NaN },
    (deps.now ?? Date.now)(),
  );
  return window.open
    ? { answer: false }
    : { answer: null, why: `the install service says pre_genesis, but ${window.issue.detail}` };
}

/**
 * Whether genesis is written: the gate's GenesisHash, then the live gate's own answer (gateSays), then position 0 of
 * the authority bucket the gate names, or of the bucket the hub names, read with this session. Unread is never taken
 * for "no genesis".
 */
async function genesisOf(
  deps: Pick<GateCodeDeps, "aws" | "gateStatus" | "now">,
  live: Record<string, string>,
  account: string,
  created: Date | undefined,
): Promise<boolean | { readonly unread: string }> {
  const { aws } = deps;
  if ((live.GenesisHash ?? "") !== "") return true;
  const asked = await gateSays(deps, live, created);
  if (asked.answer !== null) return asked.answer;
  const zero = (bucket: string) => readPositionZero(aws, bucket, account);
  const named = live.AuthorityBucket ?? "";
  const unread = (u: { readonly unread: string }) => ({
    unread: asked.why === null ? u.unread : `${u.unread}; ${asked.why}`,
  });
  if (named !== "") {
    const held = BUCKET.test(named)
      ? await zero(named)
      : { unread: "the install service's AuthorityBucket is not a bucket name" };
    if (held === "present") return true;
    if (held !== "absent") return unread(held);
  }
  const ledger = await readLedger(aws, account, zero);
  return ledger === "genesis" ? true : ledger === "pre_genesis" ? false : unread(ledger);
}

async function bodyOf(got: { Body: unknown }): Promise<Uint8Array | null> {
  const body = got.Body as { transformToByteArray?: unknown } | null | undefined;
  if (body === null || typeof body !== "object" || typeof body.transformToByteArray !== "function") return null;
  return (await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array;
}

type Stocked = StockedFacts & { readonly sha: string };
type Running = {
  readonly found: Stocked[];
  readonly unread: { readonly sha: string; readonly why: string }[];
  readonly more: boolean;
  readonly clash: readonly [Stocked, Stocked] | null;
};

async function getObject(aws: AwsCaller, bucket: string, account: string, key: string): Promise<Uint8Array | null> {
  try {
    return await bodyOf(
      await aws.call("s3", "GetObject", { Bucket: bucket, Key: key, ExpectedBucketOwner: account }, GetOut),
    );
  } catch (e) {
    if (e instanceof AwsCallError && (e.code === "NoSuchKey" || e.httpStatus === 404)) return null;
    throw e;
  }
}

/** The stocked releases running `zip`, each release.txt unread and why, and two sharing a seq. */
async function stockedRunning(
  deps: Pick<GateCodeDeps, "aws" | "trust">,
  bucket: string,
  account: string,
  zip: string,
  target: Stocked,
): Promise<Running> {
  const { aws } = deps;
  const shas: string[] = [];
  let token: string | undefined;
  for (let page = 0; page < MAX_LIST_PAGES; page++) {
    const out = await aws.call(
      "s3",
      "ListObjectsV2",
      {
        Bucket: bucket,
        Prefix: "stock/",
        ExpectedBucketOwner: account,
        ...(token === undefined ? {} : { ContinuationToken: token }),
      },
      ListOut,
    );
    for (const c of out.Contents ?? []) {
      const sha = /^stock\/([0-9a-f]{64})\.txt$/.exec(c.Key ?? "")?.[1];
      if (sha !== undefined) shas.push(sha);
    }
    token = out.IsTruncated === true ? out.NextContinuationToken : undefined;
    if (token === undefined) break;
  }
  const more = token !== undefined || shas.length > MAX_STOCKED_RELEASES;
  const found: Stocked[] = [];
  const signed: Stocked[] = [];
  const unread: Running["unread"] = [];
  const bySeq = new Map<number, Stocked>([[target.seq, target]]);
  let clash: Running["clash"] = null;
  const store = { get: (key: string) => getObject(aws, bucket, account, key) };
  for (const sha of shas.sort().slice(0, MAX_STOCKED_RELEASES)) {
    const bytes = await getObject(aws, bucket, account, releaseObjectKey(sha));
    const read =
      bytes === null
        ? { ok: false as const, why: "is absent" }
        : bytes.length > MAX_RELEASE_TEXT_BYTES
          ? { ok: false as const, why: "is too large" }
          : readStockedFacts(bytes, sha);
    if (!read.ok) {
      unread.push({ sha, why: read.why });
      continue;
    }
    const facts = { ...read.facts, sha };
    const prior = bySeq.get(facts.seq);
    if (prior !== undefined && prior.release !== facts.release) clash ??= [prior, facts];
    bySeq.set(facts.seq, facts);
    if (facts.files.get(GATE_ZIP) !== zip) continue;
    found.push(facts);
    const v = deps.trust
      ? await verifyStocked(store, sha, deps.trust.builtInRoot, deps.trust.allowTestRoots === true)
      : null;
    if (v?.ok === true) signed.push({ ...facts, release: v.release.text.release, seq: v.release.text.seq });
  }
  return { found: signed.length > 0 ? signed : found, unread, more, clash };
}

function releaseOrder(a: Pick<StockedFacts, "release" | "seq">, b: Pick<StockedFacts, "release" | "seq">) {
  if (a.seq !== b.seq) return a.seq > b.seq ? 1 : -1;
  return semverStrict.compare(a.release.slice(1), b.release.slice(1));
}

export type GateCodePeek =
  | { state: "absent" }
  | { state: "current" }
  | { state: "after_genesis" }
  | { state: "needs_update" }
  | { state: "refused"; code: GateCodeCode; detail: string };

/** Reads whether the gate stack needs a pre-genesis update without opening a deploy window. */
export async function peekGateCodeState(deps: GateCodeDeps, release: VerifiedRelease): Promise<GateCodePeek> {
  const read = await readGateCode(deps.aws, release);
  if (read === null) return { state: "absent" };
  if (read.zip.live === read.zip.release && read.template.live === read.template.release) return { state: "current" };
  const d = await describe(deps.aws, GATE_STACK);
  if (d === null) return { state: "absent" };
  const live = liveOf(d);
  const account = /:([0-9]{12}):stack\//.exec(d.StackId ?? "")?.[1] ?? "";
  const genesis = await genesisOf(deps, live, account, d.CreationTime);
  if (genesis === true) return { state: "after_genesis" };
  if (genesis !== false) {
    return {
      state: "refused",
      code: raiseSetupRefusal("BASE_UPDATE_GENESIS_UNREAD", "APPROVED"),
      detail: `whether the first signature is written was not read (${genesis.unread}); after the first signature the install service's code moves only by a signed release.adopt, so nothing was changed`,
    };
  }
  return { state: "needs_update" };
}

async function installedGateRole(deps: GateCodeDeps, gate: Described): Promise<boolean> {
  const [, partition, , region, account] = gate.StackId?.split(":") ?? [];
  if (
    !partition ||
    !/^aws(?:-[a-z]+)*$/.test(partition) ||
    region !== deps.region ||
    !account ||
    !/^[0-9]{12}$/.test(account)
  )
    return false;
  const role = `arn:${partition}:iam::${account}:role/${windowDeployRoleName(deps.window)}`;
  const live = liveOf(gate);
  if (gate.RoleARN !== role || (live.DeployRoleSuffix ?? "") !== (deps.window.roleGeneration === "2" ? "V2" : ""))
    return false;
  const base = await describe(deps.aws, STACK_NAMES.base, true, true).catch(() => null);
  return (
    !!base &&
    base.RoleARN === undefined &&
    stackOutput(base, "DeployRoleArn") === role &&
    !!live.InstallId &&
    liveOf(base).InstallId === live.InstallId
  );
}

/** Plans the move: reads, checks and makes the change set; executes nothing. */
export async function planGateCode(
  deps: GateCodeDeps,
  release: VerifiedRelease,
  template: Uint8Array | null,
  name: string,
): Promise<GateCodePlan> {
  const stop = (code: GateCodeCode, detail: string): GateCodePlan => ({ state: "refused", code, detail });
  const baseUpdate = (args: readonly string[] = []) =>
    releaseCommand("base-update", undefined, args, release.text.release);
  const read = await readGateCode(deps.aws, release);
  if (read === null) return { state: "absent" };
  if (read.zip.live === read.zip.release && read.template.live === read.template.release) {
    return { state: "current", read };
  }
  const d = await describe(deps.aws, GATE_STACK);
  if (d === null) return { state: "absent" };
  const live = liveOf(d);
  const account = /:([0-9]{12}):stack\//.exec(d.StackId ?? "")?.[1] ?? "";
  const genesis = await genesisOf(deps, live, account, d.CreationTime);
  if (genesis === true) return { state: "after_genesis", read: { ...read, genesis: true } };
  if (genesis !== false) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_GENESIS_UNREAD", "APPROVED"),
      `whether the first signature is written was not read (${genesis.unread}); after the first signature the install service's code moves only by a signed release.adopt, so nothing was changed`,
    );
  }
  if (!HEX64.test(read.zip.release)) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
      `the stored release lists no ${GATE_ZIP}`,
    );
  }
  if (template === null || !HEX64.test(read.template.release) || sha256(template) !== read.template.release) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
      `${GATE_TEMPLATE}: the bytes differ from the release's line`,
    );
  }
  const status = d.StackStatus ?? "";
  if (!SETTLED.has(status)) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_NOT_SETTLED", "APPROVED"),
      `${GATE_STACK} is ${/^[A-Z_]{1,40}$/.test(status) ? status : "in an unknown status"}; run this again once it has settled`,
    );
  }
  const role = d.RoleARN ?? "";
  const bucket = live.ReleaseBucket ?? "";
  if (!(await installedGateRole(deps, d)) || !BUCKET.test(bucket) || account === "") {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_NOT_SETTLED", "APPROVED"),
      `${GATE_STACK} must use the base stack's ${windowDeployRoleName(deps.window)} role and name a release bucket`,
    );
  }
  let gateStore: ReturnType<typeof gateArchiveStore> = null;
  let hasLogKey = false;
  try {
    const parsed = parseTemplateStrict(template);
    gateStore = gateArchiveStore(parsed);
    hasLogKey = Object.hasOwn((parsed as { Parameters?: object }).Parameters ?? {}, "LogsKeyArn");
  } catch {
    // Unknown bindings refuse before proposing the update.
  }
  if (gateStore === null)
    return stop(
      raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
      "the signed Gate archive location could not be verified",
    );
  const protectedZip = gateStore === "deployment";
  const line = release.text.files.find(({ name }) => name === GATE_ZIP);
  const deploy = deploymentCodeLocation({
    account,
    storeRegion: deps.region,
    installId: live.InstallId ?? "",
    sha256: read.zip.release,
  });
  const zip = protectedZip
    ? line && line.sha256 === read.zip.release && /^[a-z2-7]{8}$/.test(live.InstallId ?? "")
      ? await verifiedDeploymentArchive(deps.aws, account, deploy.bucket, line)
      : null
    : await stocked(deps.aws, bucket, account, read.zip.release).then((object) => (object.ok ? object.version : null));
  const tpl = await stocked(deps.aws, bucket, account, read.template.release);
  if (zip === null || !tpl.ok) {
    if (zip === null && protectedZip)
      return stop(
        raiseSetupRefusal("BASE_UPDATE_GATE_NOT_STOCKED", "APPROVED"),
        `The signed Gate archive could not be verified in ${deploy.bucket}. Run warden setup go from the approved administrator session.`,
      );
    return stop(
      raiseSetupRefusal("BASE_UPDATE_GATE_NOT_STOCKED", "APPROVED"),
      `the stored release's ${zip === null ? GATE_ZIP : GATE_TEMPLATE} is not in ${bucket} at its content address; run ${releaseCommand("setup", undefined, [], release.text.release)} (A03 loads it), then this again`,
    );
  }
  const target = release.text;
  let running: Running;
  try {
    running = await stockedRunning(deps, bucket, account, read.zip.live, {
      release: target.release,
      seq: target.seq,
      files: new Map(),
      sha: release.release_sha256,
    });
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    return stop(
      raiseSetupRefusal("BASE_UPDATE_DOWNGRADE", "APPROVED"),
      `the loaded releases in ${bucket} were not read (${e.code}); nothing was changed`,
    );
  }
  const unordered = (why: string, next: string) =>
    stop(
      raiseSetupRefusal("BASE_UPDATE_DOWNGRADE", "APPROVED"),
      `${why}, so the install service's running release cannot be ordered; nothing was changed. As the AWS administrator, ${next}, then run ${baseUpdate(["--plan"])} again`,
    );
  if (running.more) {
    return unordered(
      `more loaded releases than read: ${bucket} holds more than ${MAX_STOCKED_RELEASES}`,
      `remove from it the stock/<sha256>.txt of each release older than the one the install service runs`,
    );
  }
  const unread = running.unread[0];
  if (unread !== undefined) {
    return unordered(
      `loaded release ${short(unread.sha)}: its release.txt ${unread.why}`,
      `remove ${bucket}/stock/${unread.sha}.txt, which names no release warden setup loaded`,
    );
  }
  if (running.clash !== null) {
    const [a, b] = running.clash;
    return unordered(
      `loaded releases ${a.release} (${short(a.sha)}) and ${b.release} (${short(b.sha)}) are both seq ${a.seq}`,
      `remove from ${bucket} the stock/<sha256>.txt of the one that is not a release you loaded`,
    );
  }
  if (running.found.length === 0) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_DOWNGRADE", "APPROVED"),
      `the install service's running release is not loaded: no loaded release lists its ${GATE_ZIP} ${short(read.zip.live) || "unread"}, so its order cannot be read; nothing was changed`,
    );
  }
  const newer = running.found.find((r) => {
    const order = releaseOrder(r, target);
    return order === 1 || order === "unknown";
  });
  if (newer !== undefined) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_DOWNGRADE", "APPROVED"),
      `the install service runs ${newer.release} (seq ${newer.seq}), not older than ${target.release} (seq ${target.seq}); base-update never moves the install service back, so nothing was changed`,
    );
  }
  const stackId = d.StackId;
  if (stackId === undefined)
    return stop(
      raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
      "CloudFormation returned no install service stack id",
    );
  const keys = Object.keys(live).filter((k) => k !== "");
  const logsKey = hasLogKey
    ? (await readInstallLogSettings(deps.aws, account, deps.region, live.InstallId ?? ""))?.key
    : undefined;
  if (hasLogKey && logsKey === undefined)
    return stop(
      raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
      logKeyUpgradeRequired(release.text.release),
    );
  if (logsKey !== undefined && live.LogsKeyArn !== undefined && live.LogsKeyArn !== logsKey)
    return stop(
      raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
      logKeyUpgradeRequired(release.text.release),
    );
  const newKey = live.LogsKeyArn === undefined ? logsKey : undefined;
  const set: Record<string, string> = {
    GateZipKey: "stock",
    GateZipSha256: read.zip.release,
    GateZipVersion: zip,
    ...(newKey === undefined ? {} : { LogsKeyArn: newKey }),
  };
  const make = async () => {
    const createRequest = {
      StackName: stackId,
      ChangeSetName: name,
      ChangeSetType: "UPDATE",
      ClientToken: name,
      TemplateURL: templateUrl(bucket, deps.region, {
        key: tpl.key,
        version_id: tpl.version,
        sha256: read.template.release,
      }),
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Description: `wardensec gate code ${short(read.zip.release)}`,
      RoleARN: role,
      Parameters: [...new Set([...keys, ...Object.keys(set)])]
        .sort()
        .map((k) =>
          Object.hasOwn(set, k)
            ? { ParameterKey: k, ParameterValue: set[k] }
            : { ParameterKey: k, UsePreviousValue: true },
        ),
    };
    const made = await guardedCloudFormationSend<z.infer<typeof CreateOut>>({
      operation: "CreateChangeSet",
      target: stackId,
      recordIntent: () => deps.recordIntent?.(createRequest) !== false,
      send: () => deps.aws.call("cloudformation", "CreateChangeSet", createRequest, CreateOut),
      read: async () => {
        try {
          const held = await deps.aws.call(
            "cloudformation",
            "DescribeChangeSet",
            { StackName: GATE_STACK, ChangeSetName: name },
            HeldChangeSet,
          );
          return held.ChangeSetName === name && held.StackId === stackId && held.ChangeSetId !== undefined
            ? { accepted: { Id: held.ChangeSetId, StackId: held.StackId } }
            : null;
        } catch (e) {
          if (goneChangeSet(e)) return { notPresent: true as const };
          throw e;
        }
      },
      sleep: deps.sleep,
    });
    const id = made.Id ?? "";
    return { id, rows: id === "" ? null : await readChangeSet(deps, id, true) };
  };
  let making: Awaited<ReturnType<typeof inCreateWindow<Awaited<ReturnType<typeof make>>>>>;
  try {
    making = await inCreateWindow(deps.window, make);
  } catch (e) {
    if (e instanceof CloudFormationOutcomeUnknown)
      return stop(
        raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
        formatSetupRefusal(
          "CFN_OUTCOME_UNKNOWN",
          "APPROVED",
          `${e.message} Read the current state with ${baseUpdate(["--plan"])}.`,
        ),
      );
    if (!(e instanceof AwsCallError)) throw e;
    return stop(
      raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
      `CloudFormation refused the change set for ${GATE_STACK} (${e.code}): the release's template does not take the install service's live parameters; nothing was changed`,
    );
  }
  if (!making.ok)
    return stop(
      raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
      windowRefusalLines(making, baseUpdate(), windowDeployRoleName(deps.window)).join(" "),
    );
  const { id, rows } = making.value;
  if (rows === null)
    return stop(
      raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
      "CloudFormation returned no change set id",
    );
  if (!rows.ok)
    return stop(raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"), `${GATE_STACK}: ${rows.detail}`);
  const took = await deps.aws.call(
    "cloudformation",
    "GetTemplate",
    { ChangeSetName: id, TemplateStage: "Original" },
    TemplateOut,
  );
  if (took.TemplateBody === undefined || sha256(took.TemplateBody) !== read.template.release) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_TEMPLATE_REFUSED", "APPROVED"),
      `CloudFormation read a template for ${GATE_STACK} from ${bucket} that is not the verified ${GATE_TEMPLATE}; nothing was executed. Delete change set ${name} without executing it`,
    );
  }
  // The template differs and AWS would change nothing: there is nothing to move.
  if (rows.rows.length === 0) return { state: "current", read };
  if (
    rows.described.StackId !== stackId ||
    rows.described.ChangeSetId !== id ||
    rows.described.ExecutionStatus !== "AVAILABLE"
  ) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_CHANGE_SET_FAILED", "APPROVED"),
      "CloudFormation did not return an available change set on the selected install service.",
    );
  }
  if (
    newKey !== undefined &&
    (!rows.described.Parameters?.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "LogsKeyArn" && ParameterValue === newKey,
    ) ||
      !rows.rows.some(
        (row) =>
          logEncryptionUpdate(row, "GateLogGroup") &&
          row.targets?.some(({ Name, Path }) => Name === "KmsKeyId" || Path === "/Properties/KmsKeyId"),
      ))
  )
    return stop(
      raiseSetupRefusal("BASE_UPDATE_CHANGE_REFUSED", "APPROVED"),
      "The change set does not update the install service log group's encryption in place.",
    );
  const why = gateRowRefusal(rows.rows);
  if (why !== null) {
    return stop(
      raiseSetupRefusal("BASE_UPDATE_CHANGE_REFUSED", "APPROVED"),
      `${GATE_STACK}: ${why}. Nothing was executed; change set ${name} is left unexecuted for you to read and delete`,
    );
  }
  return {
    state: "planned",
    read,
    changeSetId: id,
    stackId,
    name,
    rows: rows.rows,
    ...(newKey === undefined ? {} : { logsKey: newKey }),
    release: release.text.release,
  };
}

/** Executes a planned move as Wardensec-Deploy inside a fresh window, waits for it, and reads the zip back. */
export async function applyGateCode(
  deps: GateCodeDeps,
  plan: Extract<GateCodePlan, { state: "planned" }>,
): Promise<{ ok: true } | { ok: false; code: GateCodeCode; detail: string }> {
  const stale = new Error("The first-signature status changed");
  const changedRole = new Error(
    `The install service could not be verified under ${windowDeployRoleName(deps.window)}.`,
  );
  const execute = async () => {
    const liveStack = await describe(deps.aws, GATE_STACK);
    const account = /:([0-9]{12}):stack\//.exec(plan.stackId)?.[1] ?? "";
    if (liveStack?.StackId !== plan.stackId) throw stale;
    if (!(await installedGateRole(deps, liveStack))) throw changedRole;
    if ((await genesisOf(deps, liveOf(liveStack), account, liveStack.CreationTime)) !== false) throw stale;
    const request = { StackName: plan.stackId, ChangeSetName: plan.changeSetId, ClientRequestToken: plan.name };
    await guardedCloudFormationSend({
      operation: "ExecuteChangeSet",
      target: plan.stackId,
      recordIntent: () => deps.recordIntent?.(request) !== false,
      send: () => deps.aws.call("cloudformation", "ExecuteChangeSet", request, z.unknown()),
      read: async () => {
        const held = await deps.aws.call(
          "cloudformation",
          "DescribeChangeSet",
          { ChangeSetName: plan.changeSetId },
          HeldChangeSet,
        );
        if (held.ChangeSetId !== plan.changeSetId || held.StackId !== plan.stackId) return null;
        if (held.ExecutionStatus?.startsWith("EXECUTE_") === true) return { accepted: undefined };
        return held.ExecutionStatus === "AVAILABLE" ? { notPresent: true as const } : null;
      },
      sleep: deps.sleep,
      authorizeResend: () => Promise.resolve(true),
    });
  };
  const settle = async (sleep: (ms: number) => Promise<void>) => {
    let now: Described | null = null;
    for (let poll = 0; poll < STACK_POLLS; poll++) {
      now = await describe(deps.aws, GATE_STACK);
      if (!inProgress(now?.StackStatus ?? "")) break;
      await sleep(deps.pollMs ?? 5000);
    }
    return { value: now, settled: !inProgress(now?.StackStatus ?? "") };
  };
  const gateLive = await describe(deps.aws, GATE_STACK).catch(() => null);
  const gateOwner = gateLive === null ? "" : (liveOf(gateLive).InstallId ?? "");
  if (deps.window.roleGeneration === "2" && plan.stackId.startsWith("arn:") && !/^[a-z2-7]{8}$/.test(gateOwner))
    return {
      ok: false,
      code: "stale",
      detail: `The ${GATE_STACK} stack's InstallId could not be verified from its approved parameters, so its deploy window marker cannot name this install. Nothing was executed.`,
    };
  const ref =
    plan.stackId.startsWith("arn:") && /^[a-z2-7]{8}$/.test(gateOwner)
      ? { region: deps.region, stack: GATE_STACK, token: plan.name, exact: { stackId: plan.stackId, owner: gateOwner } }
      : { region: deps.region, stack: GATE_STACK, token: plan.name };
  let ran: InWindow<Described | null>;
  try {
    ran = await inOperationWindow(deps.window, ref, execute, settle, deps.sleep);
  } catch (e) {
    if (e === changedRole)
      return {
        ok: false,
        code: raiseSetupRefusal("BASE_UPDATE_NOT_SETTLED", "APPROVED"),
        detail: `${changedRole.message} Nothing was executed on the install service.`,
      };
    if (e === stale) {
      return {
        ok: false,
        code: raiseSetupRefusal("BASE_UPDATE_GENESIS_UNREAD", "APPROVED"),
        detail: `The install service or its first-signature status changed during approval. Nothing was executed on the install service. Run ${releaseCommand("base-update", undefined, ["--plan"], plan.release)} again.`,
      };
    }
    if (e instanceof CloudFormationOutcomeUnknown)
      return {
        ok: false,
        code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
        detail: formatSetupRefusal(
          "CFN_OUTCOME_UNKNOWN",
          "APPROVED",
          `${e.message} Read the current state with ${releaseCommand("base-update", undefined, ["--plan"], plan.release)}.`,
        ),
      };
    if (!(e instanceof AwsCallError)) throw e;
    return {
      ok: false,
      code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
      detail: `CloudFormation did not run change set ${plan.name} on ${GATE_STACK} (${e.code}); run ${releaseCommand("base-update", undefined, ["--plan"], plan.release)} again and read it`,
    };
  }
  if (!ran.ok) {
    return {
      ok: false,
      code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
      detail: windowRefusalLines(
        ran,
        releaseCommand("base-update", undefined, [], plan.release),
        windowDeployRoleName(deps.window),
      ).join(" "),
    };
  }
  const after = ran.value;
  const status = after?.StackStatus ?? "";
  if (
    status === "UPDATE_COMPLETE" &&
    after !== null &&
    after.StackId === plan.stackId &&
    (await installedGateRole(deps, after)) &&
    liveOf(after).GateZipSha256 === plan.read.zip.release &&
    (plan.logsKey === undefined || liveOf(after).LogsKeyArn === plan.logsKey)
  ) {
    return { ok: true };
  }
  const first = await firstFailure(deps.aws, GATE_STACK, plan.name);
  return {
    ok: false,
    code: raiseSetupRefusal("BASE_UPDATE_FAILED", "APPROVED"),
    detail: `${GATE_STACK} is ${/^[A-Z_]{1,40}$/.test(status) ? status : "in an unknown status"} after its update, not on the release's gate zip${first === null ? "" : `; the first failure: ${first}`}`,
  };
}
