import { createHash } from "node:crypto";
import { z } from "zod";
import { evidenceLine, evidenceOf, foldEvidence } from "../authority/evidence.js";
import { defendConfig, defendOn, defendPending } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import {
  a17Readback,
  a17ReadbackRecord,
  type BreakGlass,
  MAX_DEPLOY_ASSUMERS,
} from "../authority/kernel/genesiscarry.js";
import {
  type HubSource,
  type ListedObject,
  type ReadOptions,
  readAuthority,
  type TagSource,
} from "../authority/read.js";
import type { LedgerSnapshot } from "../authority/snapshot.js";
import { FoldClock, foldTime } from "../authority/time.js";
import {
  baseTrust,
  MAX_OBJECT_BYTES,
  type ReleaseObjects,
  type RunningRelease,
  readTrustFacts,
} from "../authority/trust-facts.js";
import { whoCanChange } from "../defend/path-simulation.js";
import { type WhoCanChange, whoCanChangeLines } from "../defend/who-can-change.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { type Sha256Hex, sha256Hex } from "../model/primitives.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import type { SetupAws } from "./aws.js";
import {
  type A17Decision,
  type A17Enable,
  type A17Keeper,
  a17Decide,
  dollarLine,
  enableFromGenesis,
  genesisReadbackStep,
  type RootFile,
} from "./defend-act.js";
import { discoverDeploymentPath } from "./deployment-targets.js";
import type { ReadbackPort } from "./gate-client.js";

// A17's decision in the walk (7.3;-8). A release keyset that is a later root is refused here, never trusted on the
// bucket's word: the operator compares it with the copy in the source repository.

/** SHA-256 of src/release/data/root-1.txt, the root built into this launcher (release/root-pin.ts). */
export { BUILT_IN_ROOT_SHA256 };

/** The launcher's root chain: the built-in root. */
export function launcherRoots(): readonly RootFile[] {
  return [{ serial: 1, sha256: BUILT_IN_ROOT_SHA256 }];
}

/** The keyset this launcher verified: the newest root it holds. */
export function verifiedKeyset(roots: readonly RootFile[]): string {
  return [...roots].sort((a, b) => b.serial - a.serial)[0]?.sha256 ?? "";
}

const KEEPER_ID = /^[A-Za-z0-9_-]{1,64}$/;

export interface A17Facts {
  readonly enable: A17Enable | null;
  /**
   * Fixed words when the fold's one Defend reading leaves this act nothing to deploy for genesis's choice: a keeper's
   * `defend.disable` applied, a later `defend.enable` replaced it (the gate deploys that one), or genesis carried no
   * Defend licence with it.
   */
  readonly superseded: string | null;
  readonly keepers: readonly A17Keeper[];
  readonly secondPath: "mail" | "terminal";
}

export const SUPERSEDED_BY_DISABLE =
  "An approver's defend.disable withdrew the first signature's authority to deploy. A defend.enable signed in Settings › Defend turns it on again after its wait of up to 1 hour, and the install service deploys it.";
/** genesis carried a Defend choice without a Defend licence; the kernel never puts it into effect. */
export const NO_DEFEND_LICENCE =
  "The first signature carried a Defend choice but no Defend licence, so the choice never takes effect and this step deploys nothing. Defend turns on only with a Defend licence: Settings › Defend in the console shows how to request access.";
export const SUPERSEDED_BY_ENABLE =
  "A defend.enable signed after the first signature is in effect and replaced the choice the first signature carried. The install service deploys it (D3-8); this step deploys only a first signature choice.";

/** What A17 needs from a fold: the genesis Defend choice, the confirmed keepers, and the second path. */
export function factsOf(state: FoldState): A17Facts {
  const carried = state.genesis?.defend ?? null;
  const cfg = defendConfig(state);
  const superseded =
    carried === null
      ? null
      : state.defend.off_by !== null
        ? SUPERSEDED_BY_DISABLE
        : cfg !== null && cfg.source !== "genesis"
          ? SUPERSEDED_BY_ENABLE
          : cfg === null && state.defend.pending.some((p) => p.path === "licence")
            ? NO_DEFEND_LICENCE
            : null;
  const enable =
    carried === null || superseded !== null
      ? null
      : cfg === null
        ? enableFromGenesis(carried, false)
        : {
            effective: true,
            source: "genesis" as const,
            release_keyset_sha256: cfg.release_keyset_sha256,
            hold: cfg.hold,
            scope: { accounts: cfg.scope.accounts, clusters: cfg.scope.clusters },
          };
  const keepers = state.roster.keepers
    .filter((k) => k.state === "confirmed")
    .map((k) => ({
      keeper_id: k.keeper_id,
      // A display name is record text: only the closed-shape id is printed.
      display: KEEPER_ID.test(k.keeper_id) ? `approver ${k.keeper_id}` : "an approver",
    }));
  const path = state.policy["assurance.second_path"];
  return { enable, superseded, keepers, secondPath: path === "terminal" ? "terminal" : "mail" };
}

/** why A17 is still to do. */
export const READBACK_OWED =
  "Your terminal check has not read your signature back. The first signature requested Defend. This step records the terminal readback before the install service can deploy.";

export function ledgerUnread(detail: string): string {
  return `Your ledger could not be read, so whether your terminal check has read your signature back is not known; this step stays to do until it can be read. ${detail}`;
}

export function readbackOwed(state: FoldState): boolean {
  const enable = factsOf(state).enable;
  return enable !== null && enable.source === "genesis" && (!enable.effective || !state.a17_readback);
}

/** Defend on, or signed and awaiting its readback or lock; an unlicensed carry never takes effect. */
export function defendDecided(state: FoldState): boolean {
  return defendOn(state) || readbackOwed(state) || defendPending(state).some((p) => p.path === "enable");
}

export const DEFEND_STACK_OWED = "Defend deployment is incomplete: CloudFormation has not confirmed wardensec-defend.";

/** R3 reads only the stacks that exist, so with Defend in effect and no Defend stack it read A17 done. */
export function defendStackOwed(
  state: FoldState,
  defendStack: { readonly known: true; readonly status: string } | { readonly known: false } | undefined,
): boolean {
  const stands = defendStack?.known === true && DEFEND_STACK_SETTLED.has(defendStack.status);
  return (state.defend?.on ?? null) !== null && !stands;
}

// A rolled-back or unfinished Defend stack is no Defend stack (as SETTLED in walk.ts).
const DEFEND_STACK_SETTLED: ReadonlySet<string> = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"]);

export interface A17Reads {
  /** The authority fold, read with the operator's own session; a sentence when it could not be read. */
  fold(): Promise<{ readonly state: FoldState } | { readonly unread: string }>;
  /** Every role and user in the account, by ARN, for IAM's policy simulation. */
  principals(): Promise<readonly string[] | { readonly unread: string }>;
  whoCanChange(principals: readonly string[]): Promise<WhoCanChange>;
}

/**
 * the readback is recorded by the install service, as Wardensec-Deploy (the one role Warden's organization
 * guard lets tag a Warden role), in every account shape. Organization membership alone refuses nothing.
 */
export interface A17Writes {
  /** Before the question: whether the install service can record the readback, else the stop's words. */
  ready(): Promise<{ readonly ok: true } | { readonly blocked: string }>;
  /** After the yes: the install service records it once, for this install, this first signature and this answer. */
  recordReadback(r: {
    readonly genesis_hash: string;
    readonly answer: string;
  }): Promise<{ readonly ok: true } | { readonly failed: string }>;
}

/** Where the install service cannot be reached: the stop says so and names the signed path and its wait. */
export const READBACK_SERVICE_UNREACHED =
  "The install service did not answer, so it cannot record your first signature readback, and nothing was asked or written. Run A17 again once it answers. Or turn Defend on with a signed defend.enable in the console (Settings > Defend): it takes effect after its wait of up to 1 hour, and the install service deploys it.";

export interface A17WalkInput {
  readonly reads: A17Reads;
  readonly write: A17Writes;
  /** Asks one question in the terminal; null where there is no terminal (`setup do`). */
  readonly ask: ((question: string) => Promise<string>) | null;
  readonly deploymentProblem?: (genesisHash: string) => Promise<string | null>;
  readonly prepareDeployment?: () => Promise<string | null>;
  readonly say: (lines: readonly string[]) => void;
  /** The combined command presents and records the exact bytes the terminal asked the operator to approve. */
  readonly review?: {
    lines(state: FoldState, full: readonly string[]): readonly string[];
    approve(genesisHash: string, textHash: Sha256Hex): void;
  };
  readonly monthlyUsd: number;
  readonly installMonthlyUsd: number;
  readonly priceBasis?: { readonly source: string; readonly incomplete: boolean };
  readonly roots?: readonly RootFile[];
  /** Waits between folds while the hub update carrying the readback settles; none in a suite. */
  readonly sleep?: (ms: number) => Promise<void>;
}

/** The hub update that carries A17Readback took about 35 s live; the walk folds again for up to two minutes. */
export const READBACK_SETTLE_MS = 120_000;
export const READBACK_POLL_MS = 5_000;
export const READBACK_WAITING = "Readback recorded; waiting for the install service to apply it to the hub.";

export interface A17WalkResult {
  readonly decision: A17Decision;
  /** The identities A17 named, by ARN, for DEFEND_PATH_CHANGED to compare with later (who-can-change.ts pathChanged). */
  readonly named: readonly string[];
  /** Genesis carried no Defend choice: there is nothing for this act to deploy, which is not a failure. */
  readonly absent?: true;
}

const refuse = (why: string): A17WalkResult => ({ decision: { kind: "refuse", why }, named: [] });
const absent = (why: string): A17WalkResult => ({ decision: { kind: "refuse", why }, named: [], absent: true });

export const READBACK_QUESTION = "Deploy Defend with exactly these choices? Type yes: ";

/** A17's facts, the terminal readback, who can change Defend's code, then `a17Decide`. */
export async function a17Walk(input: A17WalkInput): Promise<A17WalkResult> {
  const roots = input.roots ?? launcherRoots();
  const folded = await input.reads.fold();
  if ("unread" in folded)
    return refuse(`The ledger could not be read, so nothing says Defend may be turned on: ${folded.unread}`);
  const state = folded.state;
  const facts = factsOf(state);
  if (facts.superseded !== null) return refuse(facts.superseded);
  if (facts.enable === null)
    return absent(
      "The first signature carried no Defend choice. A defend.enable signed after the first signature waits out its defend-class lock and is deployed by the install service once it takes effect; this step deploys only a first signature choice, after its readback here.",
    );

  // The readback: every carried field and both keysets as seal words, then a typed yes.
  let readbackConfirmed = false;
  let answer = "";
  let enable: A17Enable = facts.enable;
  const decide = (on: A17Enable, whoCanChange: readonly string[], confirmed = readbackConfirmed) =>
    a17Decide({
      want: "on",
      enable: on,
      readbackConfirmed: confirmed,
      installedRoots: roots,
      liveActs: [],
      keepers: facts.keepers,
      secondPath: facts.secondPath,
      monthlyUsd: input.monthlyUsd,
      installMonthlyUsd: input.installMonthlyUsd,
      ...(input.priceBasis === undefined ? {} : { priceBasis: input.priceBasis }),
      whoCanChange,
    });

  if (enable.source === "genesis") {
    if (input.ask === null)
      return refuse(
        "The first signature carried Defend, and that choice is read back in a terminal before any write path exists: run `warden setup` (setup) at a terminal and answer the readback there.",
      );
    // The install service records the readback after the yes: say before asking when it cannot.
    if (!state.a17_readback) {
      const ready = await input.write.ready();
      if ("blocked" in ready) return refuse(ready.blocked);
    }
    const readback = a17Readback(state, verifiedKeyset(roots));
    if (!readback.ok) return refuse(readback.why);
    if (!readback.keyset_match) {
      input.say(["", ...readback.lines.slice(0, -1)]);
      return refuse("The signed and installed release keys differ. Nothing was deployed.");
    }
    const genesisHash = state.install?.genesis_hash ?? "";
    if (a17ReadbackRecord(genesisHash) === null) return refuse("The first signature has no verified hash.");
    const planned = decide({ ...enable, effective: true }, [], true);
    if (planned.kind !== "proceed") return { decision: planned, named: [] };
    const problem = await input.deploymentProblem?.(genesisHash);
    if (problem) return refuse(problem);
    if (input.review === undefined) {
      input.say(["", ...readback.lines]);
      input.say([dollarLine(input.monthlyUsd, input.installMonthlyUsd, input.priceBasis)]);
      answer = await input.ask(READBACK_QUESTION);
      readbackConfirmed = genesisReadbackStep(readback, answer).confirmed;
    } else {
      const lines = input.review.lines(state, readback.lines.slice(0, -1));
      const textHash = sha256Hex(`${lines.join("\n")}\n`);
      input.say(lines);
      answer = await input.ask(READBACK_QUESTION);
      readbackConfirmed = genesisReadbackStep(readback, answer).confirmed;
      if (!readbackConfirmed) return refuse("Defend was not approved.");
      input.review.approve(genesisHash, textHash);
    }
  }

  if (enable.source !== "genesis") {
    const problem = await input.deploymentProblem?.(state.install?.genesis_hash ?? "");
    if (problem) return refuse(problem);
  }
  if (readbackConfirmed) {
    const problem = await input.prepareDeployment?.();
    if (problem) return refuse(problem);
  }
  // Enable the gate only after the approved signing jobs finish.
  if (enable.source === "genesis" && readbackConfirmed && !state.a17_readback) {
    const genesis_hash = state.install?.genesis_hash ?? "";
    if (a17ReadbackRecord(genesis_hash) === null)
      return refuse("The first signature this ledger holds has no hash to bind the readback to.");
    const wrote = await input.write.recordReadback({ genesis_hash, answer });
    if ("failed" in wrote) return refuse(`The readback could not be recorded: ${wrote.failed}`);
    // The fold reads the readback from the hub's parameter, which the install service sets by a stack update.
    const sleep = input.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
    let after: A17Enable | null = null;
    let lastWhy = "";
    // Wall time bounds the wait (fold round trips count); the slept total bounds it under an injected sleep.
    const start = Date.now();
    for (let slept = 0; ; slept += READBACK_POLL_MS) {
      const again = await input.reads.fold();
      const waited = Math.max(slept, Date.now() - start);
      if ("unread" in again) lastWhy = `the ledger could not be read again: ${again.unread}`;
      else {
        const later = factsOf(again.state);
        if (later.superseded !== null) return refuse(later.superseded);
        if (again.state.install?.genesis_hash !== state.install?.genesis_hash)
          return refuse("The readback was recorded, but the ledger now holds a different first signature.");
        // In effect only by the fold's one reading: genesis is the source of the configuration in effect.
        if (again.state.a17_readback && later.enable?.effective === true) {
          after = later.enable;
          break;
        }
        lastWhy = "the signed records fold does not show the choice in effect";
      }
      if (waited >= READBACK_SETTLE_MS)
        return refuse(
          `The readback was recorded, but after ${READBACK_SETTLE_MS / 1000} s ${lastWhy}: the install service's hub update has not landed. Run A17 again once the install service's hub update (wardensec-hub) has finished; if it rolled back, A17 asks the readback again.`,
        );
      if (slept === 0) input.say(["", READBACK_WAITING]);
      await sleep(READBACK_POLL_MS);
    }
    input.say(["", "Readback recorded. The install service can now deploy Defend."]);
    enable = after;
  }

  // Anything but a confirmed readback, a held keyset and a hold mode per account stops here, before IAM is asked.
  const early = decide(enable, []);
  if (early.kind !== "proceed") return { decision: early, named: [] };

  // Who can change Defend's code: every role and user, simulated.
  const principals = await input.reads.principals();
  let who: string[] = [];
  let named: string[] = [];
  if (!("unread" in principals)) {
    const result = await input.reads.whoCanChange(principals);
    who = whoCanChangeLines(result);
    named = [...result.identities.map((i) => i.arn), ...result.unread].sort();
  } else {
    who = [`The account's root user, always`, `Not read: ${principals.unread}`];
  }

  return { decision: decide(enable, who), named };
}

/** The lines the walk prints for a decision. */
export function a17DecisionLines(d: A17Decision): string[] {
  if (d.kind === "proceed")
    return ["", "A17 may go on:", ...d.lines.map((l) => `  ${l}`), ...d.drills.map((l) => `  ${l}`)];
  return ["", `A17 is refused: ${d.why}`];
}

// ---- the fold, read with setup's own session ----

/** What readAuthority needs, built by the caller from setup's door (src/setup/dispatch.ts). */
export type SetupLedgerSources = Pick<ReadOptions, "hub" | "tags">;

/** What `foldAuthority` answers for a bucket whose ledger holds no genesis yet (the door's pre-genesis roster). */
export const NO_GENESIS = "the ledger holds no first signature yet";

/** One fold of the authority bucket, as every other folder folds it; local time bounds `now`. */
export async function foldAuthority(
  sources: SetupLedgerSources,
  at: { bucket: string; generation: number; account: string },
  release?: { readonly running: RunningRelease; readonly objects: ReleaseObjects | null },
): Promise<{ readonly state: FoldState } | { readonly unread: string }> {
  const read = await authoritySnapshot(sources, at, release);
  return "unread" in read ? read : { state: read.state };
}

/**
 * The same fold with the input it folded and its time (src/authority/snapshot.ts), so a later fold at an earlier moment
 * can be reproduced: what `defend undo --print` judges each act's anchor by.
 */
export async function authoritySnapshot(
  sources: SetupLedgerSources,
  at: { bucket: string; generation: number; account: string },
  release?: { readonly running: RunningRelease; readonly objects: ReleaseObjects | null },
): Promise<{ readonly state: FoldState; readonly snapshot: LedgerSnapshot } | { readonly unread: string }> {
  try {
    // the release trust facts beside the ledger, as every other folder passes them; the reader never throws.
    const [facts, read] = await Promise.all([
      readTrustFacts(release?.objects ?? null, release?.running),
      readAuthority({
        hub: sources.hub,
        mailbox: null,
        tags: sources.tags,
        checkpoint: null,
        bucket: { name: at.bucket, generation: at.generation },
        sts_account_id: at.account,
        trust: baseTrust(release?.running),
      }),
    ]);
    if (read.report.unread.includes("hub")) {
      const code = read.report.unread_codes?.find((failure) => failure.part === "hub")?.code ?? "other";
      return { unread: `the ledger bucket ${at.bucket} could not be listed (s3:ListObjectVersions: ${code})` };
    }
    if (read.report.unread.length || read.report.unfetched || read.report.capped)
      return { unread: "The signed records or their commitments could not be read in full." };
    const gap = facts.report.gaps?.[0];
    if (gap) return { unread: evidenceLine(gap) };
    const input = { ...read.input, trust: facts.trust };
    const now = foldTime(new FoldClock()).now;
    const state = foldEvidence(input, now);
    const replayGap = evidenceOf(state)[0];
    if (replayGap) return { unread: evidenceLine(replayGap) };
    if (state.status !== "folded") return { unread: NO_GENESIS };
    return { state, snapshot: { input, now, aws_answers: 0 } };
  } catch {
    return { unread: `reading the ledger bucket ${at.bucket} failed` };
  }
}

// ---- the release trust facts, through setup's own door ----

const RELEASE_SHA = /^[0-9a-f]{64}$/;
const RELEASE_BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

/**
 * The release the hub stack runs (its ReleaseSha256 and KernelSha256 parameters, which the notary folds with) and its
 * ReleaseBucket, read with s3:GetObject only: setup's door lists no bucket, and at A17 the ledger holds genesis and the
 * release it adopted, whose derivation is read by its own key.
 */
export function hubRelease(
  aws: SetupAws,
  parameters: Readonly<Record<string, string>> | null,
  owner: string,
): { readonly running: RunningRelease; readonly objects: ReleaseObjects | null } | undefined {
  const release_sha256 = (parameters?.ReleaseSha256 ?? "").trim();
  const kernel_sha256 = (parameters?.KernelSha256 ?? "").trim();
  if (!RELEASE_SHA.test(release_sha256) || !RELEASE_SHA.test(kernel_sha256)) return undefined;
  const bucket = (parameters?.ReleaseBucket ?? "").trim();
  const objects: ReleaseObjects | null = RELEASE_BUCKET.test(bucket)
    ? {
        async get(key) {
          let out: z.infer<typeof Got>;
          try {
            out = await aws.call("s3", "GetObject", { Bucket: bucket, Key: key, ExpectedBucketOwner: owner }, Got);
          } catch (e) {
            if (e instanceof AwsCallError && e.code === "NoSuchKey") return null;
            throw e;
          }
          const body = out.Body as { transformToByteArray?: unknown } | null | undefined;
          if (
            out.ContentLength === undefined ||
            out.ContentLength > MAX_OBJECT_BYTES ||
            body === null ||
            typeof body !== "object" ||
            typeof body.transformToByteArray !== "function"
          ) {
            throw new RangeError("object too large or empty");
          }
          return (await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array;
        },
      }
    : null;
  return { running: { release_sha256, kernel_sha256 }, objects };
}

// ---- the reads, through setup's own door ----

const HUB_ROLE_NAME = "Wardensec-Hub-ReadOnly";
const AUTHORITY_BUCKET = /^wardensec-authority-[0-9]{12}-[a-z0-9]+-g([0-9]{1,4})$/;
const MAX_PRINCIPAL_PAGES = 50;

const Versions = z.object({
  Versions: z
    .array(
      z.object({
        Key: z.string().optional(),
        VersionId: z.string().optional(),
        LastModified: z.date().optional(),
        Size: z.number().optional(),
        ETag: z.string().optional(),
        StorageClass: z.string().optional(),
      }),
    )
    .optional(),
  DeleteMarkers: z
    .array(
      z.object({ Key: z.string().optional(), VersionId: z.string().optional(), LastModified: z.date().optional() }),
    )
    .optional(),
  IsTruncated: z.boolean().optional(),
  NextKeyMarker: z.string().optional(),
  NextVersionIdMarker: z.string().optional(),
});
const Got = z.object({
  Body: z.unknown(),
  ContentLength: z.number().optional(),
  ObjectLockMode: z.string().optional(),
  ObjectLockRetainUntilDate: z.date().optional(),
});
const Tags = z.object({
  Tags: z.array(z.object({ Key: z.string().optional(), Value: z.string().optional() })).optional(),
  IsTruncated: z.boolean().optional(),
});
const Roles = z.object({
  Roles: z.array(z.object({ Arn: z.string().optional() })).optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});
const Users = z.object({
  Users: z.array(z.object({ Arn: z.string().optional() })).optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});

const ms = (d: Date | undefined): number => (d instanceof Date ? d.getTime() : -1);

/** The authority bucket and its tags, read with the operator's own session, as src/run/authority.ts reads them. */
export function setupLedgerSources(aws: SetupAws, bucket: string, owner: string): SetupLedgerSources {
  const hub: HubSource = {
    async listVersions(after) {
      const [key, version] = after === null ? [undefined, undefined] : (JSON.parse(after) as [string, string]);
      const out = await aws.call(
        "s3",
        "ListObjectVersions",
        {
          Bucket: bucket,
          ExpectedBucketOwner: owner,
          ...(key === undefined ? {} : { KeyMarker: key, VersionIdMarker: version }),
        },
        Versions,
      );
      const objects: ListedObject[] = [
        ...(out.Versions ?? []).map((v) => ({
          key: v.Key ?? "",
          version_id: v.VersionId ?? "",
          lm: ms(v.LastModified),
          size: v.Size ?? -1,
          etag: v.ETag ?? "",
          storage_class: v.StorageClass ?? "",
          delete_marker: false,
        })),
        ...(out.DeleteMarkers ?? []).map((d) => ({
          key: d.Key ?? "",
          version_id: d.VersionId ?? "",
          lm: ms(d.LastModified),
          size: 0,
          etag: "",
          storage_class: "STANDARD",
          delete_marker: true,
        })),
      ];
      const next =
        out.IsTruncated === true && out.NextKeyMarker !== undefined
          ? JSON.stringify([out.NextKeyMarker, out.NextVersionIdMarker ?? ""])
          : out.IsTruncated === true
            ? "\u0000truncated-without-marker"
            : null;
      return { objects, next };
    },
    async getObject(key, version_id, maxBytes) {
      const out = await aws.call(
        "s3",
        "GetObject",
        { Bucket: bucket, Key: key, VersionId: version_id, ExpectedBucketOwner: owner },
        Got,
      );
      const body = out.Body as { transformToByteArray?: unknown } | null | undefined;
      if (
        out.ContentLength === undefined ||
        out.ContentLength > maxBytes ||
        body === null ||
        typeof body !== "object" ||
        typeof body.transformToByteArray !== "function"
      )
        throw new RangeError("object too large or empty");
      const bytes = (await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array;
      return {
        bytes,
        ...(out.ObjectLockMode === undefined
          ? {}
          : {
              retention: {
                mode: out.ObjectLockMode,
                retain_until_ms: out.ObjectLockRetainUntilDate?.getTime() ?? null,
              },
            }),
      };
    },
  };
  const tags: TagSource = {
    async roleTags() {
      const out = await aws.call("iam", "ListRoleTags", { RoleName: HUB_ROLE_NAME }, Tags);
      if (out.IsTruncated === true) throw new RangeError("tags truncated");
      const t: Record<string, string> = {};
      for (const tag of out.Tags ?? []) if (tag.Key !== undefined && tag.Value !== undefined) t[tag.Key] = tag.Value;
      return t;
    },
  };
  return { hub, tags };
}

/** A17's one write, through the install service: its `readback` op, which plans the hub as Wardensec-Deploy. */
export function setupA17Writes(deps: {
  readonly gate: ReadbackPort | null;
  /** The hub stack's live parameters, or null where they cannot be read. */
  readonly hubParams: () => Promise<Readonly<Record<string, string>> | null>;
}): A17Writes {
  return {
    async ready() {
      if (deps.gate === null || !(await deps.gate.reachable())) return { blocked: READBACK_SERVICE_UNREACHED };
      // A hub from before the readback parameter is refused here, before the question, not after the yes.
      const params = await deps.hubParams();
      if (params === null || !INSTALL_ID_PATTERN.test(params.InstallId ?? "")) {
        return {
          blocked: `Warden could not read the install ID from ${STACK_NAMES.hub}. Check the hub stack, then run A17 again.`,
        };
      }
      return Object.hasOwn(params, "A17Readback")
        ? { ok: true }
        : { blocked: `stack ${STACK_NAMES.hub} runs a release without the readback parameter: run warden refresh` };
    },
    async recordReadback({ genesis_hash, answer }) {
      if (deps.gate === null) return { failed: READBACK_SERVICE_UNREACHED };
      const install_id = (await deps.hubParams())?.InstallId ?? "";
      if (!INSTALL_ID_PATTERN.test(install_id))
        return { failed: `stack ${STACK_NAMES.hub} names no install id, so nothing was recorded` };
      const answer_sha256 = createHash("sha256").update(answer.trim(), "utf8").digest("hex");
      const out = await deps.gate.record({ install_id, genesis_hash, answer_sha256 });
      if ("unreached" in out) return { failed: READBACK_SERVICE_UNREACHED };
      if ("refused" in out)
        return { failed: `the install service refused it (${out.refused}), so nothing was recorded` };
      return { ok: true };
    },
  };
}

/** Every role and user in the account, by ARN. A listing cut short is unread, never a shorter list. */
export async function accountPrincipals(aws: SetupAws): Promise<readonly string[] | { readonly unread: string }> {
  const arns: string[] = [];
  try {
    let marker: string | undefined;
    for (let page = 0; ; page += 1) {
      if (page >= MAX_PRINCIPAL_PAGES) return { unread: "the account holds more roles than A17 lists" };
      const out: z.infer<typeof Roles> = await aws.call(
        "iam",
        "ListRoles",
        marker === undefined ? {} : { Marker: marker },
        Roles,
      );
      for (const r of out.Roles ?? []) if (r.Arn !== undefined) arns.push(r.Arn);
      if (out.IsTruncated !== true) break;
      if (out.Marker === undefined) return { unread: "IAM cut the role listing short" };
      marker = out.Marker;
    }
    marker = undefined;
    for (let page = 0; ; page += 1) {
      if (page >= MAX_PRINCIPAL_PAGES) return { unread: "the account holds more users than A17 lists" };
      const out: z.infer<typeof Users> = await aws.call(
        "iam",
        "ListUsers",
        marker === undefined ? {} : { Marker: marker },
        Users,
      );
      for (const u of out.Users ?? []) if (u.Arn !== undefined) arns.push(u.Arn);
      if (out.IsTruncated !== true) break;
      if (out.Marker === undefined) return { unread: "IAM cut the user listing short" };
      marker = out.Marker;
    }
  } catch {
    return { unread: "IAM's role and user listing was refused or failed" };
  }
  return arns;
}

const RoleIds = z.object({
  Roles: z.array(z.object({ Arn: z.string().optional(), RoleId: z.string().optional() })).optional(),
  IsTruncated: z.boolean().optional(),
  Marker: z.string().optional(),
});
const PassSimulation = z.object({
  EvaluationResults: z
    .array(
      z.object({
        EvalActionName: z.string().optional(),
        EvalDecision: z.string().optional(),
        MissingContextValues: z.array(z.string()).optional(),
      }),
    )
    .optional(),
});
const ROLE_ARN = /^arn:aws[a-z-]*:iam::[0-9]{12}:role\/[A-Za-z0-9_+=,.@/-]{1,512}$/;
const ROLE_ID = /^AROA[A-Z0-9]{12,124}$/;

/**
 * The deploy-assumer snapshot A17 prints (item 2): Wardensec-Deploy itself and every role IAM's own simulation allows
 * to pass it (iam:PassRole on its ARN, the one way to run as it), each with its unique id, sorted by unique id, as
 * Settings › Defend reads it.
 */
export async function deployAssumerSnapshot(
  aws: SetupAws,
  readOnly: ReadOnlyAws,
  at: { readonly partition: string; readonly account: string; readonly deployRoleSuffix?: "V2" },
): Promise<readonly BreakGlass[] | { readonly unread: string }> {
  const deploy = deployRoleArnOf(at);
  const roles: { arn: string; id: string }[] = [];
  try {
    let marker: string | undefined;
    for (let page = 0; ; page += 1) {
      if (page >= MAX_PRINCIPAL_PAGES) return { unread: "the account holds more roles than A17 lists" };
      const out: z.infer<typeof RoleIds> = await aws.call(
        "iam",
        "ListRoles",
        marker === undefined ? {} : { Marker: marker },
        RoleIds,
      );
      for (const r of out.Roles ?? []) {
        if (r.Arn === undefined || r.RoleId === undefined) return { unread: "IAM listed a role without its id" };
        roles.push({ arn: r.Arn, id: r.RoleId });
      }
      if (out.IsTruncated !== true) break;
      if (out.Marker === undefined) return { unread: "IAM cut the role listing short" };
      marker = out.Marker;
    }
  } catch {
    return { unread: "IAM's role listing was refused or failed" };
  }
  const out: BreakGlass[] = [];
  for (const r of roles) {
    if (r.arn !== deploy) {
      try {
        const sim = await readOnly.call(
          "iam",
          "SimulatePrincipalPolicy",
          {
            PolicySourceArn: r.arn,
            ActionNames: ["iam:PassRole"],
            ResourceArns: [deploy],
            ContextEntries: [
              {
                ContextKeyName: "iam:PassedToService",
                ContextKeyType: "string",
                ContextKeyValues: ["cloudformation.amazonaws.com"],
              },
            ],
          },
          PassSimulation,
        );
        const row = sim.EvaluationResults?.[0];
        if (
          sim.EvaluationResults?.length !== 1 ||
          !row ||
          !["allowed", "explicitDeny", "implicitDeny"].includes(row.EvalDecision ?? "")
        )
          return { unread: `IAM could not evaluate ${r.arn}` };
        if (row.EvalDecision !== "allowed" && !row.MissingContextValues?.length) continue;
      } catch {
        return { unread: `IAM would not simulate ${r.arn}` };
      }
    }
    if (!ROLE_ARN.test(r.arn) || !ROLE_ID.test(r.id)) return { unread: `IAM listed ${r.id} in a form A17 cannot sign` };
    out.push({ arn: r.arn, unique_id: r.id });
  }
  if (out.length > MAX_DEPLOY_ASSUMERS) {
    return {
      unread: `${out.length} roles may use the deploy role, more than the ${MAX_DEPLOY_ASSUMERS} a signed list holds`,
    };
  }
  return out.sort((a, b) => (a.unique_id < b.unique_id ? -1 : a.unique_id > b.unique_id ? 1 : 0));
}

/** A17's reads in the operator's session: the hub stack's outputs name the authority bucket and the signing profile. */
export function setupA17Reads(deps: {
  aws: SetupAws;
  readOnly: ReadOnlyAws;
  account: string;
  region: string;
  partition: string;
}): A17Reads & { snapshot: () => ReturnType<typeof authoritySnapshot> } {
  let hub: Promise<Awaited<ReturnType<typeof readStack>>> | null = null;
  const stack = () => {
    hub ??= readStack(deps.readOnly, STACK_NAMES.hub).catch(() => null);
    return hub;
  };
  const outputs = async (): Promise<Record<string, string> | null> => (await stack())?.outputs ?? null;
  const snapshot = async () => {
    const out = await outputs();
    const bucket = (out?.AuthorityBucketName ?? "").trim();
    const m = AUTHORITY_BUCKET.exec(bucket);
    if (m === null) return { unread: `stack ${STACK_NAMES.hub} names no ledger bucket` };
    return authoritySnapshot(
      setupLedgerSources(deps.aws, bucket, deps.account),
      { bucket, generation: Number(m[1]), account: deps.account },
      hubRelease(deps.aws, (await stack())?.parameters ?? null, deps.account),
    );
  };
  return {
    async fold() {
      const read = await snapshot();
      return "unread" in read ? read : { state: read.state };
    },
    snapshot,
    principals: () => accountPrincipals(deps.aws),
    async whoCanChange(principals) {
      const at = { partition: deps.partition, region: deps.region, account: deps.account };
      const path = await discoverDeploymentPath(deps.aws, deps.readOnly, at);
      return whoCanChange(deps.readOnly, principals, path);
    },
  };
}
