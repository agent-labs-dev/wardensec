import { z } from "zod";
import { PriceFacts, priceOf, withNodeCount } from "../footprint/prices.js";
import type { AwsActionPair } from "../install/aws-call.js";
import type { RowId } from "../install/checks/types.js";
import { INSTALL_ROWS, RELEASE_FILES } from "../install/contract.js";
import { AccountId, Region, Sha256Hex } from "../model/primitives.js";

// The act. One act is one CloudFormation stack operation — create or update — on one stack, in one account, in one
// region, or one thing Warden cannot do, carried as a hand-off.

export const ActId = z.string().regex(/^A[0-9]{2}(b|c|e)?$/, "expected a step id like A11, A09b, A06c or A05e");
export type ActId = z.infer<typeof ActId>;

// R0, which is no checklist row (src/install/checks/r01…r14, shared with the hosted page): the launcher's verified
// release until the base's bucket holds its stock, then that stock held to it (src/setup/release.ts readReleaseRow).
export const SETUP_ROW = "R0";
// P0 is setup mode's second verifier and A00's: the preflight's own reads, run again on every walk
// (src/setup/preflight.ts). Like R0 it is never a checklist row: the hosted page holds none of those reads.
export const PREFLIGHT_ROW = "P0";
// R0b is A02's: the base and gate stacks the bootstrap tree creates exist and have settled. Read with setup's own door
// (src/setup/a02.ts readBootstrapRow); never a checklist row, which reads through the edge.
export const BOOTSTRAP_ROW = "R0b";
// R0c is A03's: the release's stock manifest is in the base's release bucket (src/setup/a03.ts readStockRow).
export const STOCK_ROW = "R0c";
// R0d is A06c's: the gate names the hub's authority bucket and the cluster's node role, the base only a lent one
// (src/setup/a06c.ts readGateHubRow).
export const GATE_HUB_ROW = "R0d";
export const EDGE_PROTECTION_ROW = "R0e";
export type SetupRow =
  | typeof EDGE_PROTECTION_ROW
  | typeof SETUP_ROW
  | typeof PREFLIGHT_ROW
  | typeof BOOTSTRAP_ROW
  | typeof STOCK_ROW
  | typeof GATE_HUB_ROW;

// What an act may name as the thing that says it is done.
export type Verifier = RowId | SetupRow;

const ROW_IDS: ReadonlySet<string> = new Set<string>([
  ...INSTALL_ROWS.map((r) => r.id),
  SETUP_ROW,
  PREFLIGHT_ROW,
  BOOTSTRAP_ROW,
  STOCK_ROW,
  GATE_HUB_ROW,
  EDGE_PROTECTION_ROW,
]);
const RELEASE_FILE_NAMES: ReadonlySet<string> = new Set(RELEASE_FILES);

const Sentence = z.string().min(1).max(400);
const LogicalId = z.string().regex(/^[A-Za-z0-9]{1,255}$/, "expected a CloudFormation logical id");
// `AWS::S3::Bucket`, and also `Custom::WardensecAddressCheck` — a custom resource type is two segments, not three, and
// the install path's own templates carry them.
const ResourceType = z.string().regex(/^(?:[A-Za-z0-9]+::){1,2}[A-Za-z0-9]+$/, "expected an AWS resource type");

// A stack operation's capabilities, acknowledged by name.
export const StackCapability = z.enum(["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"]);
export type StackCapability = z.infer<typeof StackCapability>;

// What AWS will report in the change set, predicted from the template and the values the act pins.
export const DeclaredChange = z.strictObject({
  logicalId: LogicalId,
  type: ResourceType,
  action: z.enum(["Add", "Modify", "Remove"]),
  // The disclosure's prediction that AWS will destroy and recreate this resource: the machine-readable form of
  // "irreversible". Absent means the card promised no replacement, and a replacement AWS reports stops the act.
  replacement: z.literal(true).optional(),
});
export type DeclaredChange = z.infer<typeof DeclaredChange>;

export const CostLine = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("quoted"),
    what: z.string().min(1).max(120),
    usdPerMonth: z.number().finite(),
    unit: z.string().min(1).max(60),
    count: z.number().int().nonnegative().max(10_000),
    priceGroups: z
      .array(
        z.strictObject({
          resourceType: ResourceType,
          facts: PriceFacts,
          count: z.number().int().positive().max(10_000),
        }),
      )
      .max(200)
      .optional(),
    incomplete: z.literal(true).optional(),
  }),
  z.strictObject({
    kind: z.literal("measured"),
    what: z.string().min(1).max(120),
    usdPerMonth: z.number().finite(),
    // The read that produced the number, and the reason it may be wrong. A measured cost with no caveat is a quoted
    // cost wearing a better word.
    read: Sentence,
    caveat: Sentence,
  }),
]);
export type CostLine = z.infer<typeof CostLine>;

export const Disclosure = z.strictObject({
  creates: z
    .array(z.strictObject({ logicalId: LogicalId, type: ResourceType, name: z.string().max(200), sentence: Sentence }))
    .max(200),
  modifies: z
    .array(
      z.strictObject({
        logicalId: LogicalId,
        what: z.string().min(1).max(200),
        from: z.string().max(200),
        to: z.string().max(200),
        sentence: Sentence,
      }),
    )
    .max(200),
  // What this act TAKES AWAY.
  removes: z
    .array(z.strictObject({ logicalId: LogicalId, type: ResourceType, name: z.string().max(200), sentence: Sentence }))
    .max(200)
    .optional(),
  retains: z
    .array(
      z.strictObject({
        logicalId: LogicalId,
        type: ResourceType,
        name: z.string().max(200),
        why: z.enum(["DeletionPolicy", "UpdateReplacePolicy"]),
      }),
    )
    .max(200),
  changes: z.array(DeclaredChange).max(400),
  cost: z.array(CostLine).max(40),
  irreversible: z.array(Sentence).max(20),
  onFailure: z.array(Sentence).max(20),
  // What this act will NOT do — the field a non-expert reads first, and therefore the one that may never be prose
  // somebody typed.
  willNot: z.array(Sentence).max(20).optional(),
  actions: z.array(z.tuple([z.string(), z.string()])).max(40),
  // How long the act usually takes, end to end.
  typicalMs: z.number().int().positive().max(7_200_000),
});
export type Disclosure = Omit<z.infer<typeof Disclosure>, "actions"> & { actions: readonly AwsActionPair[] };

export const ActStack = z.strictObject({
  name: z.string().regex(/^[A-Za-z][A-Za-z0-9-]{0,127}$/, "expected a CloudFormation stack name"),
  templateFile: z.string().refine((f) => RELEASE_FILE_NAMES.has(f), "expected a file this release publishes"),
  region: Region,
  account: AccountId,
  capabilities: z.array(StackCapability).max(2),
  // Change sets are the dry run everywhere they can be had.
  noDryRun: z.literal(true).optional(),
});
export type ActStack = z.infer<typeof ActStack>;

export const Act = z.strictObject({
  id: ActId,
  title: z.string().min(1).max(80),
  kind: z.enum(["stack", "handoff", "local"]),
  stack: ActStack.optional(),
  needs: z.array(ActId).max(20),
  optional: z.boolean(),
  verifiedBy: z.string().refine((id) => ROW_IDS.has(id), "expected an install checklist row id, R0 or P0"),
  disclosure: Disclosure,
});
export type Act = Omit<z.infer<typeof Act>, "verifiedBy" | "disclosure"> & {
  verifiedBy: Verifier;
  disclosure: Disclosure;
};

// The shape acts.json will have when a release publishes one.
export const ActManifestBody = z.strictObject({
  v: z.literal(1),
  release: z.string().min(1).max(63),
  acts: z.array(Act).min(1).max(64),
});
export const ActManifest = ActManifestBody.extend({ sha256: Sha256Hex });

// ---- the act's own consistency ----

// Every way an act can contradict itself, as sentences. execute.ts refuses to run an act that returns anything here,
// because a disclosure that disagrees with its own change list cannot gate AWS's.
export function actIssues(act: Act): string[] {
  const issues: string[] = [];
  const d = act.disclosure;
  const byId = new Map<string, DeclaredChange>();
  for (const change of d.changes) {
    if (byId.has(change.logicalId)) issues.push(`${act.id}: ${change.logicalId} appears twice in changes`);
    byId.set(change.logicalId, change);
  }
  const described = new Set<string>();
  // A local act that creates stacks of its own (A02) declares no change rows: it submits no stack act, and AWS's own
  // change list is shown before each of its change sets executes. Its creates are what its templates hold.
  for (const c of act.kind === "local" ? [] : d.creates) {
    described.add(c.logicalId);
    const change = byId.get(c.logicalId);
    if (change === undefined) issues.push(`${act.id}: creates ${c.logicalId}, which no change row adds`);
    else if (change.action !== "Add")
      issues.push(`${act.id}: creates ${c.logicalId}, which AWS would ${change.action}`);
    else if (change.type !== c.type) issues.push(`${act.id}: ${c.logicalId} is ${change.type}, not ${c.type}`);
  }
  // A modifies entry says what the operator already has that this act will alter.
  for (const m of d.modifies) {
    described.add(m.logicalId);
    if (!byId.has(m.logicalId)) issues.push(`${act.id}: modifies ${m.logicalId}, which no change row touches`);
  }
  // A removal is held to its change row the way a create is, and in the same direction: the sentence may only name a
  // resource AWS is going to take away.
  for (const r of d.removes ?? []) {
    described.add(r.logicalId);
    const change = byId.get(r.logicalId);
    if (change === undefined) issues.push(`${act.id}: removes ${r.logicalId}, which no change row removes`);
    else if (change.action !== "Remove")
      issues.push(`${act.id}: removes ${r.logicalId}, which AWS would ${change.action}`);
    else if (change.type !== r.type) issues.push(`${act.id}: ${r.logicalId} is ${change.type}, not ${r.type}`);
  }
  for (const change of d.changes) {
    if (!described.has(change.logicalId)) {
      issues.push(`${act.id}: ${change.logicalId} (${change.action}) has no sentence the operator can read`);
    }
    if (change.replacement === true && d.irreversible.length === 0) {
      issues.push(`${act.id}: ${change.logicalId} is replaced and the step summary names nothing as irreversible`);
    }
  }
  for (const r of d.retains) {
    if (
      !byId.has(r.logicalId) &&
      !(
        act.kind === "local" &&
        d.creates.some((c) => c.logicalId === r.logicalId && c.type === r.type && c.name === r.name)
      )
    )
      issues.push(`${act.id}: retains ${r.logicalId}, which this step does not touch`);
  }
  if (act.kind === "stack" && act.stack === undefined) issues.push(`${act.id}: a stack step names no stack`);
  if (act.kind !== "stack" && act.stack !== undefined) issues.push(`${act.id}: a ${act.kind} step names a stack`);
  if (act.kind !== "stack" && d.changes.length > 0) issues.push(`${act.id}: a ${act.kind} step declares stack changes`);
  if (act.needs.includes(act.id)) issues.push(`${act.id}: needs itself`);
  return issues;
}

// What this act's verifier reads, as a sentence-part.
export function whatVerifierReads(act: Act): string {
  if (act.verifiedBy === SETUP_ROW)
    return "the release the launcher verified, and your release bucket once it is loaded";
  if (act.verifiedBy === BOOTSTRAP_ROW) return "your base and gate stacks";
  if (act.verifiedBy === STOCK_ROW) return "your release bucket";
  if (act.verifiedBy === EDGE_PROTECTION_ROW) return "the console endpoint stack and its load balancer attributes";
  if (act.verifiedBy === GATE_HUB_ROW) return "your gate and base stacks";
  return act.verifiedBy === PREFLIGHT_ROW ? "your account and cluster, read only" : "your environment";
}

export function actionsOf(act: Act): readonly AwsActionPair[] {
  return act.disclosure.actions;
}

export function regionCost(line: CostLine, region: string, nodeCount?: string): CostLine {
  if (line.kind !== "quoted") return line;
  if (line.priceGroups === undefined) {
    return line.usdPerMonth === 0 ? line : { ...line, usdPerMonth: 0, incomplete: true };
  }
  let cents = 0;
  let incomplete = false;
  const priceGroups =
    nodeCount === undefined
      ? line.priceGroups
      : line.priceGroups.map((group) =>
          group.resourceType === "AWS::EKS::Nodegroup"
            ? { ...group, facts: withNodeCount(group.facts, nodeCount) }
            : group,
        );
  for (const group of priceGroups) {
    const price = priceOf(group.resourceType, group.facts, region)?.usd_month;
    if (price == null) incomplete = true;
    else cents += Math.round(price * 100) * group.count;
  }
  const { incomplete: _previous, ...quote } = line;
  return { ...quote, priceGroups, usdPerMonth: cents / 100, ...(incomplete ? { incomplete: true as const } : {}) };
}

// The month's bill for one act, to the cent.
export function costPerMonth(d: Pick<Disclosure, "cost">): number {
  return Math.round(d.cost.reduce((sum, line) => sum + line.usdPerMonth, 0) * 100) / 100;
}

/** Repeated acts for a stack quote the same bill. A11e prices only the tasks added to A05e's network. */
export function monthlyPlanCost(lines: Iterable<{ id: string; stack?: string; usd: number }>): number {
  const byStack = new Map<string, number>();
  for (const line of lines) {
    const key = line.id === "A11e" ? line.id : (line.stack ?? line.id);
    byStack.set(key, Math.max(byStack.get(key) ?? 0, Math.round(line.usd * 100)));
  }
  return [...byStack.values()].reduce((sum, cents) => sum + cents, 0) / 100;
}

export function usd(amount: number): string {
  const sign = amount < 0 ? "-" : "";
  return `${sign}$${Math.abs(amount).toFixed(2)}`;
}

// ---- the cursor ----

// What a re-run found. Never stored: the state of every act is recomputed by reading the estate, so a journal an
// operator deleted, edited or never had costs nothing.
export type ActState = "verified" | "skipped" | "pending";

export interface Cursor {
  next: ActId | null;
  done: readonly ActId[];
  blocked: readonly { id: ActId; missing: readonly ActId[] }[];
}

// `readLater`: open acts the cursor passes over; acts that need them still wait.
export function cursorFor(
  acts: readonly Act[],
  state: ReadonlyMap<ActId, ActState>,
  readLater: ReadonlySet<ActId> = new Set(),
): Cursor {
  const settled = (id: ActId): boolean => {
    const s = state.get(id);
    return s === "verified" || s === "skipped";
  };
  const done: ActId[] = [];
  const blocked: { id: ActId; missing: ActId[] }[] = [];
  let next: ActId | null = null;
  for (const act of acts) {
    if (state.get(act.id) === "verified") {
      done.push(act.id);
      continue;
    }
    if (state.get(act.id) === "skipped") continue;
    const missing = act.needs.filter((id) => !settled(id));
    if (missing.length > 0) blocked.push({ id: act.id, missing });
    else if (next === null && !readLater.has(act.id)) next = act.id;
  }
  return { next, done, blocked };
}

// What a resumed install says before it does anything: what is finished, and what has not started. The sentence names
// acts, never "progress", because an act is the unit an operator approved.
export function progressSentence(cursor: Cursor, acts: readonly Act[]): string {
  const title = (id: ActId): string => acts.find((a) => a.id === id)?.title ?? id;
  const finished =
    cursor.done.length === 0 ? "Nothing is finished yet" : `${cursor.done.join(", ")} finished and verified`;
  if (cursor.next === null) {
    return cursor.blocked.length === 0
      ? `${finished}. Every step is done.`
      : `${finished}. Nothing can start: ${cursor.blocked.map((b) => `${b.id} needs ${b.missing.join(", ")}`).join("; ")}.`;
  }
  return `${finished}; ${cursor.next} (${title(cursor.next)}) has not started.`;
}
