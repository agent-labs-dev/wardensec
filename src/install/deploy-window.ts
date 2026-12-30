import { createHash } from "node:crypto";
import { parseTemplateStrict } from "../release/canon.js";
import {
  allWindowPolicies,
  assertSafeToDetachFuse,
  attachmentRecord,
  attachWindowPoliciesWithVerifiedFuse,
  bellFuseReport,
  CLOCK_SKEW_SECONDS,
  completeWindowSet,
  DEPLOY_DEFEND_TAG,
  DEPLOY_POLICY_NAMES,
  deploymentWindowHosting,
  ensureFuse,
  errorCode,
  extendFuseIfDue,
  FUSE_EXTENSION_FLOOR_SECONDS,
  FUSE_GRACE_SECONDS,
  fuseDamaged,
  fuseDeadlineState,
  fuseLast,
  fusePolicyArn,
  HELD_CAP_MS,
  type HostingFuseCheck,
  hostingPolicyArns,
  isFusePolicy,
  LEASE_RENEW_SECONDS,
  LEASE_TTL_SECONDS,
  legacyRecordValue,
  MAX_LIVE_LEASES,
  MAX_REATTACH,
  MAX_WINDOW_TAGS,
  type MarkedStack,
  nonFuseAttachments,
  notAttached,
  type OperationRef,
  RenewalRefused,
  readFuse,
  recordValue,
  type StackRef,
  verifyAttachedFuseForGrant,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WINDOW_IDLE_KEY,
  WINDOW_SETTLE_MS,
  WINDOW_TAG_PREFIX,
  type WindowCode,
  WindowDiagnostic,
  WindowHeld,
  WindowJournalHold,
  type WindowOpener,
  type WindowPort,
  WindowSettling,
  type WindowWrite,
  windowDeployRoleName,
  windowPolicySets,
} from "./deploy-window-fuse.js";
import {
  serialStackRequest,
  stackDeparture,
  stackDepartureContext,
  type WindowHolder,
  type WindowReport,
} from "./window-context.js";
import { nameOf, serviceFailed } from "./window-failure.js";

export * from "./deploy-window-fuse.js";
export type { WindowHolder, WindowReport } from "./window-context.js";

// The deploy window. CloudFormation uses a stack's service role for every operation on that stack, whoever asks for it,
// and every stack the gate deploys runs as Wardensec-Deploy. The role therefore holds no identity policy at rest: an
// operation nobody opened a window for runs as a role with no grant, every resource handler is refused, and nothing
// changes. Each operation Warden starts opens the window first, through this module alone.
//
// - A lease is a tag on role/Wardensec-Deploy, `wardensec:window:<opener>:<16 hex>`, valued the epoch second it
//   expires. A lease is live while its expiry is ahead and no further ahead than one TTL plus the clock skew a signed
//   AWS request may carry. An opener prunes expired leases, refuses at MAX_LIVE_LEASES live leases or MAX_WINDOW_TAGS
//   window tags (so the role never reaches IAM's 50-tag quota), writes its lease, attaches every Wardensec-Deploy-n
//   policy, waits the settle time and reads the attachments back, attaching again at most MAX_REATTACH times.
// - A stack marker, `wardensec:window:stack:<16 hex>` valued `<Region> <stack name> <token>`, is written in the same
//   TagRole as its opener's lease, before the call that starts a stack operation, and that call passes the token as its
//   ClientRequestToken. CloudFormation gives every event of an operation the token the operation was started with, and
//   lists a stack's events newest first, so the newest event's token names the operation running now. A marker holds
//   the window only for its own operation: once another operation runs on its stack, a stack operator's started in the
//   gap before the bell included, the marker stops counting and goes like a settled one. A marker valued without a
//   token (written before the binding) counts for any operation on its stack.
//   https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_StackEvent.html
//   https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeStackEvents.html
// - Each opener records its role and policy names with its lease before attaching. The closer checks for other leases
//   and marked operations, detaches the recorded policies and verifies their absence before clearing the record.
//   A concurrent opener keeps its grants. An unread marked stack keeps its marker and holds the window.
// - The fuse (below) rides with every window: attached before the grants, detached after them, its deadline kept a
//   full grace ahead of the judged hold by whoever is alive to renew it, so an abandoned window's grants stop
//   working in IAM's own evaluation with nobody present, in every phase including before the gate exists.
// - The idle record, `wardensec:window:idle`, holds the epoch second a closer first found the policies attached with
//   no live lease since the window last closed. Only a closed window removes it (a detach, or a closer that finds no
//   policy attached): a lease that comes and goes leaves it, so an opener running every few minutes never hides a
//   window some marker or failing detach has held for hours. A record older than IDLE_STALE_SECONDS on an attached
//   window is what the gate's stale alarm counts.
// - Every close also reads role/Wardensec-Deploy's inline policies and its attachments outside Wardensec-Deploy-1..n.
//   The window never gives either and its detach never takes either off, so any one is a grant held at rest: the stale
//   alarm counts it at once, attached or not.
// Every call goes through a WindowPort, so the gate (awslite) and the administrator's sessions (the SDK caller) share
// one procedure.

export function isLegacyEksTemplate(templateBody: string): boolean {
  const template = parseTemplateStrict(Buffer.from(templateBody));
  const parameters =
    template !== null && typeof template === "object" && !Array.isArray(template) ? template.Parameters : null;
  return (
    parameters !== null &&
    typeof parameters === "object" &&
    !Array.isArray(parameters) &&
    Object.hasOwn(parameters, "InstallerClusterName") &&
    !Object.hasOwn(parameters, "Hosting")
  );
}

const RECORD_PREFIX = `${WINDOW_TAG_PREFIX}targets:`;
const recordKey = (leaseKey: string) => RECORD_PREFIX + leaseKey.slice(WINDOW_TAG_PREFIX.length);

// A record is trusted only whole: a subset, a superset or a mix of hostings adds nothing, and every close works from
// the complete attachment list against every hosting's set besides.
function recordedPolicies(arns: readonly string[], tags: Readonly<Record<string, string>>) {
  const records = Object.entries(tags).filter(([key]) => key.startsWith(RECORD_PREFIX));
  const policies = new Set<string>();
  const invalidKeys = new Set<string>();
  for (const [key, value] of records) {
    const record = recordValue(arns, value);
    if (record === null) invalidKeys.add(key);
    else for (const arn of record) policies.add(arn);
  }
  return { keys: records.map(([key]) => key), policies: [...policies], invalidKeys };
}

// Installer closes prove ownership. Retirement and scheduled closes compare the marker values they judged settled.
export type SettlementMarkers = ReadonlyMap<string, string> | { readonly judged: ReadonlyMap<string, string> };

// IAM removes tags by key alone. A writer outside the journal can replace a value
// between the final read and the untag. The shared reservation excludes journaled writers.
export function settlementKeys(
  keys: readonly string[],
  tags: Readonly<Record<string, string>>,
  markers?: SettlementMarkers,
): readonly string[] {
  if (!markers) return keys;
  const isMarker = (key: string) => key.startsWith(`${WINDOW_TAG_PREFIX}stack:`);
  if ("judged" in markers) {
    return keys.filter((key) => !isMarker(key) || (Object.hasOwn(tags, key) && markers.judged.get(key) === tags[key]));
  }
  const candidates = new Set(keys);
  for (const [key, value] of Object.entries(tags)) {
    if (!isMarker(key)) continue;
    if (markers.get(key) !== value) {
      const ref = markerRef(key, value);
      const holder = ref ? `${ref.stack} in ${ref.region}, token ${ref.token ?? "unreadable"}` : "unreadable holder";
      throw new WindowDiagnostic(`Operation marker ${key} changed ownership (${holder}). Its tag was retained.`);
    }
    if (!candidates.has(key))
      throw new WindowDiagnostic(`Operation marker ${key} appeared outside the release set. Its tag was retained.`);
  }
  return keys.filter((key) => Object.hasOwn(tags, key));
}

export interface WindowLease {
  readonly key: string;
  readonly opener: WindowOpener;
  readonly openedMs: number;
  expires: number;
  renewedMs: number;
  marker: OperationRef | null;
  /** Set only by the held wrapper's open: the handoff cap and the renewal re-read bind held leases alone. */
  held?: boolean;
  dispatchDeadline?: () => number;
  parkUntil?: number;
  /** Every marker this lease wrote, key to the exact value written: only a marker still reading so is this lease's. */
  ownMarkers?: Map<string, string>;
  readonly policies?: readonly string[];
  /** The fuse deadline this lease's open found above its sanity window and lowered to its own requirement. */
  fuseDrift?: true;
  /** A fuse extension write failed inside the floor's tolerance; the next renewal retries it. */
  fuseExtensionFailed?: boolean;
  attachmentUncertain?: boolean;
  verificationFailure?: string;
  journalPort?: WindowPort;
  journalTag?: string;
  tagsIssued?: boolean;
  tagsWritten?: boolean;
  /** A failed open whose lease was not confirmed closed. */
  leftOpen?: true;
  markerRefused?: boolean;
  closure?: { key: string; roleId: string };
}

/** `deniedBy`: the policy type AWS named as an explicit deny of a refused window call, when it named one. */
export type WindowRefusal = {
  readonly ok: false;
  readonly code: WindowCode;
  readonly detail: string;
  readonly deniedBy?: string;
  readonly deniedAction?: string;
  readonly noAllowIn?: string;
  readonly cleanup?: string;
  /** This opener wrote its lease and did not confirm it closed: the window can stay held until this time. */
  readonly heldUntilMs?: number;
  /** Another step's hold, when its journal names it. */
  readonly holder?: WindowHolder;
  /** AWS failed the call itself. No permission was refused. */
  readonly serviceFault?: true;
};
export type WindowOpened = { readonly ok: true; readonly lease: WindowLease } | WindowRefusal;

const LEASE_KEY = /^wardensec:window:(gate|retire|admin):[0-9a-f]{16}$/;
const MARKER_KEY = /^wardensec:window:stack:[0-9a-f]{16}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const STACK = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;
/** CloudFormation's ClientRequestToken pattern, held to 100 characters so a marker's value fits IAM's 256. */
const TOKEN = /^[A-Za-z0-9][A-Za-z0-9-]{0,99}$/;
const EPOCH = /^[0-9]{1,12}$/;
const stampedLease =
  /^([0-9]{1,12}):[0-9]{1,16}:(?:attach|detach|tag|untag|empty|settling):(?:intent|confirmed|unknown)$/;
const leaseExpiry = (value: string | undefined) =>
  value && EPOCH.test(value) ? value : (stampedLease.exec(value ?? "")?.[1] ?? "");
const PARTITION = /^aws(-[a-z]+)*$/;
const ACCOUNT = /^[0-9]{12}$/;

const seconds = (ms: number): number => Math.floor(ms / 1000);
const hex16 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex").slice(0, 16);

/** The ARNs of the window's policies in one account. */
export function deployPolicyArns(partition: string, account: string): string[] {
  if (!PARTITION.test(partition) || !ACCOUNT.test(account))
    throw new WindowDiagnostic("a partition and a 12-digit account");
  return DEPLOY_POLICY_NAMES.map((n) => `arn:${partition}:iam::${account}:policy/${n}`);
}

/** Exact and owned operations keep a distinct marker per token. Only legacy unowned markers share a stack key. */
export function markerKey(ref: StackRef | OperationRef): string {
  const stack = stackValue(ref);
  const identity = "token" in ref && (ref.exact !== undefined || ref.owner !== undefined) ? markerValue(ref) : stack;
  return `${WINDOW_TAG_PREFIX}stack:${hex16(identity)}`;
}

function stackValue(ref: StackRef): string {
  if (!REGION.test(ref.region) || !STACK.test(ref.stack))
    throw new WindowDiagnostic("a marker names a Region and a stack name");
  return `${ref.region} ${ref.stack}`;
}

/** The marker's value, `<Region> <stack name> <token>`. */
export function markerValue(ref: OperationRef): string {
  if (!TOKEN.test(ref.token)) throw new WindowDiagnostic("a marker names its operation's ClientRequestToken");
  return ref.exact === undefined
    ? `${stackValue(ref)} ${ref.token}${ref.owner === undefined ? "" : ` ${ref.owner}`}`
    : `${stackValue(ref)} ${ref.token} ${ref.exact.owner} ${ref.exact.stackId}`;
}

/** A fresh ClientRequestToken for an operation the opener starts itself. */
export function operationToken(port: Pick<WindowPort, "random">): string {
  const bytes = port.random(8);
  if (bytes.length !== 8) throw new WindowDiagnostic("the window's RNG returned the wrong length");
  return `wardensec-${Buffer.from(bytes).toString("hex")}`;
}

/** A marker's stack and token, when its value names them and hashes to its key; null otherwise. */
export function markerRef(key: string, value: string): MarkedStack | null {
  const parts = value.split(" ");
  if (parts.length < 2 || parts.length > 5) return null;
  const [region, stack, token, owner, stackId] = parts as [string, string, string?, string?, string?];
  if (!REGION.test(region) || !STACK.test(stack) || (token !== undefined && !TOKEN.test(token))) return null;
  if (owner !== undefined && stackId !== undefined && token !== undefined) {
    const arn = /^arn:aws(?:-[a-z]+)*:cloudformation:([^:]+):[0-9]{12}:stack\/([^/]+)\/[0-9a-f-]{36}$/.exec(stackId);
    if (!/^[a-z2-7]{8}$/.test(owner) || arn?.[1] !== region || arn[2] !== stack) return null;
    const ref = { region, stack, token, exact: { owner, stackId } };
    return markerKey(ref) === key ? ref : null;
  }
  const ref = { region, stack };
  if (owner !== undefined && (!/^[0-9a-f]{16}$/.test(owner) || token === undefined)) return null;
  const identity = owner === undefined || token === undefined ? ref : { ...ref, token, owner };
  return markerKey(identity) === key
    ? { ...ref, token: token ?? null, ...(owner === undefined ? {} : { owner }) }
    : null;
}

/** In progress: a status ending in _IN_PROGRESS, except a change set's new stack waiting in REVIEW_IN_PROGRESS. */
export function inProgress(status: string): boolean {
  return status.endsWith("_IN_PROGRESS") && status !== "REVIEW_IN_PROGRESS";
}

interface Parsed {
  readonly live: readonly { key: string; opener: WindowOpener }[];
  readonly expired: readonly string[];
  /** Leases whose expiry is further ahead than one TTL and the clock skew: written by a clock ahead of this one. */
  readonly ahead: readonly string[];
  readonly markers: readonly { key: string; ref: MarkedStack | null }[];
  readonly idle: number | null;
  readonly idleKey: boolean;
  readonly count: number;
  readonly unresolved: number;
  readonly records: number;
}

/** The role's window tags, read at `nowS`. Only `<opener>:<16 hex>` keys are leases. */
function parse(tags: Readonly<Record<string, string>>, nowS: number): Parsed {
  const live: { key: string; opener: WindowOpener }[] = [];
  const expired: string[] = [];
  const ahead: string[] = [];
  const markers: { key: string; ref: MarkedStack | null }[] = [];
  let unresolved = 0;
  let records = 0;
  let idle: number | null = null;
  let idleKey = false;
  let count = 0;
  for (const [key, value] of Object.entries(tags)) {
    if (!key.startsWith(WINDOW_TAG_PREFIX)) continue;
    count++;
    if (key.startsWith(RECORD_PREFIX)) records++;
    const lease = LEASE_KEY.exec(key);
    if (lease !== null) {
      if (value.endsWith(":intent") || value.endsWith(":unknown") || (value.includes(":") && !stampedLease.test(value)))
        unresolved++;
      const expiry = leaseExpiry(value);
      const at = EPOCH.test(expiry) ? Number(expiry) : Number.NaN;
      if (Number.isFinite(at) && (at <= nowS || value.endsWith(":settling:confirmed"))) expired.push(key);
      else if (Number.isFinite(at) && at <= nowS + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS) {
        live.push({ key, opener: lease[1] as WindowOpener });
      } else if (Number.isFinite(at)) ahead.push(key);
    } else if (key.startsWith(`${WINDOW_TAG_PREFIX}proof:`) && value !== "closed") unresolved++;
    else if (MARKER_KEY.test(key)) markers.push({ key, ref: markerRef(key, value) });
    else if (key === WINDOW_IDLE_KEY) {
      idleKey = true;
      idle = EPOCH.test(value) ? Number(value) : null;
    }
  }
  return { live, expired, ahead, markers, idle, idleKey, count, unresolved, records };
}

/** A bounded propagation retry for a positive receipt. An elapsed wait is never closure evidence. */
async function readClosureReceipt(
  port: WindowPort,
  proof: NonNullable<WindowLease["closure"]>,
  value: "open" | "closed",
): Promise<boolean> {
  for (const delay of [0, 500, 1000, 2000, 4000]) {
    if (delay > 0) await port.sleep(delay);
    if (await port.closure?.read(proof.key, proof.roleId, value)) return true;
  }
  return false;
}

const refusal = (code: WindowCode, detail: string): WindowRefusal => ({ ok: false, code, detail });

/** The fuse ARN a port judges by for `policies` (a hosting set), or for the port's own scope where a lease is bare. */
async function fuseArnFor(port: WindowPort, policies?: readonly string[]): Promise<string | null> {
  const named = policies?.find(isFusePolicy);
  if (named !== undefined) return named;
  const hosting = await deploymentWindowHosting(port).catch(() => null);
  return hosting === null ? null : fusePolicyArn(port.policyArns, hosting.hosting);
}

/**
 * Opens the window for one opener: prunes, counts, writes the lease (and `mark`'s marker in the same call), attaches
 * every policy and reads the attachments back after the settle. A refused IAM call is GATE_DEPLOY_WINDOW_REFUSED.
 */
export async function openWindow(
  source: WindowPort,
  opener: WindowOpener,
  mark: OperationRef | null = null,
  verifyCleanup = false,
  reserveMarker = false,
): Promise<WindowOpened> {
  let port = source;
  let lease: WindowLease | null = null;
  try {
    port = (await source.openingPort?.()) ?? source;
    if (port.roleGeneration === "2" && !port.serialWindow)
      throw new WindowJournalHold("The serial deploy role requires a verified journal before opening.");
    const nowMs = port.serialWindow ? await port.serialWindow.now() : port.now();
    const nowS = seconds(nowMs);
    const roleTags = await port.roleTags();
    const policyArns = hostingPolicyArns(
      port.policyArns,
      roleTags,
      await deploymentWindowHosting(port),
      windowDeployRoleName(port),
    );
    const before = parse(roleTags, nowS);
    if (before.unresolved && !verifyCleanup)
      return refusal("GATE_DEPLOY_WINDOW_BUSY", "An earlier deployment write is unresolved. Its marker was retained.");
    if (verifyCleanup) {
      const held =
        (await port.closure?.pending()) ??
        (port.roleGeneration === "2"
          ? await readWindowHold(port)
          : windowHold(
              before,
              await nonFuseAttachments(port, await port.attachedPolicies(), roleTags),
              allWindowPolicies(port.policyArns),
            ));
      if (held !== null) return { ...refusal("GATE_DEPLOY_WINDOW_BUSY", held), cleanup: held };
    }
    const orphaned = before.expired.filter((key) => !Object.hasOwn(roleTags, recordKey(key)));
    const known = allWindowPolicies(port.policyArns);
    const prune =
      !port.recordWrite &&
      !port.serialWindow &&
      orphaned.length &&
      !before.markers.length &&
      !(await nonFuseAttachments(port, await port.attachedPolicies(), roleTags)).some((arn) => known.includes(arn))
        ? orphaned
        : [];
    if (prune.length > 0) await port.untagRole(prune);
    if (before.live.length >= MAX_LIVE_LEASES) {
      return refusal("GATE_DEPLOY_WINDOW_BUSY", `${before.live.length} deploy-window leases are live`);
    }
    const adding =
      (mark === null ? 2 : 3) +
      (verifyCleanup && port.closure !== undefined ? 1 : 0) +
      (reserveMarker && mark === null ? 1 : 0);
    const left = before.count - prune.length;
    if (left + adding > MAX_WINDOW_TAGS) {
      return refusal("GATE_DEPLOY_WINDOW_BUSY", `role/${windowDeployRoleName(port)} holds ${left} deploy-window tags`);
    }
    const bytes = port.random(8);
    if (bytes.length !== 8) throw new WindowDiagnostic("the window's RNG returned the wrong length");
    // Start the lease after pruning so the previous window's settlement cannot consume it.
    const leaseNowMs = port.now();
    lease = {
      key: `${WINDOW_TAG_PREFIX}${opener}:${Buffer.from(bytes).toString("hex")}`,
      opener,
      openedMs: leaseNowMs,
      expires: seconds(leaseNowMs) + LEASE_TTL_SECONDS,
      renewedMs: leaseNowMs,
      marker: verifyCleanup && mark !== null ? { ...mark, owner: Buffer.from(bytes).toString("hex") } : mark,
      policies: policyArns,
    };
    if (port !== source) lease.journalPort = port;
    if (verifyCleanup && port.closure !== undefined) {
      const key = `${WINDOW_TAG_PREFIX}proof:${Buffer.from(bytes).toString("hex")}`;
      lease.closure = { key, roleId: await port.closure.begin(key, policyArns) };
      const competing = await port.closure.pending(key);
      if (competing !== null) {
        port.closure.forget(key);
        return { ...refusal("GATE_DEPLOY_WINDOW_BUSY", competing), cleanup: competing };
      }
    }
    const record = attachmentRecord(policyArns) + (port.removalToken ? `@${port.removalToken}` : "");
    if (!port.serialWindow && port.recordWrite && (port.localOnly?.() ?? true)) {
      port = sessionWritePort(port, lease, port.recordWrite);
      lease.journalPort = port;
    }
    if (lease.marker !== null) trackMarker(lease, lease.marker);
    const openingTags = {
      ...(lease.closure === undefined ? {} : { [lease.closure.key]: "open" }),
      [lease.key]: String(lease.expires),
      [recordKey(lease.key)]: record,
      ...(lease.marker === null ? {} : { [markerKey(lease.marker)]: markerValue(lease.marker) }),
    };
    await port.serialWindow?.begin(lease, openingTags);
    lease.tagsIssued = true;
    await port.tagRole(openingTags);
    lease.tagsWritten = true;
    if (lease.closure !== undefined && !(await readClosureReceipt(port, lease.closure, "open"))) {
      return {
        ...refusal("GATE_DEPLOY_NOT_SETTLED", "the exact deploy-window intent did not read back"),
        cleanup: `closure receipt ${lease.closure.key} is unresolved for role ID ${lease.closure.roleId}`,
      };
    }
    // The fuse before any grant: its deadline is set from the latest live lease, this one included, and read back
    // whole, so an opener that dies from here on leaves no grant the deadline does not already bound.
    const fuseArn = policyArns.find(isFusePolicy);
    if (fuseArn === undefined) throw new WindowDiagnostic("the window's policy set names no fuse");
    const latestExpiry = Math.max(
      lease.expires,
      ...before.live.map(({ key }) => Number(leaseExpiry(roleTags[key])) || 0),
    );
    const ensured = await ensureFuse(port, fuseArn, latestExpiry + FUSE_GRACE_SECONDS, () => seconds(port.now()));
    if (ensured.drift) {
      lease.fuseDrift = true;
      port.reportFuseDrift?.({
        fuseArn,
        previousDeadlineS: ensured.previousDeadlineS ?? ensured.deadlineS,
        deadlineS: ensured.deadlineS,
      });
    }
    const grants = policyArns.filter((a) => !isFusePolicy(a));
    const openedLease = lease;
    const verifyOpenOwnership = async () => {
      const current = await port.roleTags();
      return (
        current[openedLease.key] === (openedLease.journalTag ?? String(openedLease.expires)) &&
        current[recordKey(openedLease.key)] === record &&
        seconds(port.now()) < openedLease.expires &&
        (openedLease.marker === null || current[markerKey(openedLease.marker)] === markerValue(openedLease.marker))
      );
    };
    const attachSet = async () => {
      const res = await attachWindowPoliciesWithVerifiedFuse(port, policyArns, verifyOpenOwnership, {
        owner: lease?.key,
        minDeadlineS: latestExpiry + FUSE_GRACE_SECONDS,
        onAttachError: () => {
          if (verifyCleanup && lease !== null) lease.attachmentUncertain = true;
        },
      });
      if (!res.ok) {
        if (res.kind === "ownership_lost") throw new WindowJournalHold(res.reason);
        if (res.kind === "fuse_invalid") throw new WindowDiagnostic(res.reason);
      }
      return res;
    };
    await attachSet();
    for (let round = 0; ; round++) {
      if (round > 0) await port.sleep(WINDOW_SETTLE_MS);
      const held = new Set(await port.attachedPolicies());
      const missing = [fuseArn, ...grants].filter((a) => !held.has(a));
      if (missing.length === 0) {
        if (verifyCleanup && !(await verifyOpenOwnership())) break;
        await port.serialWindow?.activate(lease);
        return { ok: true, lease };
      }
      if (round >= MAX_REATTACH) break;
      await attachSet();
    }
  } catch (e) {
    const cleanup =
      lease === null
        ? verifyCleanup
          ? "the role's deploy-window state could not be established"
          : null
        : await closeAfterOpenFailure(port, lease, verifyCleanup);
    const denial = e as {
      deniedBy?: unknown;
      deniedAction?: unknown;
      noAllowIn?: unknown;
    } | null;
    const { deniedBy, deniedAction, noAllowIn } = denial ?? {};
    return {
      ...(e instanceof WindowJournalHold
        ? refusal("GATE_DEPLOY_WINDOW_BUSY", e.message)
        : refusal(
            "GATE_DEPLOY_WINDOW_REFUSED",
            `a deploy-window call on role/${windowDeployRoleName(port)} failed: ${nameOf(e)}`,
          )),
      ...(cleanup === null ? {} : { cleanup }),
      ...(lease?.leftOpen ? { heldUntilMs: lease.expires * 1000 } : {}),
      ...(e instanceof WindowHeld ? { holder: e.holder } : {}),
      ...(serviceFailed(e) ? { serviceFault: true as const } : {}),
      ...(typeof deniedBy === "string" ? { deniedBy } : {}),
      ...(typeof deniedAction === "string" ? { deniedAction } : {}),
      ...(typeof noAllowIn === "string" ? { noAllowIn } : {}),
    };
  }
  const cleanup = await closeAfterOpenFailure(port, lease, verifyCleanup);
  return {
    ...refusal(
      "GATE_DEPLOY_NOT_SETTLED",
      `role/${windowDeployRoleName(port)} did not read back its policies after ${MAX_REATTACH + 1} settles`,
    ),
    ...(cleanup === null ? {} : { cleanup }),
    ...(lease.leftOpen ? { heldUntilMs: lease.expires * 1000 } : {}),
  };
}

function sessionWritePort(
  port: WindowPort,
  lease: WindowLease,
  record: NonNullable<WindowPort["recordWrite"]>,
): WindowPort {
  let released = false;
  let lastExpiry = lease.expires;
  const event = (action: WindowWrite["action"], state: WindowWrite["state"], target: string, at: number) => {
    try {
      record(lease.key, { action, state, target, at });
    } catch (error) {
      throw new WindowDiagnostic(`local journal for ${action} ${state} (${errorCode(error)})`);
    }
  };
  const stamp = (at: number, action: WindowWrite["action"], confirmed: boolean, expiry = lastExpiry) =>
    `${expiry}:${at}:${action}:${confirmed && !lease.attachmentUncertain ? "confirmed" : "intent"}`;
  const readTags = async () => {
    const listed = await port.roleTags();
    if (!lease.closure || !port.closure) return listed;
    const exact = await port.closure.read(lease.closure.key, lease.closure.roleId, "open");
    if (!exact) throw new WindowJournalHold("The original role and open deployment intent could not be verified.");
    return { ...listed, ...exact };
  };
  const policy = async (action: "attach" | "detach", arn: string, prepare?: () => Promise<void>) => {
    const at = port.now();
    if (action === "detach" && port.roleGeneration === "2" && isFusePolicy(arn))
      throw new WindowJournalHold("Only role-deleting removal can detach the serial deploy fuse.");
    if (action === "attach" && lease.attachmentUncertain)
      throw new WindowDiagnostic("A previous IAM write is unresolved.");
    for (let attempt = 0; ; attempt++) {
      if (permitsWindowWrite(port, await readTags(), action, arn, lease.key)) break;
      if (action === "detach") return;
      if (attempt === 2)
        throw new WindowJournalHold(
          "The policy was withheld because its live lease and complete record could not be verified.",
        );
      await port.sleep(500 * (attempt + 1));
    }
    if (action === "attach") await prepare?.();
    if (action === "detach" && isFusePolicy(arn)) await assertSafeToDetachFuse(port);
    event(action, "intent", arn, at);
    lease.journalTag = stamp(at, action, false);
    try {
      await port.tagRole({ [lease.key]: lease.journalTag });
      if (action === "attach") {
        await port.attachPolicy(arn, lease.key, prepare);
      } else {
        if (isFusePolicy(arn)) await assertSafeToDetachFuse(port);
        await port.detachPolicy(arn).catch((error) => {
          if (!notAttached(error)) throw error;
        });
      }
      event(action, "confirmed", arn, at);
      lease.journalTag = stamp(at, action, true);
      await port.tagRole({ [lease.key]: lease.journalTag });
    } catch (error) {
      lease.attachmentUncertain = true;
      lease.journalTag = `${lastExpiry}:${at}:${action}:unknown`;
      await port.tagRole({ [lease.key]: lease.journalTag }).catch(() => undefined);
      throw error;
    }
  };
  return {
    ...port,
    attachPolicy: (arn, _owner, prepare) => policy("attach", arn, prepare),
    detachPolicy: (arn) => policy("detach", arn),
    async tagRole(tags, prepare) {
      await prepare?.();
      const at = port.now();
      const target = Object.keys(tags).sort().join(",");
      event("tag", "intent", target, at);
      if (tags[lease.key] !== undefined) lastExpiry = Number(leaseExpiry(tags[lease.key]));
      if (!released) lease.journalTag = stamp(at, "tag", true, lastExpiry);
      try {
        await port.tagRole(released ? tags : { ...tags, [lease.key]: lease.journalTag as string });
        event("tag", "confirmed", target, at);
      } catch (error) {
        lease.attachmentUncertain = true;
        throw error;
      }
    },
    async untagRole(keys, markers) {
      let releaseKeys = keys;
      if (keys.includes(lease.key)) {
        if (lease.attachmentUncertain)
          throw new WindowDiagnostic("An IAM write is unconfirmed. The deploy-window marker was retained.");
        const empty = async (cutoff: number) => {
          const listed = await readTags();
          releaseKeys = settlementKeys(keys, listed, markers);
          if (lease.closure && (await port.closure?.pending(lease.closure.key))) return false;
          if (
            Object.entries(listed).some(
              ([key, value]) => LEASE_KEY.test(key) && stampedLease.test(value) && Number(value.split(":")[1]) > cutoff,
            )
          )
            return false;
          const tags = parse(
            Object.fromEntries(
              Object.entries(listed).filter(([key]) => key !== lease.key && key !== lease.closure?.key),
            ),
            seconds(port.now()),
          );
          const [attached, inline] = await Promise.all([port.attachedPolicies(), port.inlinePolicies()]);
          return (
            !tags.unresolved &&
            !tags.live.length &&
            !tags.ahead.length &&
            (await nonFuseAttachments(port, attached, listed)).length === 0 &&
            inline.length === 0
          );
        };
        if (!(await empty(port.now())))
          throw new WindowDiagnostic("Another window or temporary policy still holds the deploy role.");
        const first = port.now();
        event("empty", "confirmed", lease.key, first);
        port.settling?.(first + WINDOW_CLOSURE_SETTLEMENT_MS);
        const until = first + WINDOW_CLOSURE_SETTLEMENT_MS;
        for (let attempt = 0; attempt < 3 && port.now() < until; attempt++) {
          await port.sleep(until - port.now());
        }
        if (port.now() < until) throw new WindowSettling(until);
        if (!(await empty(first)))
          throw new WindowJournalHold("The second deploy-window read found a lease or grant. Its marker was retained.");
      }
      const at = port.now();
      event("untag", "intent", releaseKeys.join(","), at);
      try {
        await port.untagRole(releaseKeys, markers);
        if (keys.includes(lease.key)) released = true;
        event("untag", "confirmed", releaseKeys.join(","), at);
      } catch (error) {
        lease.attachmentUncertain = true;
        throw error;
      }
    },
  };
}

/** Keep the operation marker when the exact lease or its grants cannot be verified. */
export async function verifiedWindowCall<T>(
  source: WindowPort,
  lease: WindowLease,
  send: () => Promise<T>,
  denied: (error: unknown) => boolean,
  allowReplay = true,
  authorize?: () => Promise<void>,
): Promise<T> {
  const port = lease.journalPort ?? source;
  let denial: { error: unknown } | undefined;
  const hold = (reason: string): never => {
    lease.verificationFailure = `The deployment stopped because ${reason}. Its deploy-window marker was retained.`;
    if (denial) throw denial.error;
    throw new WindowDiagnostic(lease.verificationFailure);
  };
  /** This lease's complete policy record, from one read of the role's tags. */
  const ownRecord = async (): Promise<readonly string[]> => {
    const [tags, installation] = await Promise.all([port.roleTags(), deploymentWindowHosting(port)]);
    const record = recordValue(port.policyArns, tags[recordKey(lease.key)]);
    const hosting = record && completeWindowSet(port.policyArns, record);
    const expected = hostingPolicyArns(port.policyArns, tags, installation, windowDeployRoleName(port));
    if (
      !record ||
      !hosting ||
      (port.policyScope && port.policyScope !== hosting) ||
      lease.attachmentUncertain ||
      lease.verificationFailure ||
      expected.length !== record.length ||
      !expected.every((arn) => record.includes(arn)) ||
      !lease.policies ||
      tags[recordKey(lease.key)] !==
        attachmentRecord(lease.policies) + (port.removalToken ? `@${port.removalToken}` : "") ||
      completeWindowSet(port.policyArns, lease.policies) !== hosting ||
      tags[lease.key] !== (lease.journalTag ?? String(lease.expires)) ||
      seconds(port.now()) >= lease.expires ||
      (lease.marker && tags[markerKey(lease.marker)] !== markerValue(lease.marker))
    )
      return hold("its lease or complete policy record could not be verified");
    return record;
  };
  // A read spends no deploy grant: the journal's own fence and this lease's tags are what it needs. Every write, and
  // a read that is refused, takes the full check below.
  if (port.serialWindow && serialStackRequest.getStore() === null) {
    await authorize?.();
    const owned = ownRecord().catch((error: unknown) => {
      if (lease.verificationFailure) throw error;
      return hold(`its lease or grants could not be verified (${nameOf(error)})`);
    });
    await Promise.all([owned, port.serialWindow.dispatch(lease)]);
    try {
      return await send();
    } catch (error) {
      if (!denied(error)) throw error;
      denial = { error };
    }
  }
  for (let attempt = 0; attempt <= 3; attempt++) {
    let fuseArn: string | undefined;
    let missing: readonly string[];
    await authorize?.();
    try {
      const record = await ownRecord();
      const attached = await port.attachedPolicies();
      if (port.serialWindow && (attached.some((arn) => !record.includes(arn)) || (await port.inlinePolicies()).length))
        return hold("its complete deploy grant contains an unexpected policy");
      fuseArn = record.find(isFusePolicy);
      missing = record.filter((arn) => !attached.includes(arn));
      if (denial && missing.length === 0) break;
      if (denial && !allowReplay) return hold("the denied request requires a fresh operation approval before retry");
      if (attempt === 3) return hold("repairs could not sustain the grants after three attempts");
      if (missing.length) {
        const expectedRecord =
          attachmentRecord(lease.policies ?? []) + (port.removalToken ? `@${port.removalToken}` : "");
        const verifyRepairOwnership = async () => {
          const fresh = await port.roleTags();
          return (
            fresh[recordKey(lease.key)] === expectedRecord &&
            fresh[lease.key] === (lease.journalTag ?? String(lease.expires)) &&
            seconds(port.now()) < lease.expires &&
            (!lease.marker || fresh[markerKey(lease.marker)] === markerValue(lease.marker))
          );
        };
        const attachedRes = await attachWindowPoliciesWithVerifiedFuse(port, record, verifyRepairOwnership, {
          owner: lease.key,
          minDeadlineS: lease.expires,
          authorize,
        });
        if (!attachedRes.ok && attachedRes.kind !== "fuse_unsettled") return hold(attachedRes.reason);
        const after = await port.attachedPolicies();
        if (!record.every((arn) => after.includes(arn))) {
          if (attempt < 2) await port.sleep(500 * (attempt + 1));
          continue;
        }
      }
    } catch (error) {
      if (lease.verificationFailure) throw error;
      return hold(`its lease or grants could not be verified (${nameOf(error)})`);
    }
    // The journal's clock can stand still while the machine sleeps; the time of day moves on. The later of the two
    // decides, so a process that wakes too late cannot send what recovery may have given up on.
    const departure = stackDeparture(
      () => Math.max(port.now(), port.wallNow?.() ?? 0),
      () => lease.expires * 1000,
    );
    let submitting = false;
    try {
      await authorize?.();
      // An earlier attempt's claim is not this one's to undo: only a dispatch entered here can have moved it.
      submitting = true;
      await port.serialWindow?.dispatch(lease, departure);
      try {
        if (fuseArn === undefined) return hold("its policy record contains no deploy fuse");
        if (port.serialWindow) {
          const [grants, inline] = await Promise.all([port.attachedPolicies(), port.inlinePolicies()]);
          if (
            inline.length ||
            !lease.policies ||
            grants.length !== lease.policies.length ||
            !lease.policies.every((arn) => grants.includes(arn))
          )
            return hold("its exact deploy grant changed before transport");
        }
        await verifyAttachedFuseForGrant(port, fuseArn, lease.expires);
      } catch (error) {
        if (lease.verificationFailure) throw error;
        return hold(`its attached deploy fuse could not be verified (${nameOf(error)})`);
      }
      departure.handOver();
      const result = await stackDepartureContext.run(departure, send);
      await port.serialWindow?.acknowledgeDispatch?.();
      return result;
    } catch (error) {
      // Refused before the request left: its claim goes back to `granted`, so it never reads as one that may be in
      // flight. If that write fails the claim stays `submitting`, and recovery proves it from CloudFormation.
      if (departure.withhold() && submitting) await port.serialWindow?.undispatch?.().catch(() => undefined);
      if (departure.late !== null) return hold(departure.late);
      if (!denied(error)) throw error;
      denial = { error };
      if (attempt < 2 && allowReplay) await port.sleep(500 * (attempt + 1));
    }
  }
  if (denial) throw denial.error;
  return hold("its CloudFormation call or deploy grants did not settle after three attempts");
}

/** A same-token replay requires the current marker and the original, sole live lease. */
export async function soleDispatchLease(source: WindowPort, lease: WindowLease, ref: OperationRef): Promise<boolean> {
  const port = lease.journalPort ?? source;
  if (lease.closure && (await port.closure?.pending(lease.closure.key))) return false;
  const tags = await port.roleTags();
  const state = parse(tags, seconds(port.now()));
  return (
    state.unresolved === 0 &&
    state.ahead.length === 0 &&
    state.live.length === 1 &&
    state.live[0]?.key === lease.key &&
    tags[lease.key] === (lease.journalTag ?? String(lease.expires)) &&
    tags[markerKey(ref)] === markerValue(ref)
  );
}

/** The opener's own call never happened: its lease and marker go, and whatever else holds the window stays. */
async function closeAfterOpenFailure(port: WindowPort, lease: WindowLease, verified: boolean): Promise<string | null> {
  if (verified) {
    if (!lease.tagsIssued) {
      // The journal records a serial lease before its tags, so a failed first write can still hold the window.
      if (port.serialWindow) lease.leftOpen = true;
      return lease.closure === undefined ? null : `closure receipt ${lease.closure.key} is unresolved`;
    }
    const failure = await verifyWindowClose(port, lease, true);
    if (failure !== null) lease.leftOpen = true;
    return failure;
  }

  try {
    if (!lease.tagsWritten) {
      const hold = await readWindowHold(port);
      if (hold !== null) lease.leftOpen = true;
      return hold;
    }
    await closeWindow(port, lease, { settled: true });
  } catch {
    // The lease expires by itself; the next closer detaches.
    lease.leftOpen = true;
  }
  return null;
}

/** Records a marker this lease wrote, by key and the exact value written; a repeat on a stack replaces its entry. */
function trackMarker(lease: WindowLease, ref: OperationRef): void {
  lease.ownMarkers ??= new Map();
  lease.ownMarkers.set(markerKey(ref), markerValue(ref));
}

/**
 * Writes the lease again with a fresh expiry, and `mark`'s marker in the same call. A renewal never resurrects:
 * at or after the lease's expiry, or on an uncertain or failed-verification lease, it writes nothing and the caller
 * stops held; an expired lease is only ever replaced by a full open. Two further bounds bind held leases alone
 * (every other opener's renewal is as it was): a renewal carrying a new marker (a handoff to the next operation)
 * refuses at or after HELD_CAP_MS from the open, where a renewal inside an operation's own wait is not capped; and
 * the write carries a re-read that must still find this lease's exact tag, its expiry ahead by more than the clock
 * skew a signed request may carry, its complete record, and every recorded policy still attached. The journaled
 * port runs that re-read after its reservation and refuses on a closer's settling release in the reserved
 * snapshot; a port without the shared journal runs it before the send, with no reservation to serialise it.
 */
export async function renewLease(
  source: WindowPort,
  lease: WindowLease,
  mark: OperationRef | null = null,
): Promise<void> {
  const port = lease.journalPort ?? source;
  const nowMs = port.serialWindow ? await port.serialWindow.now() : port.now();
  const refuse = (reason: RenewalRefused["reason"], message: string): never => {
    if (reason !== "cap") lease.verificationFailure ??= message;
    throw new RenewalRefused(reason, message);
  };
  if (lease.attachmentUncertain)
    refuse(
      "uncertain",
      "The deployment stopped because an earlier IAM write is unconfirmed, so its lease was not renewed. Its deploy-window marker was retained.",
    );
  if (lease.verificationFailure) refuse("failed", lease.verificationFailure);
  const deadline = lease.held ? lease.expires - CLOCK_SKEW_SECONDS : lease.expires;
  // Before any write, a serial handoff that missed the renewal margin can still close
  // its previous, settled operation. No dispatch authority is renewed by this refusal.
  if (seconds(nowMs) >= deadline && lease.held && mark && port.serialWindow)
    throw new RenewalRefused("expired", "The deploy window expired before the next operation started.");
  if (seconds(nowMs) >= deadline)
    refuse(
      "expired",
      "The deployment stopped because its deploy-window lease had expired before it could be renewed. Its deploy-window marker was retained.",
    );
  const checkHandoffTime = () => {
    if (
      lease.held &&
      mark !== null &&
      (port.now() >= lease.openedMs + HELD_CAP_MS || port.now() > (lease.dispatchDeadline?.() ?? Infinity))
    )
      refuse(
        "cap",
        "The deploy window has been held for the longest one lease may serve consecutive operations. It closes in full and the next operation opens fresh.",
      );
  };
  checkHandoffTime();
  const expires = seconds(nowMs) + LEASE_TTL_SECONDS;
  // The fuse extension comes before the lease write: a renewal this primitive refuses writes nothing. A failed
  // extension write is retried on the normal renewal cadence while the remaining span is at or above the floor;
  // below it the renewal refuses, so the operation stops with its marker retained before the fuse can fire under it.
  const renewalFuseArn = await fuseArnFor(port, lease.policies);
  if (renewalFuseArn !== null) {
    try {
      await extendFuseIfDue(port, renewalFuseArn, expires + FUSE_GRACE_SECONDS, seconds(port.now()));
      lease.fuseExtensionFailed = false;
    } catch (e) {
      const read = await readFuse(port, renewalFuseArn).catch(() => null);
      const checkNow = seconds(port.now());
      if (read === null || "damaged" in read || "missing" in read)
        refuse("fuse", e instanceof WindowDiagnostic ? e.message : fuseDamaged(renewalFuseArn).message);
      else if (
        fuseDeadlineState(read.deadlineS, checkNow) === "above" ||
        read.deadlineS - checkNow < FUSE_EXTENSION_FLOOR_SECONDS
      )
        refuse(
          "fuse",
          "The deployment stopped because its window fuse could not be extended within bounds in time. Its deploy-window marker was retained.",
        );
      lease.fuseExtensionFailed = true;
    }
  }
  const tags = {
    [lease.key]: String(expires),
    ...(mark === null ? {} : { [markerKey(mark)]: markerValue(mark) }),
  };
  const recheck = async () => {
    const current = await port.roleTags();
    const record = lease.policies
      ? attachmentRecord(lease.policies) + (port.removalToken ? `@${port.removalToken}` : "")
      : null;
    const recorded = recordValue(port.policyArns, current[recordKey(lease.key)]);
    const attached = recorded === null ? [] : await port.attachedPolicies();
    checkHandoffTime();
    if (
      current[lease.key] !== (lease.journalTag ?? String(lease.expires)) ||
      Number(leaseExpiry(current[lease.key])) <= seconds(port.now()) + CLOCK_SKEW_SECONDS ||
      recorded === null ||
      !recorded.every((arn) => attached.includes(arn)) ||
      (record !== null && current[recordKey(lease.key)] !== record)
    )
      refuse(
        "changed",
        "The deployment stopped because its lease or complete policy record changed before the renewal. Its deploy-window marker was retained.",
      );
  };
  try {
    if (lease.held) await port.tagRole(tags, recheck);
    else await port.tagRole(tags);
  } catch (error) {
    if (error instanceof RenewalRefused && error.reason !== "cap") lease.verificationFailure ??= error.message;
    throw error;
  }
  lease.expires = expires;
  lease.renewedMs = nowMs;
  if (mark !== null) {
    lease.marker = mark;
    lease.markerRefused = false;
    trackMarker(lease, mark);
  }
}

/** Renews the lease when LEASE_RENEW_SECONDS have passed since it was last written. */
export async function renewIfDue(port: WindowPort, lease: WindowLease): Promise<void> {
  if (port.now() - lease.renewedMs >= LEASE_RENEW_SECONDS * 1000) await renewLease(port, lease);
}

async function readMarkedStacks(port: WindowPort, tags: Parsed, conservative: boolean) {
  const inProg: MarkedStack[] = [];
  const unread: MarkedStack[] = [];
  const settledKeys: string[] = [];
  let unnamed = 0;
  for (const m of tags.markers) {
    if (m.ref === null) {
      unnamed++;
      continue;
    }
    let ours: boolean;
    try {
      const status = await port.stackStatus(m.ref);
      ours = status !== null && inProgress(status);
      if (ours && !conservative && m.ref.token !== null) ours = (await port.stackOperation(m.ref)) === m.ref.token;
    } catch {
      unread.push(m.ref);
      continue;
    }
    if (ours) inProg.push(m.ref);
    else settledKeys.push(m.key);
  }
  return { inProg, unread, settledKeys, unnamed };
}

/**
 * The close, the same for every closer. `lease` is the closer's own (null for the bell and the sweep); `settled` says
 * its own stack has settled, so its own marker goes with its lease.
 */
export function closeWindow(
  source: WindowPort,
  lease: WindowLease | null,
  opts: {
    readonly settled?: boolean;
    readonly conservative?: boolean;
    readonly detachOnly?: boolean;
    readonly reversePolicyOrder?: boolean;
    readonly retainMarkers?: boolean;
    readonly reportOrphan?: (policies: readonly string[]) => Promise<void>;
    readonly roleTags?: WindowPort["roleTags"];
  } = {},
): Promise<WindowReport> {
  return finishClose(source, lease, opts);
}

async function finishClose(
  source: WindowPort,
  lease: WindowLease | null,
  opts: NonNullable<Parameters<typeof closeWindow>[2]>,
  checkedMarkers?: Awaited<ReturnType<typeof readMarkedStacks>>,
): Promise<WindowReport> {
  const port = lease?.journalPort ?? source;
  if (port.serialWindow && lease) {
    if (!opts.settled || lease.attachmentUncertain || lease.verificationFailure)
      throw new WindowJournalHold("The serial deploy window retains an unresolved operation or IAM write.");
    await port.serialWindow.finish(lease);
    return {
      attached: false,
      detached: true,
      restored: false,
      detachFailed: false,
      liveLeases: 0,
      inProgress: [],
      unread: [],
      unnamed: 0,
      idleSince: null,
      foreign: 0,
    };
  }
  if (port.roleGeneration === "2")
    throw new WindowJournalHold("The serial deploy role requires its own journal to prove closure.");
  const roleTags = opts.roleTags ?? port.roleTags;
  const nowS = seconds(port.now());
  const rawTags = await roleTags();
  const own = lease === null ? [] : [lease.key];
  if (lease?.marker && (opts.settled || lease.markerRefused)) {
    // Only a marker still carrying the exact value this lease wrote is its own to take for settled: the same key
    // under another session's token is that session's operation, judged by its stack read like any other marker.
    const key = markerKey(lease.marker);
    if (rawTags[key] === markerValue(lease.marker)) own.push(key);
  }
  const record = recordedPolicies(port.policyArns, rawTags);
  const recorded = [...new Set([...record.policies, ...(lease?.policies ?? [])])];
  const visibleToCloser = (raw: Readonly<Record<string, string>>) =>
    Object.fromEntries(Object.entries(raw).filter(([key]) => !own.includes(key)));
  const detachIfUnleased = async (arn: string): Promise<boolean> => {
    const current = parse(visibleToCloser(await roleTags()), seconds(port.now()));
    if (current.live.length || (opts.conservative && current.ahead.length)) return false;
    await port.detachPolicy(arn, lease?.key);
    return true;
  };
  const tags = parse(visibleToCloser(rawTags), nowS);
  const { inProg, unread, settledKeys, unnamed } =
    checkedMarkers ?? (await readMarkedStacks(port, tags, opts.conservative === true));
  const noLease = tags.live.length === 0 && tags.unresolved === 0;
  const markersLeft = tags.markers.length - (noLease ? settledKeys.length : 0);
  const closing = noLease && markersLeft === 0;
  const known = allWindowPolicies(port.policyArns);
  const knownGrants = known.filter((arn) => !isFusePolicy(arn));
  const scope = port.policyScope ? windowPolicySets(port.policyArns, true)[port.policyScope] : known;
  const detachOrder = opts.reversePolicyOrder ? [...new Set(scope)].reverse() : undefined;
  const recordedInScope = detachOrder
    ? detachOrder.filter((arn) => recorded.includes(arn))
    : recorded.filter((arn) => scope.includes(arn));
  // Unread attachment inventory: NEVER detach any fuse (only attempt non-fuse grants, then rethrow).
  const attachedNow = new Set(
    await port.attachedPolicies().catch(async (e: unknown) => {
      if (closing) {
        for (const arn of recordedInScope.filter((a) => !isFusePolicy(a))) {
          try {
            await detachIfUnleased(arn);
          } catch (error) {
            if (notAttached(error)) continue;
            if (opts.reversePolicyOrder) break;
          }
        }
      }
      throw e;
    }),
  );
  let scopeHeld = known.some((arn) => !scope.includes(arn) && attachedNow.has(arn));
  const visible = scope.filter((arn) => attachedNow.has(arn));
  const ours = detachOrder
    ? detachOrder.filter((arn) => recorded.includes(arn) || attachedNow.has(arn))
    : [...new Set([...recordedInScope, ...visible])];
  let foreignAttachments = [...attachedNow].filter((arn) => !known.includes(arn)).length;
  const inline = opts.conservative ? 0 : (await port.inlinePolicies()).length;
  let attached = opts.conservative || closing ? ours.length > 0 : ours.some((arn) => attachedNow.has(arn));
  let idleSince = attached ? tags.idle : null;
  let detached = false;
  let restored = false;
  let detachFailed = false;
  let detachError: string | undefined;
  let unrecorded = tags.live.filter(({ key }) => recordValue(port.policyArns, rawTags[recordKey(key)]) === null).length;
  let settledOtherHosting = false;
  let settlingUntil: number | undefined;
  if (scopeHeld) {
    attached = true;
  } else if (closing && (attached || tags.count || own.length)) {
    const ordered = fuseLast(ours);
    const grantsToDetach = ordered.filter((arn) => !isFusePolicy(arn));
    const fusesToDetach = port.roleGeneration === "2" ? [] : ordered.filter(isFusePolicy);
    let grantSkipped = false;
    for (const arn of grantsToDetach) {
      try {
        if (!(await detachIfUnleased(arn))) grantSkipped = true;
      } catch (e) {
        if (notAttached(e)) continue;
        detachFailed = true;
        detachError ??= nameOf(e, "iam:DetachRolePolicy");
        if (opts.reversePolicyOrder) break;
      }
    }
    if (fusesToDetach.length > 0 && !detachFailed && !grantSkipped) {
      let safeForFuse = false;
      try {
        await assertSafeToDetachFuse(port);
        safeForFuse = true;
      } catch (e) {
        detachFailed = true;
        detachError ??= nameOf(e);
        const still = await port.attachedPolicies().catch(() => null);
        if (still?.some((arn) => knownGrants.includes(arn) && !scope.includes(arn))) scopeHeld = true;
      }
      if (safeForFuse) {
        for (const arn of fusesToDetach) {
          try {
            if (!(await detachIfUnleased(arn))) break;
          } catch (e) {
            if (notAttached(e)) continue;
            detachFailed = true;
            detachError ??= nameOf(e, "iam:DetachRolePolicy");
            if (opts.reversePolicyOrder) break;
          }
        }
      }
    }
    if (lease === null && opts.reportOrphan) {
      const latest = await roleTags();
      const unowned = visible.filter((arn) => !hasLiveOwner(port, latest, arn));
      if (unowned.length) await opts.reportOrphan(unowned);
    }
    detached = ours.length > 0 && !detachFailed;
    attached = detachFailed;
    if (!detachFailed || opts.conservative) {
      const latest = await roleTags();
      const again = parse(visibleToCloser(latest), seconds(port.now()));
      if (again.live.length > 0 || (opts.conservative && again.ahead.length > 0)) {
        const restoreHostings = new Map<"eks" | "ecs", { readonly set: readonly string[]; minDeadlineS: number }>();
        for (const { key } of [...again.live, ...(opts.conservative ? again.ahead.map((key) => ({ key })) : [])]) {
          const rec = recordValue(port.policyArns, latest[recordKey(key)]);
          if (rec === null) unrecorded++;
          else if (
            rec.some(
              (arn) => !scope.includes(arn) || (arn.includes("-Defend-") && latest[DEPLOY_DEFEND_TAG] !== "defend"),
            )
          )
            scopeHeld = true;
          else {
            const h = completeWindowSet(port.policyArns, rec);
            if (h) {
              const exp = Number(leaseExpiry(latest[key])) || 0;
              const prev = restoreHostings.get(h);
              restoreHostings.set(h, { set: rec, minDeadlineS: Math.max(prev?.minDeadlineS ?? 0, exp) });
            }
          }
        }
        let restoreOk = true;
        if (!opts.detachOnly) {
          for (const { set, minDeadlineS } of restoreHostings.values()) {
            const outcome = await attachWindowPoliciesWithVerifiedFuse(
              port,
              set,
              async () => {
                const t = await roleTags();
                const cur = parse(visibleToCloser(t), seconds(port.now()));
                const active = [...cur.live, ...(opts.conservative ? cur.ahead.map((key) => ({ key })) : [])];
                return active.some(({ key }) => {
                  const r = recordValue(port.policyArns, t[recordKey(key)]);
                  return (
                    r?.length === set.length &&
                    set.every((arn) => r.includes(arn)) &&
                    (!set.some((arn) => arn.includes("-Defend-")) || t[DEPLOY_DEFEND_TAG] === "defend")
                  );
                });
              },
              { ...(minDeadlineS > 0 ? { minDeadlineS } : {}), propagate: false },
            ).catch((e: unknown) => ({ ok: false as const, kind: "fuse_invalid" as const, reason: nameOf(e) }));
            if (!outcome.ok) {
              restoreOk = false;
              detachFailed = true;
              detachError ??= outcome.reason;
            }
          }
        }
        attached = true;
        restored = restoreOk;
      } else if (!detachFailed) {
        let after = await port.attachedPolicies();
        for (const delay of [500, 1000, 2000, 4000]) {
          if (!known.some((arn) => after.includes(arn))) break;
          await port.sleep(delay);
          after = await port.attachedPolicies();
        }
        foreignAttachments = after.filter((arn) => !known.includes(arn)).length;
        if (known.some((arn) => after.includes(arn))) {
          attached = true;
          detachFailed = true;
          detached = false;
          scopeHeld = known.some((arn) => !scope.includes(arn) && after.includes(arn));
          detachError = "AttachmentStillPresent";
        }
      }
      if (!attached) {
        if (again.idleKey) await port.untagRole([WINDOW_IDLE_KEY]);
        idleSince = null;
      }
    }
  } else if (!attached && tags.idleKey) {
    await port.untagRole([WINDOW_IDLE_KEY]);
  }
  if (!detachFailed && !scopeHeld && !opts.retainMarkers) {
    if (closing && !restored && (detached || !attached)) {
      const release = new Set([...own, ...settledKeys, ...tags.expired, ...record.keys]);
      for (const key of tags.expired) release.add(recordKey(key));
      if (lease?.policies) release.add(recordKey(lease.key));
      try {
        if (release.size) {
          let markers: SettlementMarkers | undefined;
          // settleLeftWindow supplies its own prechecked recovery inventory. A scheduled close
          // judges the markers in this call, as does the retiring lease.
          if ((!lease && !checkedMarkers) || lease?.opener === "retire") {
            const judged = new Map(Object.entries(rawTags).filter(([key]) => MARKER_KEY.test(key) && release.has(key)));
            markers = { judged };
          } else if (lease?.opener === "admin" && !opts.conservative) {
            markers = lease.ownMarkers ?? new Map<string, string>();
          }
          const keys = markers ? settlementKeys([...release], await roleTags(), markers) : [...release];
          if (keys.length) await port.untagRole(keys, markers);
        }
        if (lease?.ownMarkers) for (const key of release) lease.ownMarkers.delete(key);
        // A released lease is never renewed again: its expiry now reads as the close time to any later renewal.
        if (lease) lease.expires = nowS;
        settledOtherHosting = record.policies.some((arn) => !scope.includes(arn));
        if (lease && (opts.settled || lease.markerRefused)) lease.marker = null;
      } catch (error) {
        if (!(error instanceof WindowSettling)) throw error;
        settlingUntil = error.retryAt;
        port.settling?.(error.retryAt);
      }
    } else if (lease && !opts.conservative) {
      // Hand off to the remaining operation. The sweeper removes the expired lease after readback.
      await port.tagRole({ [lease.key]: String(nowS) });
      lease.expires = nowS;
    }
  }
  // Attached with no live lease: held by a marked stack, or a detach that failed. The first closer to see it so
  // records when.
  if (noLease && attached && !restored && !tags.idleKey) {
    await port.tagRole({ [WINDOW_IDLE_KEY]: String(nowS) });
    idleSince = nowS;
  }
  const sets = windowPolicySets(port.policyArns, rawTags[DEPLOY_DEFEND_TAG] === "defend");
  const hostingChecks: HostingFuseCheck[] = (
    port.policyScope ? [sets[port.policyScope]] : [sets.eks, sets.ecs]
  ).flatMap((set) => {
    const fuseArn = set.find(isFusePolicy);
    return fuseArn ? [{ fuseArn, grantArns: set.filter((a) => !isFusePolicy(a)) }] : [];
  });
  const fuseReport =
    lease === null
      ? await bellFuseReport(
          port,
          hostingChecks,
          inProg.length > 0 || unread.length > 0 || unnamed > 0 || tags.live.length > 0,
          tags.live.length ? Math.max(...tags.live.map(({ key }) => Number(leaseExpiry(rawTags[key])) || nowS)) : nowS,
        )
      : undefined;
  return {
    attached,
    detached,
    restored,
    detachFailed,
    ...(scopeHeld ? { outsideScope: true as const } : {}),
    ...(settlingUntil === undefined ? {} : { settlingUntil }),
    ...(settledOtherHosting ? { settledOtherHosting: true as const } : {}),
    ...(unrecorded > 0 ? { unrecorded } : {}),
    ...(lease === null &&
    closing &&
    !restored &&
    ((tags.unresolved === 0 && tags.markers.length === 0 && ours.length > 0) ||
      visible.some((arn) => !recordedInScope.includes(arn)))
      ? { unleasedAttachment: true as const }
      : {}),
    ...(detachError === undefined ? {} : { detachError }),
    ...(tags.unresolved ? { unresolved: true as const } : {}),
    liveLeases: tags.live.length,
    inProgress: inProg,
    unread,
    unnamed,
    idleSince,
    foreign: foreignAttachments + inline,
    ...(fuseReport === undefined ? {} : { fuse: fuseReport }),
  };
}

export function ambiguousLeaseReceipt(tags: Readonly<Record<string, string>>, now: number): string | null {
  for (const [key, value] of Object.entries(tags)) {
    if (!LEASE_KEY.test(key)) continue;
    if (value.endsWith(":unknown") || (value.endsWith(":intent") && Number(leaseExpiry(value)) <= seconds(now)))
      return hex16(`${key} ${value}`);
  }
  return null;
}

export async function reconcileUnconfirmedWindow(
  port: WindowPort,
  report: (arns: readonly string[]) => Promise<void>,
): Promise<void> {
  if (!port.recordWrite) throw new WindowJournalHold("The administrator's local write journal is unavailable.");
  const at = port.now();
  const id = Buffer.from(port.random(8)).toString("hex");
  if (!/^[0-9a-f]{16}$/.test(id)) throw new WindowDiagnostic("The recovery lease identity is unread.");
  const receipt = {
    key: `${WINDOW_TAG_PREFIX}admin:${id}`,
    opener: "admin" as const,
    expires: seconds(at),
    openedMs: at,
    renewedMs: at,
    marker: null,
  };
  await detachFrozenOrphans(sessionWritePort(port, receipt, port.recordWrite), report, true);
}

export async function verifiedSuccessor(port: WindowPort, departing: WindowLease) {
  const tags = await port.roleTags();
  const state = parse(tags, seconds(port.now()));
  if (state.unresolved || state.ahead.length || state.markers.some((m) => !m.ref)) return null;
  const successors = state.live.filter((l) => l.key !== departing.key);
  const scope = hostingPolicyArns(
    port.policyArns,
    tags,
    await deploymentWindowHosting(port),
    windowDeployRoleName(port),
  );
  const [managed, inline] = await Promise.all([port.attachedPolicies(), port.inlinePolicies()]);
  const verified =
    successors.length > 0 &&
    inline.length === 0 &&
    managed.length === scope.length &&
    scope.every((arn) => managed.includes(arn)) &&
    successors.every(({ key }) => {
      const record = recordValue(port.policyArns, tags[recordKey(key)]);
      return record?.length === scope.length && scope.every((arn) => record.includes(arn));
    });
  if (!verified) return null;
  const now = seconds(port.now());
  let holder: Pick<WindowLease, "key" | "opener" | "expires"> | null = null;
  for (const { key, opener } of successors) {
    const expires = Number(leaseExpiry(tags[key]));
    if (expires > now && (!holder || expires > holder.expires)) holder = { key, opener, expires };
  }
  return holder;
}

function hasLiveOwner(
  port: WindowPort,
  tags: Readonly<Record<string, string>>,
  arn: string,
  nowMs = port.now(),
): boolean {
  return parse(tags, seconds(nowMs)).live.some((lease) => {
    const raw = tags[recordKey(lease.key)];
    return (recordValue(port.policyArns, raw) ?? legacyRecordValue(port.policyArns, raw))?.includes(arn) === true;
  });
}

export function permitsWindowWrite(
  port: WindowPort,
  tags: Readonly<Record<string, string>>,
  action: "attach" | "detach",
  arn: string,
  owner?: string,
  nowMs = port.now(),
): boolean {
  const state = parse(tags, seconds(nowMs));
  const scope = port.policyScope
    ? windowPolicySets(port.policyArns, true)[port.policyScope]
    : allWindowPolicies(port.policyArns);
  if (!scope.includes(arn)) return false;
  if (action === "attach" && arn.includes("-Defend-") && tags[DEPLOY_DEFEND_TAG] !== "defend") return false;
  if (action === "detach" && !owner) return !hasLiveOwner(port, tags, arn, nowMs);
  if (state.ahead.length) return false;
  if (action === "detach") return !state.live.some((lease) => lease.key !== owner);
  if (state.unresolved && !owner) return false;
  return state.live.some(
    (lease) =>
      (!owner || owner === lease.key) && recordValue(port.policyArns, tags[recordKey(lease.key)])?.includes(arn),
  );
}

/** Evaluates marker judgment and extends the fuse when held, independently of journal-frozen detach/marker writes. */
export async function judgeAndExtendHeldWindowFuse(port: WindowPort): Promise<{
  readonly held: boolean;
  readonly fuse: WindowReport["fuse"];
  readonly report: WindowReport;
}> {
  const nowS = seconds(port.now());
  const rawTags = await port.roleTags();
  const tags = parse(rawTags, nowS);
  const { inProg, unread, unnamed } = await readMarkedStacks(port, tags, false);
  const held = inProg.length > 0 || unread.length > 0 || unnamed > 0 || tags.live.length > 0;
  const sets = windowPolicySets(port.policyArns, rawTags[DEPLOY_DEFEND_TAG] === "defend");
  const hostings: HostingFuseCheck[] = (port.policyScope ? [sets[port.policyScope]] : [sets.eks, sets.ecs]).flatMap(
    (set) => {
      const fuseArn = set.find(isFusePolicy);
      return fuseArn ? [{ fuseArn, grantArns: set.filter((a) => !isFusePolicy(a)) }] : [];
    },
  );
  const holdUntil = tags.live.length
    ? Math.max(...tags.live.map(({ key }) => Number(leaseExpiry(rawTags[key])) || nowS))
    : nowS;
  const fuse = await bellFuseReport(port, hostings, held, holdUntil);
  const serial = port.roleGeneration === "2";
  const [attachedList, inline] = await Promise.all([port.attachedPolicies(), port.inlinePolicies()]);
  const known = allWindowPolicies(port.policyArns);
  const grants = await nonFuseAttachments(port, attachedList, rawTags);
  const attached = known.some((a) => grants.includes(a));
  const report: WindowReport = {
    ...(serial ? { roleGeneration: "2" as const } : {}),
    attached,
    detached: false,
    restored: false,
    detachFailed: false,
    liveLeases: tags.live.length,
    ...(tags.unresolved ? { unresolved: true as const } : {}),
    inProgress: inProg,
    unread,
    unnamed,
    idleSince: attached ? tags.idle : null,
    foreign: grants.filter((a) => !known.includes(a)).length + inline.length,
    ...(fuse === undefined ? {} : { fuse }),
  };
  return { held, fuse, report };
}

/** A frozen sweep has no authority to attach, clear markers, or write to the release store. */
export async function detachFrozenOrphans(
  port: WindowPort,
  notify: (scope: readonly string[]) => Promise<void>,
  _honorMarkers = false,
  retainFuse = false,
): Promise<boolean> {
  const known = allWindowPolicies(port.policyArns);
  const fullScope = port.policyScope ? windowPolicySets(port.policyArns, true)[port.policyScope] : known;
  const scope = retainFuse || port.roleGeneration === "2" ? fullScope.filter((arn) => !isFusePolicy(arn)) : fullScope;
  const initial = await port.roleTags();
  const attached = new Set(await port.attachedPolicies());
  let incomplete = false;
  let detached = false;
  let sampled: number | undefined;
  const clock = async () => (sampled ??= (await port.serverNow?.()) ?? port.now());
  let grantDetachFailed = false;
  for (const arn of fuseLast(scope)) {
    const key = `wardensec:window:orphan:${arn.slice(arn.lastIndexOf("/") + 1)}`;
    const pending = initial[key] === "pending";
    if (!attached.has(arn) && !pending) continue;
    let acted = false;
    let detachOk = true;
    if (attached.has(arn)) {
      const tags = await port.roleTags();
      const at = await clock();
      const state = parse(tags, seconds(at));
      if (state.markers.length) {
        // Always run exact stack + token marker judgment (even on installer-owned markers); unread stays conservative.
        const judged = await readMarkedStacks(port, state, false);
        if (judged.inProg.length > 0 || judged.unread.length > 0 || judged.unnamed > 0) return detached;
      }
      if (!hasLiveOwner(port, tags, arn, at)) {
        let fuseBlocked = false;
        if (isFusePolicy(arn)) {
          if (grantDetachFailed) {
            fuseBlocked = true;
            incomplete = true;
          } else {
            try {
              await assertSafeToDetachFuse(port);
            } catch {
              fuseBlocked = true;
              incomplete = true;
            }
          }
        }
        if (!fuseBlocked) {
          if (!pending)
            await port.tagRole({ [key]: "pending" }).catch(() => {
              incomplete = true;
            });
          acted = true;
          try {
            if (isFusePolicy(arn)) await assertSafeToDetachFuse(port);
            await port.detachPolicy(arn, undefined, at);
            detached = true;
          } catch {
            detachOk = false;
            incomplete = true;
            if (!isFusePolicy(arn)) grantDetachFailed = true;
          }
        }
      }
    }
    if (acted || pending) {
      try {
        await notify([arn]);
        if (detachOk) await port.tagRole({ [key]: "reported" });
      } catch {
        incomplete = true;
      }
    }
  }
  if (detached) {
    const listed = await port.attachedPolicies();
    const tags = await port.roleTags();
    const remaining = await nonFuseAttachments(port, listed, tags);
    const at = await clock();
    if (scope.some((arn) => remaining.includes(arn) && !hasLiveOwner(port, tags, arn, at))) incomplete = true;
  }
  if (incomplete)
    throw new WindowDiagnostic(
      "Deploy-window orphan cleanup or its page was unconfirmed. Reconcile the retained receipt.",
    );
  return detached;
}

function windowHold(tags: Parsed, attached: readonly string[], windowArns: readonly string[]): string | null {
  const blockers: string[] = [];
  if (tags.records > 0) blockers.push(`${tags.records} attachment record(s)`);
  if (tags.unresolved > 0) blockers.push(`${tags.unresolved} unresolved deploy-window receipt(s)`);
  if (tags.live.length > 0) blockers.push(`${tags.live.length} live lease(s)`);
  if (tags.markers.length > 0) blockers.push(`${tags.markers.length} CloudFormation operation marker(s)`);
  const held = windowArns.filter((arn) => attached.includes(arn));
  if (held.length > 0) blockers.push(`temporary policies still attached: ${held.join(", ")}`);
  return blockers.length === 0 ? null : blockers.join("; ");
}

/** A retry must see an idle deploy role before starting work in an existing installation. */
export async function readWindowHold(port: WindowPort): Promise<string | null> {
  const pending = await port.closure?.pending();
  if (pending) return pending;
  const [tags, attached] = await Promise.all([port.roleTags(), port.attachedPolicies()]);
  if (port.roleGeneration === "2" && (await port.inlinePolicies()).length)
    return "the serial deploy role still holds an inline policy";
  const grants = await nonFuseAttachments(port, attached, tags);
  const scope = port.roleGeneration === "2" ? grants : allWindowPolicies(port.policyArns);
  return windowHold(parse(tags, seconds(port.now())), grants, scope);
}

/**
 * What a window left by an earlier run turned out to be, as `settleLeftWindow` read it. `clear`: nothing holds it.
 * `settled`: only the caller's own leftovers held it, and the close detached and untagged them and read the role back
 * idle. `waiting`: the caller's own marked stacks still run their operation, which needs the window. `held`: something
 * that is not provably the caller's, left as it was: a live lease (`until`, its latest expiry, epoch seconds), an
 * unresolved closure receipt, a marker of another operation, a grant the window never gives, a marked stack that could
 * not be read, a change while settling, or a close that did not read back closed (`detail`).
 */
export type LeftWindow =
  | { readonly state: "clear" }
  | {
      readonly state: "settled";
      readonly stacks: readonly MarkedStack[];
      readonly expired: number;
      readonly detached: number;
    }
  | { readonly state: "waiting"; readonly stacks: readonly MarkedStack[] }
  | {
      readonly state: "own";
      readonly stacks: readonly MarkedStack[];
      readonly expired: number;
      readonly attached: number;
    }
  | {
      readonly state: "held";
      readonly by: "lease" | "receipt" | "marker" | "grant" | "unread" | "changed" | "unclosed" | "interrupted";
      readonly until?: number;
      readonly stacks?: readonly MarkedStack[];
      readonly count?: number;
      readonly detail?: string;
    };

/**
 * A window an earlier run of the same operation left open when it could not close it (its session ended, the process
 * was killed), settled by a later run of that operation. It prunes expired leases, removes markers `own` accepts whose
 * stacks are gone or settled, and detaches the window's policies once nothing else holds them. A live lease, a receipt,
 * any marker `own` refuses, an inline policy, a foreign attachment or an unread marked stack stops it before it writes.
 * Settling checks the role and marked stacks again before writing, then reads the role back idle. A lease that appears
 * during detach gets its policies restored. `act` false answers `own` where it would have settled. `requireMarker` keeps
 * markerless windows untouched on close.
 */
export async function settleLeftWindow(
  port: WindowPort,
  own: (marker: MarkedStack) => boolean,
  act = true,
  detachOnly = false,
  opts: { readonly requireMarker?: boolean } = {},
): Promise<LeftWindow> {
  const raw = await port.roleTags();
  const record = recordedPolicies(port.policyArns, raw);
  const foreignRecord =
    port.removalToken !== undefined &&
    record.keys.some((key) => !record.invalidKeys.has(key) && !raw[key]?.endsWith(`@${port.removalToken}`));
  const tags = parse(raw, seconds(port.now()));
  const pending = (await port.closure?.pending()) != null;
  if (pending || tags.unresolved > 0) {
    let detached = false;
    if (
      act &&
      detachOnly &&
      !foreignRecord &&
      !tags.live.length &&
      !tags.ahead.length &&
      tags.markers.every((m) => m.ref !== null && own(m.ref))
    ) {
      let closer = port;
      if (port.recordWrite) {
        const now = port.now();
        const id = Buffer.from(port.random(8)).toString("hex");
        if (!/^[0-9a-f]{16}$/.test(id)) throw new WindowDiagnostic("The recovery session identity is unread.");
        closer = sessionWritePort(
          port,
          {
            key: `${WINDOW_TAG_PREFIX}admin:${id}`,
            opener: "admin",
            openedMs: now,
            renewedMs: now,
            expires: seconds(now),
            marker: null,
          },
          port.recordWrite,
        );
      }
      detached = await detachFrozenOrphans(closer, () => Promise.resolve(), true);
    }
    return {
      state: "held",
      by: "receipt",
      ...(tags.unresolved ? { count: tags.unresolved } : {}),
      ...(detached
        ? {
            detail:
              "The administrator detached visible temporary policies. An unresolved deploy-window receipt still holds the removal. Reconcile its write outcome before resuming warden uninstall.",
          }
        : {}),
    };
  }
  // A lease from a clock ahead of this one may be live by its writer's clock: settling never takes it for nothing.
  const leases = [...tags.live.map((l) => l.key), ...tags.ahead];
  if (leases.length > 0) {
    const until = Math.max(...leases.map((key) => Number(leaseExpiry(raw[key]))));
    return { state: "held", by: "lease", until, count: leases.length };
  }
  const foreign = tags.markers.filter((m) => m.ref === null || !own(m.ref));
  if (foreign.length > 0) {
    const stacks = foreign.flatMap((m) => (m.ref === null ? [] : [m.ref]));
    return { state: "held", by: "marker", stacks, count: foreign.length };
  }
  // Another window's record holds nothing once its lease has ended. The serial role needs its journal to prove that.
  if (foreignRecord && port.roleGeneration === "2") return { state: "held", by: "changed" };
  const attached = await nonFuseAttachments(port, await port.attachedPolicies(), raw);
  const windowArns = new Set(allWindowPolicies(port.policyArns));
  const extras = attached.filter((arn) => !windowArns.has(arn));
  const grants = extras.length + (await port.inlinePolicies()).length;
  if (grants) return { state: "held", by: "grant", count: grants };
  const mine = tags.markers.flatMap((m) => (m.ref === null ? [] : [m.ref]));
  const running: MarkedStack[] = [];
  const unread: MarkedStack[] = [];
  for (const ref of mine) {
    try {
      const status = await port.stackStatus(ref);
      if (status !== null && inProgress(status)) running.push(ref);
    } catch {
      unread.push(ref);
    }
  }
  if (unread.length > 0) return { state: "held", by: "unread", stacks: unread };
  if (running.length > 0) return { state: "waiting", stacks: running };
  const held = attached.filter((a) => windowArns.has(a)).length;
  if (mine.length === 0 && held === 0 && record.keys.length === 0 && tags.expired.length === 0 && !tags.idleKey)
    return { state: "clear" };
  if (!act) return { state: "own", stacks: mine, expired: tags.expired.length, attached: held };
  if (opts.requireMarker && mine.length === 0) return { state: "held", by: "changed" };
  const latest = await port.roleTags();
  const nowS = seconds(port.now());
  const current = parse(latest, nowS);
  const changed = (view: Parsed) =>
    view.unresolved > 0 ||
    view.live.length > 0 ||
    view.ahead.length > 0 ||
    (opts.requireMarker && view.markers.length === 0) ||
    view.markers.some((m) => m.ref === null || !own(m.ref));
  if (changed(current)) return { state: "held", by: "changed" };

  const currentPolicyArns = allWindowPolicies(port.policyArns);
  const currentAttached = await nonFuseAttachments(port, await port.attachedPolicies(), latest);
  const newGrants = await countForeignGrants(port, currentAttached, currentPolicyArns);
  if (newGrants > 0) return { state: "held", by: "grant", count: newGrants };
  const markers = await readMarkedStacks(port, current, true);
  if (markers.unread.length > 0) return { state: "held", by: "unread", stacks: markers.unread };
  if (markers.inProg.length > 0) return { state: "waiting", stacks: markers.inProg };
  // The stack reads take time: the role must still read exactly as it did before them (every tag and value, the
  // attachments, no inline policy), or nothing is written. A lease renewed meanwhile is never pruned by its old key.
  const [still, listed] = await Promise.all([port.roleTags(), port.attachedPolicies()]);
  const stillAttached = await nonFuseAttachments(port, listed, still);
  if (
    !sameEntries(still, latest) ||
    stillAttached.length !== currentAttached.length ||
    stillAttached.some((arn) => !currentAttached.includes(arn)) ||
    (await countForeignGrants(port, stillAttached, currentPolicyArns)) > 0
  )
    return { state: "held", by: "changed" };

  // From the first write on, a failure may leave part of the close done.
  const expired = current.expired;
  try {
    // The close reads the role again; anything that is not this caller's appearing since stops it before any write.
    let first = true;
    const roleTags = async () => {
      const now = await port.roleTags();
      if (first) {
        first = false;
        const again = parse(now, seconds(port.now()));
        if (
          !sameEntries(now, still) ||
          again.records !== record.keys.length ||
          record.keys.some((key) => now[key] !== raw[key]) ||
          again.unresolved > 0 ||
          again.live.length > 0 ||
          again.ahead.length > 0 ||
          again.markers.some((m) => m.ref === null || !own(m.ref))
        )
          throw new LeftWindowChanged();
      }
      return now;
    };
    let recovery: WindowLease | null = null;
    if (port.recordWrite && detachOnly && (port.localOnly?.() ?? true)) {
      const now = port.now();
      const id = Buffer.from(port.random(8)).toString("hex");
      if (!/^[0-9a-f]{16}$/.test(id)) throw new WindowDiagnostic("The recovery session identity could not be created.");
      recovery = {
        key: `${WINDOW_TAG_PREFIX}admin:${id}`,
        opener: "admin",
        openedMs: now,
        renewedMs: now,
        expires: seconds(now) + LEASE_TTL_SECONDS,
        marker: null,
      };
      recovery.journalPort = sessionWritePort(port, recovery, port.recordWrite);
    }
    const report = await finishClose(port, recovery, { conservative: true, roleTags, detachOnly }, markers);
    if (report.settlingUntil !== undefined)
      return { state: "held", by: "unclosed", detail: new WindowSettling(report.settlingUntil).message };
    if (report.outsideScope) return { state: "held", by: "unclosed", detail: OUTSIDE_POLICY_SCOPE };
    if (report.restored)
      return { state: "held", by: "changed", ...(report.unrecorded ? { detail: UNRECORDED_OPENER } : {}) };
    const [after, attachedAfter] = await Promise.all([port.roleTags(), port.attachedPolicies()]);
    const finalTags = parse(after, seconds(port.now()));
    const known = allWindowPolicies(port.policyArns);
    const remainingGrants = await nonFuseAttachments(port, attachedAfter, after);
    const grantsAfter = await countForeignGrants(port, remainingGrants, known);
    const left =
      [
        windowHold(finalTags, remainingGrants, known),
        finalTags.ahead.length && `${finalTags.ahead.length} lease(s) from a clock ahead of this one`,
        grantsAfter && `${grantsAfter} grant(s) the window never gives`,
      ]
        .filter(Boolean)
        .join("; ") || null;
    if (report.detachFailed || left !== null) {
      const detail = [
        report.detachFailed ? `iam:DetachRolePolicy failed (${report.detachError ?? "unclassified failure"})` : "",
        left,
      ]
        .filter(Boolean)
        .join("; ");
      return { state: "held", by: "unclosed", detail };
    }
    return {
      state: "settled",
      stacks: current.markers.flatMap((m) => (m.ref === null ? [] : [m.ref])),
      expired: expired.length,
      detached: currentAttached.length,
    };
  } catch (e) {
    if (e instanceof LeftWindowChanged) return { state: "held", by: "changed" };
    return { state: "held", by: "interrupted", detail: nameOf(e) };
  }
}

class LeftWindowChanged extends Error {}

function sameEntries(a: Readonly<Record<string, string>>, b: Readonly<Record<string, string>>): boolean {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && a[k] === b[k]);
}

async function countForeignGrants(port: WindowPort, attached: readonly string[], windowArns: readonly string[]) {
  return attached.filter((arn) => !windowArns.includes(arn)).length + (await port.inlinePolicies()).length;
}

export const OUTSIDE_POLICY_SCOPE =
  "A deploy policy belongs to the other hosting. An administrator must reconcile the deploy window.";
const UNRECORDED_OPENER = "another opener's attachment record is missing or incomplete, so nothing was restored for it";

/** A close response is insufficient. Read the role again even if the write or the close itself failed. */
/** Continue a proven local window with the original journal protocol. */
export function verifyLocalWindowRecovery(port: WindowPort, lease: WindowLease): Promise<string | null> {
  if (!port.recordWrite) throw new WindowDiagnostic("the original local deployment journal is unavailable");
  lease.journalPort = sessionWritePort(port, lease, port.recordWrite);
  return verifyWindowClose(port, lease, false, { reversePolicyOrder: true });
}

export async function verifyWindowClose(
  source: WindowPort,
  lease: WindowLease,
  settled: boolean,
  options: { readonly reversePolicyOrder?: boolean } = {},
): Promise<string | null> {
  const port = lease.journalPort ?? source;
  const failures: string[] = [];
  const proof = lease.closure;
  const closure = port.closure;
  const ownMarks = new Map(lease.ownMarkers ?? []);
  if (lease.marker !== null) ownMarks.set(markerKey(lease.marker), markerValue(lease.marker));
  let concurrentSeen = false;
  const roleTags = async () => {
    const listed = await port.roleTags();
    if (proof === undefined || closure === undefined) return listed;
    const scoped = await closure.read(proof.key, proof.roleId, "open");
    if (scoped === null) throw new WindowDiagnostic("iam:GetRole did not confirm the original role and open receipt.");
    // Both indexes may lag. A live lease or marker reported by either protects the operation.
    const { [proof.key]: _own, ...other } = { ...listed, ...scoped };
    const view = parse(other, seconds(port.now()));
    if (
      view.unresolved > 0 ||
      view.live.some((l) => l.key !== lease.key) ||
      view.markers.some((m) => ownMarks.get(m.key) !== other[m.key])
    )
      concurrentSeen = true;
    return other;
  };
  try {
    if (proof !== undefined && closure !== undefined) {
      const pending = await closure.pending(proof.key);
      if (pending !== null) return `${pending}; closure receipt ${proof.key} is unresolved for role ID ${proof.roleId}`;
      await roleTags();
    }
    const report = await closeWindow(port, lease, {
      settled,
      conservative: true,
      roleTags,
      reversePolicyOrder: options.reversePolicyOrder ?? false,
      retainMarkers: !!lease.verificationFailure || !!lease.attachmentUncertain,
    });
    if (report.settlingUntil !== undefined) failures.push(new WindowSettling(report.settlingUntil).message);
    if (report.restored) failures.push("another opener required the temporary policies to be restored");
    if (report.outsideScope) failures.push(OUTSIDE_POLICY_SCOPE);
    if (report.unrecorded) failures.push(UNRECORDED_OPENER);
    if (report.detachFailed)
      failures.push(`iam:DetachRolePolicy failed (${report.detachError ?? "unclassified failure"})`);
    if (lease.policies?.length && !report.detached)
      failures.push("detach acknowledgements for this window are incomplete");
  } catch (e) {
    failures.push(e instanceof WindowDiagnostic ? e.message : `the close call failed (${nameOf(e)})`);
  }
  if (lease.attachmentUncertain) failures.push("an attach reply was uncertain");
  if (lease.verificationFailure) failures.push(lease.verificationFailure);
  const readBack = async () => {
    const [tags, attached] = await Promise.allSettled([roleTags(), port.attachedPolicies()] as const);
    if (attached.status === "rejected")
      return [tags, { status: "rejected" as const, reason: attached.reason }] as const;
    try {
      const grants = await nonFuseAttachments(
        port,
        attached.value,
        tags.status === "fulfilled" ? tags.value : undefined,
      );
      return [tags, { status: "fulfilled" as const, value: grants }] as const;
    } catch (reason) {
      return [tags, { status: "rejected" as const, reason }] as const;
    }
  };
  let [tags, attached] = await readBack();
  // A stale positive sighting of our lease or grants can hold the run. Retry the read
  // for liveness, with the detach acknowledgements and exact receipt still required.
  if (proof !== undefined && failures.length === 0) {
    for (const delay of [500, 1000, 2000, 4000]) {
      if (concurrentSeen || tags.status !== "fulfilled" || attached.status !== "fulfilled") break;
      const visible = attached.value;
      if (
        !Object.hasOwn(tags.value, lease.key) &&
        !allWindowPolicies(port.policyArns).some((arn) => visible.includes(arn))
      )
        break;
      await port.sleep(delay);
      [tags, attached] = await readBack();
    }
  }
  if (tags.status === "rejected") failures.push(`role-tag readback failed (${nameOf(tags.reason)})`);
  if (attached.status === "rejected") failures.push(`attachment readback failed (${nameOf(attached.reason)})`);
  const parsed = parse(tags.status === "fulfilled" ? tags.value : {}, seconds(port.now()));
  if (tags.status === "fulfilled" && Object.hasOwn(tags.value, lease.key))
    failures.push("this run's lease is still present");
  if (concurrentSeen) failures.push("another deploy window or operation was observed during closure");
  const grants = attached.status === "fulfilled" ? attached.value : [];
  const held = windowHold(parsed, grants, port.roleGeneration === "2" ? grants : allWindowPolicies(port.policyArns));
  if (held !== null) failures.push(held);
  if (proof !== undefined && closure !== undefined) {
    if (failures.length === 0) {
      // The read is of a new, exact positive receipt made only after every issued attach had a
      // definite reply and every scoped detach succeeded. Empty IAM lists are only a veto.
      try {
        await port.tagRole({ [proof.key]: "closed" }).catch(() => undefined);
        const verify = () => readClosureReceipt(port, proof, "closed");
        if (await (port.confirmClosedReceipt ? port.confirmClosedReceipt(proof.key, verify) : verify())) {
          closure.forget(proof.key);
          await port.untagRole([proof.key]).catch(() => undefined);
          return null;
        }
      } catch {
        // Preserve the local intent so another process must see the same positive receipt.
      }
    }
    failures.push(`closure receipt ${proof.key} is unresolved for role ID ${proof.roleId}`);
  }
  return failures.length === 0 ? null : failures.join("; ");
}
