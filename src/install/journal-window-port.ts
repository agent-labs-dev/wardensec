import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomUUID } from "node:crypto";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { CloudFormationOutcomeUnknown } from "./cfn-reconciliation.js";
import {
  allWindowPolicies,
  assertSafeToDetachFuse,
  attachWindowPoliciesWithVerifiedFuse,
  definiteIamRefusal,
  deploymentWindowHosting,
  ensureFuse,
  extendFuseIfDue,
  FROZEN_WINDOW,
  FUSE_GRACE_SECONDS,
  HELD_CAP_MS,
  hostingPolicyArns,
  inProgress,
  isFusePolicy,
  LEASE_TTL_SECONDS,
  MAX_LIVE_LEASES,
  MAX_REATTACH,
  MAX_WINDOW_TAGS,
  markerKey,
  markerRef,
  markerValue,
  nonFuseAttachments,
  notAttached,
  type OperationRef,
  permitsWindowWrite,
  RenewalRefused,
  type SerialWindowControl,
  settlementKeys,
  verifyAttachedFuseForGrant,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WINDOW_IDLE_KEY,
  WINDOW_SETTLE_MS,
  WINDOW_TAG_PREFIX,
  WindowDiagnostic,
  WindowHeld,
  type WindowHolder,
  WindowJournalHold,
  type WindowLease,
  type WindowPort,
  WindowSettling,
  windowDeployRoleName,
} from "./deploy-window.js";
import { CLOSE_SIGNED_HORIZON_MS } from "./window-close.js";
import { signedCloseCredential } from "./window-close-authority.js";
import {
  amzDateMs,
  iamReservation,
  type SignedIamRequest,
  STACK_SEND_WINDOW_MS,
  type StackDeparture,
  serialStackRequest,
  windowContext,
} from "./window-context.js";
import {
  SERIAL_IAM_WINDOW_MS,
  SERIAL_SAMPLE_GAP_MS,
  type SerialBinding,
  type SerialHead,
  type SerialRecord,
  serialJournalIdle,
  type serialWindowJournal,
  type WindowJournalBefore,
  type windowJournal,
} from "./window-journal.js";
import type { StackOutcome } from "./window-no-send.js";

/** One forwarding point for all journaled policy detaches. */
async function detachFromRole(port: WindowPort, arn: string, owner?: string) {
  if (port.roleGeneration === "2" && isFusePolicy(arn))
    throw new WindowJournalHold("Only role-deleting removal can detach the serial deploy fuse.");
  await port.detachPolicy(arn, owner).catch((error: unknown) => {
    if (!notAttached(error)) throw error;
  });
}

function checkTagValues(tags: Readonly<Record<string, string>>) {
  if (Object.values(tags).some((value) => value.length > 256))
    throw new WindowDiagnostic("A deploy-window tag exceeds IAM's 256-character limit. No tag was submitted.");
}

export function journalWindowPort(
  port: WindowPort,
  journal: ReturnType<typeof windowJournal>,
  awaitSettlement = false,
): WindowPort {
  const actor = randomUUID();
  const write = <T>(
    action: "tag" | "untag" | "attach" | "detach",
    target: string,
    send: () => Promise<T>,
    prepare?: (before: WindowJournalBefore) => Promise<void>,
    tags?: Readonly<Record<string, string>>,
  ) =>
    port.roleGeneration === "2"
      ? Promise.reject(new WindowJournalHold("A legacy deployment journal cannot write to the serial deploy role."))
      : journal.write(
          { actor, action, target, at: port.now(), senderProtocol: 2, ...(tags ? { tags } : {}) },
          send,
          prepare,
          port.now,
        );
  const eligible = async (action: "attach" | "detach", arn: string, owner?: string, asOf?: number) => {
    if (!permitsWindowWrite(port, await port.roleTags(), action, arn, owner, asOf))
      throw new WindowDiagnostic("The live lease or its attachment record changed before the deployment write.");
  };
  const { recordWrite: _local, ...shared } = port;
  return {
    ...shared,
    confirmClosedReceipt: (key, verify) => journal.confirmClosedReceipt(actor, key, verify),
    serverNow: () => journal.serverNow(),
    async tagRole(tags, prepare) {
      checkTagValues(tags);
      await write(
        "tag",
        Object.keys(tags).sort().join(","),
        () => port.tagRole(tags),
        prepare === undefined
          ? undefined
          : async (before) => {
              // A closer's release is settling in the snapshot this reservation replaced: the checked write (a held
              // renewal) writes nothing over it. The reservation itself is rolled back by the journal.
              if (before.serverSample === true || before.emptyAt !== null)
                throw new RenewalRefused(
                  "changed",
                  "The deployment stopped because a closer's release is settling. Its deploy-window marker was retained.",
                );
              await prepare();
            },
        tags,
      );
    },
    async untagRole(keys, markers) {
      if (port.roleGeneration === "2")
        throw new WindowJournalHold("A legacy deployment journal cannot release serial deploy markers.");
      let releaseKeys = keys;
      if (keys.length && keys.every((key) => key.startsWith("wardensec:window:proof:"))) {
        const tags = await port.roleTags();
        if (keys.every((key) => tags[key] === "closed"))
          return write("untag", keys.join(","), () => port.untagRole(keys));
      }
      const release = keys.some((key) => key !== WINDOW_IDLE_KEY && key.startsWith("wardensec:window:"));
      if (!release) return write("untag", keys.join(","), () => port.untagRole(keys));
      const before = await port.roleTags();
      const at = port.now();
      const closing = Object.fromEntries(
        keys.flatMap((key) => {
          const value = before[key];
          const expiry = value?.split(":", 1)[0];
          return /^wardensec:window:(gate|retire|admin):/.test(key) &&
            expiry &&
            Number(expiry) > at / 1000 &&
            !/:(?:intent|unknown)$|:settling:confirmed$/.test(value ?? "")
            ? [[key, `${expiry}:${at}:settling:confirmed`]]
            : [];
        }),
      );
      if (Object.keys(closing).length)
        await write(
          "tag",
          Object.keys(closing).join(","),
          () => port.tagRole(closing),
          async () => {
            const fresh = await port.roleTags();
            if (Object.keys(closing).some((key) => fresh[key] !== before[key]))
              throw new WindowJournalHold("A lease changed before settlement. Its marker was retained.");
          },
          closing,
        );
      const confirm = () =>
        journal.confirmedEmpty(
          port.now,
          async () => {
            const tags = await port.roleTags();
            releaseKeys = settlementKeys(keys, tags, markers);
            const now = port.now() / 1000;
            if (
              Object.entries(tags).some(
                ([key, value]) =>
                  /^wardensec:window:(gate|retire|admin):/.test(key) && /:(?:intent|unknown)$/.test(value),
              )
            )
              return false;
            if (
              Object.entries(tags).some(
                ([key, value]) =>
                  !keys.includes(key) &&
                  !value.endsWith(":settling:confirmed") &&
                  /^wardensec:window:(gate|retire|admin):/.test(key) &&
                  (!/^\d+(?::|$)/.test(value) ||
                    /:(?:intent|unknown)$/.test(value) ||
                    Number(value.split(":", 1)[0]) > now),
              )
            )
              return false;
            const [managed, inline] = await Promise.all([port.attachedPolicies(), port.inlinePolicies()]);
            return (await nonFuseAttachments(port, managed, tags)).length === 0 && inline.length === 0;
          },
          () => port.untagRole(releaseKeys),
          actor,
          () => (!releaseKeys.length && markers && "judged" in markers ? null : releaseKeys.join(",")),
          undefined,
          undefined,
          Math.min(...Object.values(closing).map((v) => Number(v.split(":")[0]) * 1000)),
        );
      try {
        await confirm();
      } catch (error) {
        if (!(error instanceof WindowSettling) || !awaitSettlement) throw error;
        port.settling?.(error.retryAt);
        await port.sleep(Math.max(0, error.retryAt - port.now()));
        await confirm();
      }
    },
    attachPolicy: (arn, owner, prepare) =>
      write(
        "attach",
        arn,
        () => port.attachPolicy(arn, owner),
        async () => {
          await eligible("attach", arn, owner);
          await prepare?.();
        },
      ),
    async detachPolicy(arn, owner, asOf) {
      if (port.roleGeneration === "2" && isFusePolicy(arn))
        throw new WindowJournalHold("Only role-deleting removal can detach the serial deploy fuse.");
      const old = await journal.read();
      if (old?.state.frozen) throw new WindowJournalHold(FROZEN_WINDOW);
      if (old?.state.serverSample && !(await port.attachedPolicies()).includes(arn)) return;
      await write(
        "detach",
        arn,
        () => detachFromRole(port, arn, owner),
        async () => {
          await eligible("detach", arn, owner, asOf);
          // Prove under the same reservation that zero non-fuse managed policies and zero inline policies remain.
          if (isFusePolicy(arn)) await assertSafeToDetachFuse(port);
        },
      );
    },
  };
}

/** The approved local request store writes immutably and durably before returning from put. */
export interface SerialWindowBlobs {
  put(key: string, bytes: Uint8Array): Promise<void>;
  get(key: string): Promise<Uint8Array | null>;
}

export interface SerialWindowAuthority {
  readonly execution: string;
  readonly head: SerialHead;
  /** A new approved run may take only an idle released version. */
  readonly nextRun?: Pick<SerialBinding, "run" | "plan">;
  readonly blobs: SerialWindowBlobs;
  /**
   * Re-read approval, revocation, caller, initial admission and exact physical role binding. `seen` is the head the
   * caller has just read and will read again before it uses the answer, so the journal need not be read a third time.
   */
  verify(
    binding: SerialBinding,
    seen?: SerialHead,
  ): Promise<{ issued: number; expires: number; credentialDigest?: string }>;
  /** Lambda can recheck the invocation at intermediate fences. Both transport boundaries still require verify. */
  readonly verifySession?: (
    head: SerialHead,
  ) => Promise<{ issued: number; expires: number; credentialDigest?: string }>;
  /** Only approved setup can request an independent recovery of its previous execution. */
  readonly recoverExpired?: (head: SerialHead) => Promise<SerialHead>;
  readonly sealClose?: (head: SerialHead) => Promise<void>;
  /** True when sealClose sleeps and settles in this process, so the caller's sign-in must still cover the settlement. */
  readonly settlesInProcess?: boolean;
}

export type SerialWriterJournal = Pick<
  ReturnType<typeof serialWindowJournal>,
  "read" | "current" | "clock" | "replace"
>;

type IamWrite =
  | { action: "tag"; tags: Readonly<Record<string, string>> }
  | { action: "untag"; keys: readonly string[] }
  | { action: "attach" | "detach"; arn: string };

type ReservedWrite = { payload: IamWrite; expected: Readonly<Record<string, string | null>> };

type SerialManifest = {
  tags: Readonly<Record<string, string>>;
  epochs: readonly string[];
  requests: readonly string[];
};
const MARGIN_MS = 60_000;
const MAX_IAM_TAGS = 50;
// These slots remain available for a lease, its record, a proof and a cleanup diagnostic.
const CLOSE_RESERVE = 4;
const serialHold = (message: string) => new WindowJournalHold(message);
const hash = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");
const leaseTag = /^wardensec:window:(admin|gate|retire):[0-9a-f]{16}$/;
const leaseRecordTag = /^wardensec:window:targets:(admin|gate|retire):[0-9a-f]{16}$/;
export const idleGhost = (key: string) => leaseTag.test(key) || leaseRecordTag.test(key);
const windowLeaseExpiry = (tag: string | undefined) => Number(tag?.split(":", 1)[0]) * 1000;
const ownsClaim = (state: SerialRecord) => state.claims.every(({ state }) => state === "reconciled");

function signedEpoch(value: unknown) {
  const at = amzDateMs(value);
  if (at === null) throw serialHold("IAM transport did not provide a valid signed request date.");
  return at;
}

function capacity(
  present: Readonly<Record<string, string>>,
  reserved: Readonly<Record<string, string>>,
  lower: number,
  sealed = false,
) {
  const tags = { ...present, ...reserved };
  const keys = Object.keys(tags);
  const windows = keys.filter((key) => key.startsWith(WINDOW_TAG_PREFIX));
  const live = windows.filter((key) => leaseTag.test(key) && !(windowLeaseExpiry(tags[key]) <= lower));
  if (
    live.length > MAX_LIVE_LEASES ||
    keys.length + CLOSE_RESERVE > MAX_IAM_TAGS ||
    // A protocol-3 sealed close can only renew its existing lease and remove its exact
    // key set. It adds no window keys. Keep the physical IAM reserve in either case.
    windows.length + (sealed ? 0 : CLOSE_RESERVE) > MAX_WINDOW_TAGS
  )
    throw new RenewalRefused("cap", "The deploy role cannot reserve its window tags and the keys needed to close.");
}

function requestObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Writes CloudFormation finishes in its own reply: none of them starts a stack operation. */
export const synchronousStackWrites: ReadonlySet<string> = new Set([
  "CreateChangeSet",
  "DeleteChangeSet",
  "SetStackPolicy",
  "UpdateTerminationProtection",
]);

export function decodeStackWrite(request: Uint8Array) {
  const decoded = parseCanonical(Buffer.from(request).toString("utf8"));
  if (!decoded.ok || !requestObject(decoded.value)) return null;
  const { action, region, input } = decoded.value;
  return typeof action === "string" && typeof region === "string" && requestObject(input)
    ? { action, region, input }
    : null;
}

export function bindsStackRequest(ref: OperationRef, request: Uint8Array) {
  const decoded = decodeStackWrite(request);
  if (!decoded) return false;
  const { action, region, input } = decoded;
  if (
    region !== ref.region ||
    (!synchronousStackWrites.has(action) &&
      !["ExecuteChangeSet", "UpdateStack", "DeleteStack", "ContinueUpdateRollback"].includes(action))
  )
    return false;
  return (
    (input.StackName === ref.stack || (ref.exact !== undefined && input.StackName === ref.exact.stackId)) &&
    (action === "CreateChangeSet"
      ? input.ClientToken
      : synchronousStackWrites.has(action)
        ? hash(request)
        : input.ClientRequestToken) === ref.token
  );
}

function exactTags(actual: Readonly<Record<string, string>>, expected: Readonly<Record<string, string>>) {
  return (
    Object.entries(actual).every(([key, value]) => !key.startsWith(WINDOW_TAG_PREFIX) || expected[key] === value) &&
    Object.entries(expected).every(([key, value]) => actual[key] === value)
  );
}

/**
 * One check's own reads of the role. A write's check and the caller's `prepare` ask for the same facts: within one
 * check each is read once, and nothing is carried from one check to the next.
 */
const checkFacts = new AsyncLocalStorage<Map<string, Promise<unknown>>>();
function oncePerCheck(raw: WindowPort): WindowPort {
  const once = <T>(fact: string, read: () => Promise<T>): Promise<T> => {
    const facts = checkFacts.getStore();
    if (!facts) return read();
    const held = facts.get(fact) as Promise<T> | undefined;
    if (held) return held;
    const reading = read();
    facts.set(fact, reading);
    // A failed read is not an answer. Whoever asks again reads again.
    reading.catch(() => facts.delete(fact));
    return reading;
  };
  return {
    ...raw,
    roleTags: () => once("tags", () => raw.roleTags()),
    attachedPolicies: () => once("attached", () => raw.attachedPolicies()),
    inlinePolicies: () => once("inline", () => raw.inlinePolicies()),
    fuse: { ...raw.fuse, document: (arn) => once(`fuse ${arn}`, () => raw.fuse.document(arn)) },
  };
}

/** Every write here uses the existing IAM port. Only a signed SDK transport can spend the v2 reservation. */
export function serialJournalWindowPort(
  source: WindowPort,
  journal: SerialWriterJournal,
  authority: SerialWindowAuthority,
) {
  const raw = oncePerCheck(source);
  if (raw.roleGeneration !== "2")
    throw serialHold("The serial deployment journal requires the distinct v2 deploy role.");
  const sealed = !!authority.sealClose && authority.settlesInProcess === true;
  let head = authority.head;
  // `wall` is the time of day before the server was asked. A machine that sleeps while the answer is on its way moves
  // only that clock, so taking it any later would lose the sleep.
  const anchor = (seen: SerialHead, wall: number) => ({
    time: journal.clock(seen).upper,
    monotonic: performance.now(),
    wall,
  });
  let clockAnchor = anchor(head, raw.now());
  const now = () => Math.floor(clockAnchor.time + performance.now() - clockAnchor.monotonic);
  const wallNow = () => clockAnchor.time + raw.now() - clockAnchor.wall;
  const setHead = (seen: SerialHead, asked: number) => {
    head = seen;
    clockAnchor = anchor(seen, asked);
    return seen;
  };
  // A transition must name the head its own execution last confirmed. Never adopt a GET's successor.
  const refresh = async (expected: SerialHead) => {
    const asked = raw.now();
    const fresh = await journal.current(expected);
    if (head.version !== expected.version) throw serialHold("The serial window advanced during its read.");
    if (fresh.state.owner !== authority.execution)
      throw serialHold("The serial deployment window belongs to a different execution.");
    return setHead(fresh, asked);
  };
  const read = () => refresh(head);
  const move = async (patch: Partial<SerialRecord>, expected = head) => {
    if (head.version !== expected.version) throw serialHold("The serial window advanced before its conditional write.");
    const asked = raw.now();
    return setHead(await journal.replace(expected, { ...expected.state, ...patch }), asked);
  };
  const evidence = (value: object) => {
    const bytes = Buffer.from(authority.sealClose ? canon(value) : JSON.stringify(value));
    const key = hash(bytes);
    const store = async () => {
      await authority.blobs.put(key, bytes);
      if (!Buffer.from((await authority.blobs.get(key)) ?? []).equals(bytes))
        throw serialHold("The local deployment request was not durably recorded.");
    };
    return [key, store] as const;
  };
  const save = async (value: object) => {
    const [key, store] = evidence(value);
    await store();
    return key;
  };
  const load = async <T>(key: string | null): Promise<T> => {
    const bytes = key && (await authority.blobs.get(key));
    if (!bytes || hash(bytes) !== key) throw serialHold("The exact local deployment request is missing or unreadable.");
    return JSON.parse(Buffer.from(bytes).toString("utf8")) as T;
  };
  const manifest = () => load<SerialManifest>(head.state.manifest);
  const verifiedOwner = async (sessionOnly = false) => {
    const subject = await read();
    // The authority's own evidence (the administrator's wardensec-base read) is read outside the window it governs:
    // a renewal's pending reservation would refuse it there and stop the window's own write.
    const credentials = await windowContext.exit(() =>
      sessionOnly && authority.verifySession
        ? authority.verifySession(subject)
        : authority.verify(subject.state, subject),
    );
    const fresh = await refresh(subject);
    return { ...journal.clock(fresh), credentials, state: fresh.state };
  };
  const checkLive = async (margin = MARGIN_MS, allowRecovery = false, sessionOnly = false) => {
    const time = await verifiedOwner(sessionOnly);
    const { credentials, state } = time;
    const lease = state.lease;
    if (
      !lease ||
      state.frozen ||
      (state.phase === "recovery") !== allowRecovery ||
      credentials.issued !== lease.issued ||
      !(time.upper + margin < Math.min(lease.until, credentials.expires))
    )
      throw serialHold("The serial deployment window no longer has live authority.");
    return time;
  };
  async function checkedEmpty(expected: Readonly<Record<string, string>>) {
    const [tags, managed, inline] = await Promise.all([raw.roleTags(), raw.attachedPolicies(), raw.inlinePolicies()]);
    if (!exactTags(tags, expected) || inline.length || (await nonFuseAttachments(port, managed, tags)).length)
      throw serialHold("The deploy role's complete inventory changed or still contains a grant.");
  }
  const knownFuse = async (tags?: Readonly<Record<string, string>>) =>
    hostingPolicyArns(
      raw.policyArns,
      tags ?? (await raw.roleTags()),
      await deploymentWindowHosting(raw),
      windowDeployRoleName(raw),
    ).find(isFusePolicy);

  async function write(payload: IamWrite, prepare?: () => Promise<void>, saved?: ReservedWrite, retiredKey?: string) {
    await read();
    const phase = head.state.phase;
    const recovery = phase === "recovery";
    const permitted =
      payload.action === "attach"
        ? ["opening", "active", "reopening"].includes(phase)
        : payload.action === "tag"
          ? ["opening", "active", "reopening", "closing"].includes(phase)
          : payload.action === "untag"
            ? phase === "releasing" ||
              recovery ||
              (phase === "active" &&
                head.state.lease?.key.startsWith("wardensec:window:retire:") &&
                head.state.claims[0]?.state === "reconciled" &&
                retiredKey !== undefined &&
                payload.keys.length === 1 &&
                payload.keys[0] === retiredKey)
            : phase === "closing" || recovery;
    if (!permitted) throw serialHold("The serial deployment state cannot authorize this IAM write.");
    // Only inventory read after the signed request horizon can prove the effect of a late send.
    const prior = head.state.pending;
    if (prior?.lastSignedAmzDate != null && journal.clock(head).lower < prior.lastSignedAmzDate + SERIAL_IAM_WINDOW_MS)
      throw new WindowSettling(prior.lastSignedAmzDate + SERIAL_IAM_WINDOW_MS + 1000);
    const visible = await raw.roleTags();
    const lease = head.state.lease;
    if (!lease) throw serialHold("The serial deployment window has no lease.");
    const scope = hostingPolicyArns(
      raw.policyArns,
      visible,
      await deploymentWindowHosting(raw),
      windowDeployRoleName(raw),
    );
    const fuse = scope.find(isFusePolicy);
    if ((payload.action === "attach" || payload.action === "detach") && !scope.includes(payload.arn))
      throw serialHold("The policy does not belong to this deploy role's hosting.");
    if (payload.action === "detach" && payload.arn === fuse)
      throw serialHold("Only role-deleting removal can detach the serial deploy fuse.");
    const keys = payload.action === "tag" ? Object.keys(payload.tags) : payload.action === "untag" ? payload.keys : [];
    if (payload.action === "tag" && phase === "closing" && (keys.length !== 1 || keys[0] !== lease.key))
      throw serialHold("Final settlement may renew its lease without adding markers.");
    const intent = saved ?? {
      payload,
      expected: Object.fromEntries(keys.map((tag) => [tag, visible[tag] ?? null])),
    };
    const [key, storeIntent] = evidence(intent);
    const id = prior?.id ?? randomUUID();
    if (prior && (prior.payload !== key || prior.action !== payload.action))
      throw serialHold("An earlier IAM reservation must be settled before another write.");
    // The authority of the last complete check, whose credentials the signed request must carry.
    let checked: Awaited<ReturnType<typeof checkLive>> | undefined;
    const check = () =>
      checkFacts.run(new Map(), async () => {
        checked = undefined;
        if (payload.action === "attach" && payload.arn !== fuse && !fuse)
          throw serialHold("The serial deploy fuse is unreadable.");
        const grant = payload.action === "attach" && payload.arn !== fuse ? fuse : undefined;
        const [tags, { tags: planned }, , fuseRead] = await Promise.all([
          raw.roleTags(),
          manifest(),
          prepare?.(),
          grant &&
            verifyAttachedFuseForGrant(port, grant, Math.ceil(lease.until / 1000)).then(
              () => null,
              (error: unknown) => ({ error }),
            ),
        ]);
        // The reads may take long enough for the observed clock, lease or fence to change: this one comes after them.
        const time = await checkLive(MARGIN_MS, recovery);
        if (head.state.pending?.id !== id) throw serialHold("The IAM write no longer owns its reservation.");
        if (
          keys.some(
            (key) =>
              (tags[key] ?? null) !== intent.expected[key] &&
              (payload.action !== "tag" || tags[key] !== payload.tags[key]),
          )
        )
          throw serialHold("A reserved deploy tag changed before the IAM send.");
        if (payload.action === "tag" && Object.keys(payload.tags).some((tag) => !Object.hasOwn(tags, tag)))
          capacity(tags, { ...planned, ...payload.tags }, time.lower, sealed);
        if (payload.action === "attach") {
          if (
            !Object.entries(planned).every(([key, value]) => tags[key] === value) ||
            !permitsWindowWrite(port, tags, "attach", payload.arn, lease.key, time.upper)
          )
            throw serialHold("The serial deployment lease or its exact policy record changed.");
          if (fuseRead) throw fuseRead.error;
          if (grant) capacity(tags, planned, time.lower, sealed);
        }
        checked = time;
      });
    const visibleEffect = async () => {
      if (payload.action === "tag") return Object.entries(payload.tags).every(([tag, value]) => visible[tag] === value);
      if (payload.action === "untag") return payload.keys.every((tag) => !Object.hasOwn(visible, tag));
      return (await raw.attachedPolicies()).includes(payload.arn) === (payload.action === "attach");
    };
    if (prior?.lastSignedAmzDate != null && (await visibleEffect())) {
      await checkLive(MARGIN_MS, recovery);
      await move({ pending: null });
      return;
    }

    if (prior && prior.attempts > MAX_REATTACH)
      throw serialHold("The IAM reservation exhausted its resends and requires fenced recovery.");

    const { lower } = await checkLive(MARGIN_MS, recovery, true);
    if (prior) await storeIntent();
    else {
      const { owner, epoch } = head.state;
      await Promise.all([storeIntent(), save({ id, owner, epoch, payload: key })]);
      await move({
        pending: {
          id,
          action: payload.action,
          payload: key,
          at: lower,
          state: "reserved",
          attempts: 0,
          lastSignedAmzDate: null,
        },
      });
    }
    let signed = false;
    const guard = Object.assign(check, {
      async signed(value: unknown, wire?: import("./window-context.js").SignedIamRequest) {
        const at = signedEpoch(value);
        const authenticated = () => {
          const digest = authority.sealClose && checked?.credentials.credentialDigest;
          if (digest && signedCloseCredential(wire?.headers) !== digest)
            throw serialHold("The authenticated invoking credentials do not match the signed IAM attempt.");
        };
        if (!checked) {
          if (authority.sealClose) throw serialHold("The IAM attempt did not verify its reservation before signing.");
          await check();
        }
        authenticated();
        const current = head.state.pending;
        if (!current || current.id !== id) throw serialHold("The signed write's reservation changed.");
        await move({
          pending: {
            ...current,
            state: "submitting",
            attempts: current.attempts + 1,
            lastSignedAmzDate: Math.max(current.lastSignedAmzDate ?? 0, at),
          },
        });
        // The last complete check, after the signed time is journaled and immediately before the request leaves.
        await check();
        authenticated();
        signed = true;
      },
    });
    try {
      // The IAM transport runs the reservation's check immediately before signing, then `signed` before sending.
      await iamReservation.run(guard, () => {
        switch (payload.action) {
          case "tag":
            return raw.tagRole(payload.tags);
          case "untag":
            return raw.untagRole(payload.keys);
          case "attach":
            return raw.attachPolicy(payload.arn);
          case "detach":
            return detachFromRole(raw, payload.arn);
        }
      });
      if (!signed) throw serialHold("IAM transport did not confirm the signed request.");
    } catch (error) {
      if (head.state.pending?.id === id) {
        // A refusal of the retry cannot establish that an earlier attempt had no effect.
        const refusedFirstSend = signed && prior?.lastSignedAmzDate == null && definiteIamRefusal(error);
        if ((!signed && !prior) || refusedFirstSend) await move({ pending: null });
        else if (head.state.pending.lastSignedAmzDate !== null)
          await move({ pending: { ...head.state.pending, state: "unknown" } });
      }
      throw error;
    }
    await move({ pending: null });
  }

  const reconcile = async () => {
    await read();
    if (!head.state.pending) return;
    const intent = await load<ReservedWrite>(head.state.pending.payload);
    if (intent.payload.action !== head.state.pending.action)
      throw serialHold("The recorded IAM request does not match its reservation.");
    await write(intent.payload, undefined, intent);
  };
  async function exactGrant(policies: readonly string[]) {
    const [attached, inline] = await Promise.all([raw.attachedPolicies(), raw.inlinePolicies()]);
    if (inline.length || new Set(attached).size !== policies.length || !policies.every((arn) => attached.includes(arn)))
      throw serialHold("The exact deploy grant set did not read back.");
  }
  async function confirmTerminal(tags: Readonly<Record<string, string>>, retiredKey?: string) {
    for (const [key, value] of Object.entries(tags)) {
      if (!key.startsWith(`${WINDOW_TAG_PREFIX}stack:`)) continue;
      const ref = markerRef(key, value);
      if (!ref || ref.token === null) throw serialHold("The exact marked stack operation is unreadable.");
      const status = await raw.stackStatus(ref);
      if (key === retiredKey && (status !== "DELETE_COMPLETE" || (await raw.stackOperation(ref)) !== ref.token))
        throw serialHold("The approved deletion has no matching terminal stack operation.");
      if (status !== null && inProgress(status))
        throw serialHold("A marked stack operation still holds the deploy grant.");
    }
  }
  async function detach(lease: WindowLease) {
    await reconcile();
    const from = head;
    if (!["opening", "active", "closing", "parked", "reopening"].includes(from.state.phase) || !ownsClaim(from.state))
      throw serialHold("The active serial window must reconcile its stack request before detaching its grant.");
    const saved = await manifest();
    await confirmTerminal(saved.tags);
    if (
      sealed &&
      from.state.phase === "parked" &&
      journal.clock(await refresh(from)).upper + MARGIN_MS >= lease.expires * 1000
    ) {
      // A detached park may have outlived its dispatch lease. Fence the original,
      // still-approved writer into closing only, never back into active authority.
      await checkedEmpty(saved.tags);
      const { upper, credentials } = await verifiedOwner();
      const parked = from.state.lease;
      if (
        !parked?.parkUntil ||
        parked.key !== lease.key ||
        parked.issued !== credentials.issued ||
        from.state.pending ||
        from.state.frozen ||
        from.state.baseUpdate ||
        from.state.claims.length ||
        upper + SERIAL_SAMPLE_GAP_MS + MARGIN_MS >= credentials.expires
      )
        throw serialHold("The parked deployment cannot verify its original approval for closing.");
      const until = Math.max(parked.until, Math.floor(upper / 1000) * 1000 + LEASE_TTL_SECONDS * 1000);
      await move({ phase: "closing", lease: { ...parked, until, parkUntil: null } }, from);
      return saved;
    }
    await checkLive();
    if (from.state.phase !== "closing") await move({ phase: "closing", sample: null }, from);
    const fuse = await knownFuse();
    for (const arn of await raw.attachedPolicies()) {
      if (arn === fuse) continue;
      if (!lease.policies?.includes(arn)) throw serialHold("An unrecognized policy holds the serial deploy role.");
      await write({ action: "detach", arn }, async () => {
        const tags = await raw.roleTags();
        if (!exactTags(tags, saved.tags)) throw serialHold("The deploy role's exact markers changed before detach.");
        await confirmTerminal(tags);
      });
    }
    await checkedEmpty(saved.tags);
    return saved;
  }

  /** The head this process's latest dispatch moved from `granted` to `submitting`, while it may still be undone. */
  let submitted: SerialHead | null = null;
  const control: SerialWindowControl = {
    now: async () => {
      // An execution that has just finished an earlier approval's close owns the released journal under that approval.
      const { nextRun } = authority;
      const finishedAnother =
        nextRun !== undefined &&
        head.state.phase === "released" &&
        (head.state.run !== nextRun.run || head.state.plan !== nextRun.plan);
      if (head.state.owner !== authority.execution || finishedAnother) {
        let idle = await journal.current(head);
        if (
          authority.recoverExpired &&
          !serialJournalIdle(idle.state) &&
          !idle.state.frozen &&
          !idle.state.baseUpdate
        ) {
          const tags = await raw.roleTags();
          // The role read can outlast the clock observation: judge the same revision by a read taken after it.
          idle = await journal.current(idle);
          const deadline = windowRecoverableAt(idle, tags);
          if (journal.clock(idle).lower < deadline)
            throw new WindowHeld(
              `The previous deploy window is still held. Resume setup at or after ${new Date(deadline).toISOString()}.`,
              windowHolder(idle, authority.nextRun, deadline),
            );
          idle = await journal.current(await authority.recoverExpired(idle));
          if (idle.state.phase !== "released" || !idle.state.final)
            throw serialHold("Setup could not verify the recovered deploy window's release.");
        }
        const boundAdmission = authority.sealClose && idle.state.phase === "admitted" && idle.state.initialVersion;
        if (
          (!boundAdmission && idle.state.phase !== "released") ||
          !serialJournalIdle(idle.state) ||
          idle.state.baseUpdate
        ) {
          const message = "The serial deployment window belongs to a different execution.";
          throw idle.state.lease || idle.state.pending
            ? new WindowHeld(message, windowHolder(idle, authority.nextRun))
            : serialHold(message);
        }
        const binding = { ...idle.state, ...authority.nextRun, owner: authority.execution };
        const credentials = await authority.verify(binding, idle);
        const { upper } = journal.clock(await journal.current(idle));
        if (upper + MARGIN_MS >= credentials.expires)
          throw serialHold("The sign-in cannot cover ownership of the released deploy window.");
        const asked = raw.now();
        setHead(await journal.replace(idle, binding), asked);
      }
      await reconcile();
      const before = head;
      if (before.state.phase === "released" && !before.state.baseUpdate) {
        const tags = await raw.roleTags();
        const keys = Object.keys(tags).filter((key) => key.startsWith(WINDOW_TAG_PREFIX));
        if (keys.length > 0 && keys.every(idleGhost)) {
          const credentials = await authority.verify(before.state, before);
          const time = journal.clock(await journal.current(before));
          if (time.upper + SERIAL_SAMPLE_GAP_MS + MARGIN_MS >= credentials.expires)
            throw serialHold("The sign-in cannot cover cleanup of a released deploy window.");
          const asked = raw.now();
          setHead(
            await recoverSerialWindow(
              raw,
              journal,
              {
                execution: authority.execution,
                verify: async (seen) => {
                  const signIn = await authority.verify(seen.state, seen);
                  const { upper } = journal.clock(await journal.current(seen));
                  if (signIn.issued !== credentials.issued || upper + MARGIN_MS >= signIn.expires)
                    throw serialHold("The sign-in changed while cleaning up a released deploy window.");
                },
                terminal: () => Promise.resolve(),
                receipt: (seen, first, second) =>
                  save({ released: seen.state.revision, first: first.version, second: second.version }),
              },
              before,
            ),
            asked,
          );
        }
      }
      return now();
    },
    async begin(lease: WindowLease, tags: Readonly<Record<string, string>>) {
      checkTagValues(tags);
      const before = await read();
      if (!serialJournalIdle(before.state) || before.state.baseUpdate)
        throw serialHold("The serial deployment journal has already opened or is held.");
      const credentials = await authority.verify(before.state, before);
      const { lower, upper } = journal.clock(await journal.current(before));
      if (!(upper + MARGIN_MS < Math.min(lease.expires * 1000, credentials.expires)))
        throw serialHold("The sign-in cannot cover the first deploy-window write.");
      const present = await raw.roleTags();
      if (Object.keys(present).some((tag) => tag.startsWith(WINDOW_TAG_PREFIX)))
        throw serialHold("The serial deploy role has retained window markers.");
      if (
        (await nonFuseAttachments(port, await raw.attachedPolicies(), present)).length ||
        (await raw.inlinePolicies()).length
      )
        throw serialHold("The serial deploy role has an unclosed grant.");
      capacity(present, tags, lower);
      const epoch = randomUUID();
      const pointer = await save({ tags, epochs: [epoch], requests: [] });
      await move(
        {
          phase: "opening",
          final: null,
          sample: null,
          epoch,
          manifest: pointer,
          lease: {
            key: lease.key,
            until: lease.expires * 1000,
            issued: credentials.issued,
            firstAttach: null,
            parkUntil: null,
          },
        },
        before,
      );
    },
    async activate(lease: WindowLease) {
      await checkLive();
      if (head.state.pending || !["opening", "reopening"].includes(head.state.phase))
        throw serialHold("An unfinished window transition still holds the deploy role.");
      await exactGrant(lease.policies ?? []);
      if (!exactTags(await raw.roleTags(), (await manifest()).tags))
        throw serialHold("The complete lease and window marker set did not read back.");
      await move({ phase: "active" });
    },
    async claim(ref: OperationRef, request: Uint8Array) {
      await checkLive();
      if (head.state.phase !== "active" || head.state.pending || !ownsClaim(head.state) || request.length === 0)
        throw serialHold("The window cannot claim this stack operation.");
      if (!bindsStackRequest(ref, request)) throw serialHold("The approved stack request does not match its marker.");
      const saved = await manifest();
      const id = randomUUID();
      const requestKey = await save({
        id,
        ref,
        request: Buffer.from(request).toString("base64"),
      });
      await move({
        manifest: await save({
          ...saved,
          requests: [...saved.requests, requestKey],
        }),
        claims: [
          {
            id,
            target: hash(JSON.stringify([ref.region, ref.stack])),
            arn: ref.exact ? hash(ref.exact.stackId) : null,
            request: requestKey,
            state: "granted",
          },
        ],
      });
    },
    async dispatch(lease: WindowLease, departure?: StackDeparture) {
      submitted = null;
      const request = serialStackRequest.getStore();
      if (request === null) {
        // A read spends no grant and no approval: the journal still naming this live lease is all it needs.
        const { state } = await read();
        if (!state.lease || state.frozen || !(journal.clock(head).upper + MARGIN_MS < state.lease.until))
          throw serialHold("The serial deployment window no longer has live authority.");
        if (state.pending || state.phase !== "active")
          throw serialHold("An unresolved deploy window holds its CloudFormation reads.");
        return;
      }
      const { upper, credentials } = await checkLive();
      if (request === undefined) throw serialHold("The CloudFormation transport did not identify the stack request.");
      const firstAttach = head.state.lease?.firstAttach;
      const deadline =
        authority.sealClose && !authority.settlesInProcess ? Number.POSITIVE_INFINITY : credentials.expires;
      if (
        firstAttach == null ||
        upper + SERIAL_SAMPLE_GAP_MS + MARGIN_MS >= Math.min(firstAttach + HELD_CAP_MS, deadline)
      )
        throw serialHold("Another operation and the final settlement cannot fit the remaining deploy window.");
      const decoded = authority.sealClose ? decodeStackWrite(request) : null;
      const synchronous = decoded !== null && synchronousStackWrites.has(decoded.action);
      if (decoded && head.state.phase === "active" && ownsClaim(head.state) && !head.state.pending) {
        const roleName = windowDeployRoleName(raw);
        const namespace = raw.policyArns[0]?.split(":policy/")[0];
        if (
          !namespace ||
          (decoded.input.RoleARN !== undefined && decoded.input.RoleARN !== `${namespace}:role/${roleName}`)
        )
          throw serialHold("The exact CloudFormation request names another deploy role.");
        const name = decoded.input.StackName;
        const ref =
          synchronous && typeof name === "string"
            ? {
                region: decoded.region,
                stack: name.split("/").at(-2) ?? name,
                token:
                  decoded.action === "CreateChangeSet" && typeof decoded.input.ClientToken === "string"
                    ? decoded.input.ClientToken
                    : hash(request),
                ...(name.startsWith("arn:") ? { exact: { stackId: name, owner: "" } } : {}),
              }
            : lease.marker;
        if (!ref) throw serialHold("The exact CloudFormation request has no approved deployment marker.");
        await control.claim(ref, request);
      }
      const claim = head.state.claims[0];
      if (
        head.state.phase !== "active" ||
        head.state.pending ||
        !claim ||
        !["granted", "submitting"].includes(claim.state) ||
        (!lease.marker && !synchronous)
      )
        throw serialHold("The exact stack request is not authorized for dispatch.");
      const saved = await load<{ ref: OperationRef; request: string }>(claim.request);
      if (
        !Buffer.from(request).equals(Buffer.from(saved.request, "base64")) ||
        (!synchronous &&
          lease.marker &&
          (markerKey(saved.ref) !== markerKey(lease.marker) || markerValue(saved.ref) !== markerValue(lease.marker)))
      )
        throw serialHold("The stack request and operation marker differ.");
      if (!exactTags(await raw.roleTags(), (await manifest()).tags))
        throw serialHold("The exact markers changed before stack dispatch.");
      if (claim.state === "granted") submitted = await move({ claims: [{ ...claim, state: "submitting" }] });
      await checkLive();
      // From the server's own time of the version recovery would find, which is what its wait counts from.
      departure?.submitted(head.modified + STACK_SEND_WINDOW_MS);
    },
    async undispatch() {
      const sent = submitted;
      submitted = null;
      const claim = sent?.state.claims[0];
      if (!sent || claim?.state !== "submitting") return;
      // The conditional write names the exact version this process moved: any later change leaves the claim as it is.
      await move({ claims: [{ ...claim, state: "granted" }] }, sent);
    },
    ...(authority.sealClose
      ? {
          async acknowledgeDispatch() {
            const request = serialStackRequest.getStore();
            if (!request) return;
            const operation = decodeStackWrite(request);
            try {
              await checkLive();
              const claim = head.state.claims[0];
              if (claim?.state !== "submitting")
                throw serialHold("The submitted stack operation lost its durable claim.");
              await move({
                claims: [
                  {
                    ...claim,
                    state: operation && synchronousStackWrites.has(operation.action) ? "reconciled" : "accepted",
                  },
                ],
              });
            } catch (error) {
              // AWS has the request. A window that cannot record it must never read as one that stopped it.
              const target = operation?.input.StackName;
              throw new CloudFormationOutcomeUnknown(
                operation?.action ?? "request",
                typeof target === "string" ? target : "this deploy window",
                error,
              );
            }
          },
        }
      : {}),
    async terminal(retired) {
      await checkLive();
      const claim = head.state.claims[0];
      if (!claim || head.state.pending) throw serialHold("The stack operation has no durable claim.");
      const saved = await manifest();
      const ref = retired?.marker;
      const key = ref && markerKey(ref);
      if (retired) {
        const sent = await load<{ id: string; ref: OperationRef; request: string }>(claim.request);
        const request = decodeStackWrite(Buffer.from(sent.request, "base64"));
        if (
          !authority.sealClose ||
          head.state.phase !== "active" ||
          head.state.lease?.key !== retired.key ||
          !retired.key.startsWith("wardensec:window:retire:") ||
          retired.opener !== "retire" ||
          retired.verificationFailure ||
          retired.attachmentUncertain ||
          !ref?.exact ||
          !key ||
          saved.tags[key] !== markerValue(ref) ||
          retired.ownMarkers?.get(key) !== saved.tags[key] ||
          claim.state !== "accepted" ||
          claim.arn !== hash(ref.exact.stackId) ||
          claim.target !== hash(JSON.stringify([ref.region, ref.stack])) ||
          saved.requests.at(-1) !== claim.request ||
          sent.id !== claim.id ||
          markerValue(sent.ref) !== saved.tags[key] ||
          request?.action !== "DeleteStack" ||
          request.region !== ref.region ||
          request.input.StackName !== ref.exact.stackId ||
          request.input.ClientRequestToken !== ref.token
        )
          throw serialHold("The retirement marker does not match the accepted stack deletion.");
      }
      await confirmTerminal(saved.tags, key ?? undefined);
      await move({ claims: [{ ...claim, state: "reconciled" }] });
      if (!retired || !key) return;
      // Keep the request and the reconciled claim through the untag. A lost reply leaves
      // the old manifest as the upper bound on the tags an independent recovery may find.
      const check = async () => {
        if (!exactTags(await raw.roleTags(), saved.tags))
          throw serialHold("The retirement inventory changed before releasing the completed stack marker.");
      };
      await write({ action: "untag", keys: [key] }, check, undefined, key);
      const tags = { ...saved.tags };
      delete tags[key];
      // A lagging read may still show exactly the previous inventory. Never resend
      // the untag or wait through a change of ownership.
      for (let round = 0; ; round++) {
        const visible = await raw.roleTags();
        if (exactTags(visible, tags)) break;
        if (round >= MAX_REATTACH || !exactTags(visible, saved.tags))
          throw serialHold("The completed stack marker removal could not be verified.");
        await raw.sleep(WINDOW_SETTLE_MS);
        await checkLive();
      }
      await move({ manifest: await save({ ...saved, tags }) });
      retired.ownMarkers?.delete(key);
      retired.marker = null;
    },
    async park(lease: WindowLease) {
      await detach(lease);
      const { credentials } = await checkLive();
      const currentLease = head.state.lease;
      if (!currentLease) throw serialHold("The window lease disappeared before park.");
      const parkUntil = Math.min(currentLease.until, credentials.expires);
      await move({
        phase: "parked",
        claims: [],
        lease: {
          ...currentLease,
          parkUntil,
        },
      });
      lease.parkUntil = parkUntil;
    },
    async reopen(lease: WindowLease) {
      const { lower, upper } = await checkLive();
      const from = head;
      const parked = from.state.lease;
      if (
        !parked?.parkUntil ||
        upper + MARGIN_MS >= parked.parkUntil ||
        head.state.phase !== "parked" ||
        head.state.baseUpdate ||
        head.state.pending
      )
        throw serialHold("Only the original live execution can consume this parked deploy window.");
      const saved = await manifest();
      await checkedEmpty(saved.tags);
      capacity(await raw.roleTags(), saved.tags, lower, sealed);
      const epoch = randomUUID();
      await move(
        {
          phase: "reopening",
          epoch,
          lease: { ...parked, parkUntil: null },
          manifest: await save({ ...saved, epochs: [...saved.epochs, epoch] }),
        },
        from,
      );
      const fuse = await knownFuse();
      if (fuse === undefined) throw serialHold("The deploy role's fuse is unreadable.");
      await ensureFuse(port, fuse, lease.expires + FUSE_GRACE_SECONDS, () => Math.floor(now() / 1000));
      const outcome = await attachWindowPoliciesWithVerifiedFuse(
        port,
        lease.policies ?? [],
        async () => {
          await checkLive();
          return exactTags(await raw.roleTags(), saved.tags);
        },
        { owner: lease.key, minDeadlineS: lease.expires },
      );
      if (!outcome.ok) throw serialHold(outcome.reason);
      await raw.sleep(WINDOW_SETTLE_MS);
      await control.activate(lease);
      delete lease.parkUntil;
    },
    async finish(lease: WindowLease) {
      if (authority.sealClose && head.state.claims.some((claim) => claim.state === "accepted"))
        await control.terminal();
      let saved = await detach(lease);
      const bracket = randomUUID();
      const { upper, credentials } = await checkLive();
      const deadline =
        authority.sealClose && !authority.settlesInProcess ? Number.POSITIVE_INFINITY : credentials.expires;
      // Leave room for the two inventory reads and finalization after the sealed wait.
      const renewalMargin = sealed ? 3 * MARGIN_MS : MARGIN_MS;
      if (
        upper + SERIAL_SAMPLE_GAP_MS + renewalMargin >= lease.expires * 1000 ||
        upper + SERIAL_SAMPLE_GAP_MS + MARGIN_MS >= deadline
      ) {
        const until = Math.floor(upper / 1000) + LEASE_TTL_SECONDS;
        if (upper + SERIAL_SAMPLE_GAP_MS + MARGIN_MS >= Math.min(until * 1000, deadline))
          throw serialHold("The sign-in cannot cover the final deploy-window settlement.");
        const fuse = await knownFuse();
        if (!fuse) throw serialHold("The serial deploy fuse is unreadable.");
        await extendFuseIfDue(port, fuse, until + FUSE_GRACE_SECONDS, Math.floor(upper / 1000));
        await port.tagRole({ [lease.key]: String(until) });
        lease.expires = until;
        saved = await manifest();
      }
      await checkLive(
        authority.sealClose && !authority.settlesInProcess ? MARGIN_MS : SERIAL_SAMPLE_GAP_MS + MARGIN_MS,
      );
      await checkedEmpty(saved.tags);
      if (authority.sealClose) return authority.sealClose(head);
      const first = await move({
        phase: "sample1",
        sample: { id: bracket, first: null, second: null },
      });
      raw.settling?.(raw.now() + SERIAL_SAMPLE_GAP_MS);
      await raw.sleep(SERIAL_SAMPLE_GAP_MS);
      await checkLive();
      const second = await move(
        {
          phase: "sample2",
          sample: { id: bracket, first: first.modified, second: null },
        },
        first,
      );
      if (second.modified - first.modified < SERIAL_SAMPLE_GAP_MS)
        throw serialHold("The two complete deploy role reads were too close to release the window.");
      await checkedEmpty(saved.tags);
      await move(
        {
          phase: "releasing",
          sample: { id: bracket, first: first.modified, second: second.modified },
        },
        second,
      );
      if (Object.keys(saved.tags).length > 0)
        await write({ action: "untag", keys: Object.keys(saved.tags) }, () => checkedEmpty(saved.tags));
      await checkedEmpty({});
      const final = await save({
        manifest: head.state.manifest,
        first: first.version,
        second: second.version,
        bracket,
      });
      await move({ phase: "released", lease: null, claims: [], final });
    },
    reconcile,
  };
  const { closure: _closure, recordWrite: _record, ...shared } = raw;
  const port: WindowPort = {
    ...shared,
    now,
    // The server's time as the time of day carries it on. `now` can stand still while the machine sleeps.
    wallNow,
    serialWindow: control,
    async tagRole(tags, prepare) {
      checkTagValues(tags);
      // Write the exact marker values to the manifest before signing the corresponding request.
      await reconcile();
      await checkLive();
      const before = head;
      const saved = await manifest();
      const lease = before.state.lease;
      if (!lease || Object.keys(tags).some((key) => !key.startsWith(WINDOW_TAG_PREFIX)))
        throw serialHold("The serial deployment cannot reserve the requested tags.");
      const nextTags = { ...saved.tags, ...tags };
      // Refuse capacity before committing the marker to the manifest. A refused
      // handoff must leave an exact, closable set of tags for the previous operation.
      if (Object.keys(tags).some((key) => !Object.hasOwn(saved.tags, key)))
        capacity(await raw.roleTags(), nextTags, journal.clock(await refresh(before)).lower, sealed);
      if (JSON.stringify(saved.tags) !== JSON.stringify(nextTags))
        await move({ manifest: await save({ ...saved, tags: nextTags }) }, before);
      await write({ action: "tag", tags }, prepare);
      const renewUntil = windowLeaseExpiry(tags[lease.key]);
      if (renewUntil > lease.until) {
        const { upper } = await checkLive();
        if (renewUntil > upper + LEASE_TTL_SECONDS * 1000) throw serialHold("The renewal exceeds its lease bound.");
        await move({ lease: { ...lease, until: renewUntil }, sample: null });
      }
    },
    attachPolicy: async (arn, owner, prepare) => {
      if (owner !== head.state.lease?.key)
        throw serialHold("Only the current owner can attach a serial deploy policy.");
      if (!isFusePolicy(arn) && head.state.lease?.firstAttach === null) {
        const { lower } = await checkLive();
        await move({ lease: { ...head.state.lease, firstAttach: lower } });
      }
      await write({ action: "attach", arn }, prepare);
    },
    detachPolicy: (arn) => write({ action: "detach", arn }),
    untagRole: (keys) => write({ action: "untag", keys }),
  };
  return { ...port, serialWindow: control };
}

export function recoveryDeadline(head: SerialHead) {
  const last = Math.max(head.modified + 1000, head.state.pending?.at ?? 0);
  // A shorter inventory interval cannot retire a still-valid signed request.
  const signed = head.state.pending?.lastSignedAmzDate;
  // A stack request is signed and sent within STACK_SEND_WINDOW_MS of the version that records it as submitting, or
  // never. It can arrive until that signature expires.
  const submitting = head.state.claims.some((claim) => claim.state === "submitting");
  return Math.max(
    head.state.lease?.until ?? 0,
    last + WINDOW_CLOSURE_SETTLEMENT_MS,
    signed == null ? 0 : signed + CLOSE_SIGNED_HORIZON_MS,
    submitting ? head.modified + STACK_SEND_WINDOW_MS + CLOSE_SIGNED_HORIZON_MS + MARGIN_MS : 0,
  );
}

/**
 * When recovery can act on this window. A renewal reaches the role's tag before the journal, so a writer that died
 * between the two leaves a lease that ends later than its journal says.
 */
export function windowRecoverableAt(head: SerialHead, tags: Readonly<Record<string, string>>) {
  const shown = head.state.lease ? windowLeaseExpiry(tags[head.state.lease.key]) : 0;
  return Math.max(recoveryDeadline(head), Number.isSafeInteger(shown) ? shown : 0);
}

function windowHolder(
  head: SerialHead,
  run?: Pick<SerialBinding, "run" | "plan">,
  untilMs = recoveryDeadline(head),
): WindowHolder {
  return {
    opener: head.state.lease?.key.split(":")[2] ?? null,
    plan: head.state.plan,
    own: head.state.run === run?.run && head.state.plan === run.plan,
    untilMs,
  };
}

/** Lease tags are evidence of ownership only while the versioned journal can still have an owner. */
export function serialSweepTags(head: SerialHead, lower: number, tags: Readonly<Record<string, string>>) {
  if (head.state.lease && lower < recoveryDeadline(head)) return tags;
  return Object.fromEntries(Object.entries(tags).filter(([key]) => !leaseTag.test(key)));
}

export interface SerialRecoveryAuthority {
  readonly execution: string;
  /** Verify recovery authority independently of the displaced executor and its local storage. */
  verify(head: SerialHead): Promise<void>;
  verifySigned?(head: SerialHead, request: SignedIamRequest | undefined): Promise<void>;
  /**
   * For a submitted claim, require exact terminal or definite no-send evidence from the recovery's own reads. `proven`
   * receives each claim it settled and what settled it, which must be the same on both sides of the recovery's fence.
   */
  terminal(
    head: SerialHead,
    tags: Readonly<Record<string, string>>,
    proven?: (claim: string, outcome: StackOutcome) => void,
  ): Promise<void>;
  receipt(head: SerialHead, first: SerialHead, second: SerialHead): Promise<string>;
  /** Setup alone: attach the deny-only fuse when the abandoned window died before its own first attach. */
  readonly attachFuse?: true;
  readonly sealEmpty?: (head: SerialHead, displaced: SerialHead, settledAfter: number) => Promise<SerialHead>;
}

export async function recoverSerialWindow(
  raw: WindowPort,
  journal: SerialWriterJournal,
  authority: SerialRecoveryAuthority,
  released?: SerialHead,
) {
  if (raw.roleGeneration !== "2") throw serialHold("The serial journal does not authorize recovery on a legacy role.");
  const old = released ? await journal.current(released) : await journal.read();
  const cleaningGhost = released !== undefined && old?.state.phase === "released";
  if (
    !old ||
    old.state.frozen ||
    old.state.baseUpdate ||
    (cleaningGhost
      ? old.state.owner !== authority.execution || !serialJournalIdle(old.state)
      : old.state.owner === authority.execution ||
        (!old.state.lease && !old.state.pending && old.state.phase !== "recovery"))
  )
    throw serialHold("The serial deploy window does not hold an abandoned reservation.");
  const read = async (head: SerialHead) => {
    await authority.verify(head);
    const tags = await raw.roleTags();
    const proven = new Map<string, StackOutcome>();
    await authority.terminal(head, tags, (claim, outcome) => proven.set(claim, outcome));
    if (cleaningGhost && Object.keys(tags).some((key) => key.startsWith(WINDOW_TAG_PREFIX) && !idleGhost(key)))
      throw serialHold("The released role has other retained window markers.");
    for (const [key, value] of Object.entries(tags)) {
      if (!key.startsWith(`${WINDOW_TAG_PREFIX}stack:`)) continue;
      const ref = markerRef(key, value);
      if (!ref || ref.token === null) throw serialHold("A retained recovery marker cannot be verified.");
      const status = await raw.stackStatus(ref);
      if (status !== null && inProgress(status)) throw serialHold("A marked stack still needs the deploy policies.");
    }
    return { tags, proven };
  };
  const evidence = async (head: SerialHead) => (await read(head)).tags;
  const firstTime = journal.clock(await journal.current(old));
  const deadline = recoveryDeadline(old);
  if (!cleaningGhost && firstTime.lower < deadline) throw new WindowSettling(deadline + 1000);
  const opening = await read(old);
  const firstRead = opening.tags;
  let fence = await journal.replace(old, {
    ...old.state,
    phase: "recovery",
    owner: authority.execution,
    epoch: randomUUID(),
    sample: null,
    final: null,
  });
  if (fence.state.owner !== authority.execution || fence.state.previous !== old.state.revision)
    throw serialHold("The recoverer's own fence did not read back.");
  const current = () => journal.current(fence);
  const fenced = await read(await current());
  const secondRead = fenced.tags;
  const firstMarkers = Object.fromEntries(
    Object.entries(firstRead).filter(([key]) => key.startsWith(WINDOW_TAG_PREFIX)),
  );
  const secondMarkers = Object.fromEntries(
    Object.entries(secondRead).filter(([key]) => key.startsWith(WINDOW_TAG_PREFIX)),
  );
  if (!exactTags(firstMarkers, secondMarkers))
    throw serialHold("The deploy role's markers changed between the recoverer's two reads.");
  // Two reads that settle one request differently saw it change between them: it was still on its way.
  for (const { id } of fence.state.claims) {
    const [before, after] = [opening.proven.get(id), fenced.proven.get(id)];
    if (before !== after)
      throw serialHold(
        `The two recovery reads disagree about the stack request: first ${before ?? "nothing"}, then ${after ?? "nothing"}.`,
      );
  }
  // Journaled before any detach or untag removes the evidence: only a claim both reads settled the same way, or one
  // never dispatched, is reconciled.
  const reconciled = fence.state.claims.map((claim) =>
    claim.state === "granted" || fenced.proven.has(claim.id) ? { ...claim, state: "reconciled" as const } : claim,
  );
  if (reconciled.some((claim, i) => claim.state !== fence.state.claims[i]?.state)) {
    const checked = await current();
    fence = await journal.replace(checked, { ...checked.state, claims: reconciled });
  }

  // Each recovery write renews the recovery fence and publishes its own signed time before transport.
  // The displaced reservation is retained in the predecessor; it cannot authorize a send from this fence.
  const clean = async (action: "attach" | "detach" | "untag", target: string, send: () => Promise<void>) => {
    await authority.verify(await current());
    // The authority's reads can outlast the clock observation: date the reservation by a read taken after them.
    const checked = await current();
    const id = randomUUID();
    const pending = {
      id,
      action,
      payload: hash(target),
      at: journal.clock(checked).lower,
      state: "reserved" as const,
      attempts: 0,
      lastSignedAmzDate: null,
    };
    fence = await journal.replace(checked, { ...checked.state, pending });
    let signed = false;
    const check = async () => {
      const fresh = await current();
      const tags = await evidence(fresh);
      const relevant = Object.fromEntries(Object.entries(tags).filter(([key]) => key.startsWith(WINDOW_TAG_PREFIX)));
      if (!exactTags(relevant, secondMarkers))
        throw serialHold("The recovery marker inventory changed before transport.");
      await current();
    };
    try {
      await iamReservation.run(
        Object.assign(check, {
          async signed(date: unknown, request?: SignedIamRequest) {
            const fresh = await current();
            fence = await journal.replace(fresh, {
              ...fresh.state,
              pending: {
                ...pending,
                state: "submitting",
                attempts: 1,
                lastSignedAmzDate: Math.max(fresh.state.pending?.lastSignedAmzDate ?? 0, signedEpoch(date)),
              },
            });
            await check();
            await authority.verifySigned?.(await current(), request);
            signed = true;
          },
        }),
        send,
      );
      if (!signed) throw serialHold("The recovery transport did not record its signed request.");
    } catch (error) {
      const fresh = await current();
      const actual = fresh.state.pending;
      if (actual?.id === id) {
        const unsent = actual.lastSignedAmzDate === null || (signed && definiteIamRefusal(error));
        fence = await journal.replace(fresh, {
          ...fresh.state,
          pending: unsent ? null : { ...actual, state: "unknown" },
        });
      }
      throw error;
    }
    fence = await journal.replace(await current(), { ...fence.state, pending: null });
  };

  const scope = hostingPolicyArns(
    raw.policyArns,
    secondRead,
    await deploymentWindowHosting(raw),
    windowDeployRoleName(raw),
  );
  const attached = await raw.attachedPolicies();
  const grants = await nonFuseAttachments(raw, attached, secondRead);
  if ((await raw.inlinePolicies()).length || grants.some((arn) => !scope.includes(arn)))
    throw serialHold("Unrecognized grants hold the recovery fence.");
  for (const arn of grants) await clean("detach", arn, () => detachFromRole(raw, arn));
  // Every close proves the fuse is attached, and the install's first window can die before attaching it. The fuse only
  // denies, so attaching it grants nothing.
  const fuse = scope.find(isFusePolicy);
  if (authority.attachFuse && fuse && !attached.some(isFusePolicy))
    await clean("attach", fuse, () => raw.attachPolicy(fuse));
  const markers = Object.keys(secondMarkers);
  if (markers.length > 0) await clean("untag", JSON.stringify(secondMarkers), () => raw.untagRole(markers));
  const empty = async () => {
    const tags = await evidence(await current());
    if (
      Object.keys(tags).some((key) => key.startsWith(WINDOW_TAG_PREFIX)) ||
      (await nonFuseAttachments(raw, await raw.attachedPolicies(), tags)).length ||
      (await raw.inlinePolicies()).length
    )
      throw serialHold("The complete recovery inventory did not read empty.");
    await current();
  };
  await empty();
  // With nothing to detach or untag, clean never replaced the displaced reservation.
  // Only that exact write has settled. Keep its evidence in the predecessor for the seal.
  if (fence.state.pending !== null) {
    const checked = await current();
    if (
      canon(checked.state.pending) !== canon(old.state.pending) ||
      journal.clock(checked).lower < deadline ||
      checked.state.claims.some((claim) => claim.state !== "reconciled")
    )
      throw serialHold("The displaced deployment write could not be reconciled.");
    fence = await journal.replace(checked, { ...checked.state, pending: null });
  }
  if (authority.sealEmpty) return authority.sealEmpty(await current(), old, deadline);
  const bracket = randomUUID();
  fence = await journal.replace(fence, {
    ...fence.state,
    pending: null,
    sample: { id: bracket, first: null, second: null },
  });
  const first = fence;
  raw.settling?.(raw.now() + SERIAL_SAMPLE_GAP_MS);
  await raw.sleep(SERIAL_SAMPLE_GAP_MS);
  fence = await journal.replace(await current(), {
    ...fence.state,
    sample: { id: bracket, first: first.modified, second: null },
  });
  const second = fence;
  if (second.modified - first.modified < SERIAL_SAMPLE_GAP_MS)
    throw serialHold("The recovery reads did not span settlement.");
  await empty();
  const final = await authority.receipt(fence, first, second);
  return journal.replace(await current(), {
    ...fence.state,
    phase: "released",
    lease: null,
    pending: null,
    claims: [],
    final,
    sample: { id: bracket, first: first.modified, second: second.modified },
  });
}

/** A compatible sweep may reduce privilege and page. It cannot attest release or clear ownership. */
export async function sweepSerialWindow(
  raw: WindowPort,
  journal: SerialWriterJournal,
  notify: (arns: readonly string[]) => Promise<void>,
  verify?: (head: SerialHead) => Promise<void>,
  verifySigned?: (head: SerialHead, request: SignedIamRequest | undefined) => Promise<void>,
) {
  if (raw.roleGeneration !== "2") throw serialHold("The serial sweep requires the distinct v2 deploy role.");
  const head = await journal.read();
  if (!head) throw serialHold("The serial sweep cannot verify the deploy role's journal.");
  const tags = async () => {
    const listed = await raw.roleTags();
    const fresh = await journal.current(head);
    await verify?.(fresh);
    return serialSweepTags(fresh, journal.clock(verify ? await journal.current(fresh) : fresh).lower, listed);
  };
  const first = await tags();
  const scope = hostingPolicyArns(raw.policyArns, first, await deploymentWindowHosting(raw), windowDeployRoleName(raw));
  const attached = await nonFuseAttachments(raw, await raw.attachedPolicies(), first);
  const grants = attached.filter((arn) => allWindowPolicies(raw.policyArns).includes(arn) && scope.includes(arn));
  const held = async () => {
    const latest = await tags();
    if (Object.keys(latest).some((key) => leaseTag.test(key))) return true;
    const refPrefix = `${WINDOW_TAG_PREFIX}stack:`;
    for (const [key, value] of Object.entries(latest)) {
      if (!key.startsWith(refPrefix)) continue;
      const ref = markerRef(key, value);
      if (!ref) return true;
      const status = await raw.stackStatus(ref);
      if (status !== null && inProgress(status)) return true;
    }
    return false;
  };
  if (await held()) return false;
  for (const arn of grants) {
    // Leave evidence of the attempted cleanup even if the reply is lost or the sweeper dies.
    await notify([arn]);
    const check = async () => {
      if (await held()) throw serialHold("A lease or marked operation now holds the deploy grant.");
      await journal.current(head);
    };
    await check();
    const attempt = verifySigned
      ? Object.assign(check, {
          async signed(_date: unknown, request?: SignedIamRequest) {
            await check();
            await verifySigned(head, request);
          },
        })
      : check;
    await iamReservation.run(attempt, () => detachFromRole(raw, arn));
  }
  return grants.length > 0;
}
