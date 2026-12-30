import { createHash, randomUUID } from "node:crypto";
import { parseCanonical } from "../authority/kernel/canon.js";
import {
  deploymentWindowHosting,
  FUSE_GRACE_SECONDS,
  hostingPolicyArns,
  inProgress,
  isFusePolicy,
  type MarkedStack,
  markerRef,
  nonFuseAttachments,
  readFuse,
  WINDOW_TAG_PREFIX,
  WindowJournalHold,
  type WindowPort,
  WindowSettling,
  windowDeployRoleName,
} from "./deploy-window.js";
import {
  type SerialWindowAuthority,
  type SerialWriterJournal,
  serialJournalWindowPort,
} from "./journal-window-port.js";
import { type Closing, finalizingClaims, sample1Inspector, sealSample1 } from "./window-close.js";
import {
  decodeInitialVersion,
  encodeInitialVersion,
  WINDOW_CLOSE_GAP_MS,
  windowCloseBytes,
} from "./window-close-wire.js";
import type { CloseHead, SerialBaseUpdate, SerialBinding, SerialHead } from "./window-journal.js";
import { serialJournalIdle } from "./window-journal.js";

/** Only an idle version-2 installation can enter the version-3 format, preserving its initial S3 VersionId. */
export async function enterCloseProtocol(
  port: Pick<Closing, "journal" | "blobs">,
  prior: SerialHead,
  initial: string,
  verify: (head: SerialHead) => Promise<void>,
) {
  if (
    prior.state.phase !== "admitted" ||
    !serialJournalIdle(prior.state) ||
    prior.state.baseUpdate ||
    prior.state.initialVersion !== initial
  )
    throw new WindowJournalHold("The installation has no verified idle admission for the protocol-3 writer.");
  await verify(prior);
  const { baseUpdate: _baseUpdate, ...state } = prior.state;
  return port.journal.replace(prior, {
    ...state,
    phase: "admitted",
    sample: null,
    initialVersion: encodeInitialVersion(initial),
  });
}

type ActiveJournal = SerialWriterJournal;
const REPAIR_TOKEN = "wd-repair-deploy-fuse";
const REPAIR_ARN = /^arn:aws:iam::\d{12}:policy\/Wardensec-Deploy(?:-Ecs)?-Fuse$/;

/** Reuse the serial write checks for the common phases. Sampled heads receive no active-writer operations. */
export function closeActiveJournal(
  port: Pick<Closing, "journal" | "blobs">,
  recover = false,
  baseArn?: string,
): ActiveJournal {
  // The exact version-3 head behind the last view handed out: its successor is written from it.
  let shown: CloseHead | undefined;
  async function view(head: CloseHead): Promise<SerialHead> {
    shown = head;
    const { state } = head;
    if (state.phase === "released" && state.final) await port.blobs.get(state.final);
    const lock = state.baseUpdate;
    let baseUpdate: SerialBaseUpdate | undefined;
    if (lock) {
      const stackId = (await port.blobs.get(lock.stackHash)).toString("utf8");
      const change = (await port.blobs.get(lock.changeSetHash)).toString("utf8");
      if (lock.token === REPAIR_TOKEN) {
        const proof = parseCanonical(change);
        if (
          !proof.ok ||
          !Array.isArray(proof.value) ||
          proof.value.length !== 4 ||
          proof.value[0] !== REPAIR_TOKEN ||
          proof.value[1] !== state.role ||
          proof.value[2] !== stackId ||
          (baseArn !== undefined && stackId !== baseArn) ||
          typeof proof.value[3] !== "string" ||
          !REPAIR_ARN.test(proof.value[3])
        )
          throw new WindowJournalHold("The reserved repair does not bind the exact deploy fuse and base.");
        baseUpdate = { id: lock.id, repairArn: proof.value[3] };
      } else baseUpdate = { id: lock.id, token: lock.token, stackId, changeSetId: change };
    }
    // The proof reads can outlive the clock observation. Recheck the same version after them.
    return {
      ...(lock || (state.phase === "released" && state.final) ? await port.journal.current(head) : head),
      state: {
        ...state,
        protocol: 2,
        initialVersion: decodeInitialVersion(state.initialVersion),
        phase: state.phase === "finalizing" ? "releasing" : state.phase,
        sample: state.sample && { id: state.sample.id, first: state.sample.first, second: state.sample.second },
        ...(baseUpdate ? { baseUpdate } : { baseUpdate: undefined }),
      },
    };
  }
  return {
    async read() {
      const result = await port.journal.read();
      return result && view(result);
    },
    async current(head) {
      return view(await port.journal.current(head));
    },
    clock: port.journal.clock,
    async replace(old, data) {
      if (!old) throw new WindowJournalHold("Protocol 3 requires an initial admission.");
      // The conditional write names the exact version it replaces, so another writer's change refuses it there.
      const current =
        shown?.version === old.version && shown.etag === old.etag && shown.state.revision === old.state.revision
          ? shown
          : await port.journal.current(old);
      if (
        ((!recover || (current.state.sample !== null && "kind" in current.state.sample)) &&
          ["sample1", "finalizing", "recovery"].includes(current.state.phase)) ||
        data.phase === "sample1" ||
        data.phase === "sample2" ||
        data.phase === "releasing" ||
        (!recover && data.phase === "recovery")
      )
        throw new WindowJournalHold("Only a close or recovery handle may advance a sealed deploy window.");
      const { baseUpdate, sample: _sample, ...common } = data;
      const hold =
        baseUpdate &&
        (await (async () => {
          if ("repairArn" in baseUpdate) {
            if (!baseArn || !REPAIR_ARN.test(baseUpdate.repairArn))
              throw new WindowJournalHold(
                "The protocol-3 fuse repair requires its verified base stack and exact policy ARN.",
              );
            const [stackHash, changeSetHash] = await Promise.all([
              port.blobs.save(Buffer.from(baseArn)),
              port.blobs.save(windowCloseBytes([REPAIR_TOKEN, current.state.role, baseArn, baseUpdate.repairArn])),
            ]);
            return { id: baseUpdate.id, stackHash, changeSetHash, token: REPAIR_TOKEN };
          }
          if (Buffer.byteLength(baseUpdate.stackId) > 2048 || Buffer.byteLength(baseUpdate.changeSetId) > 2048)
            throw new WindowJournalHold("The base update ARN exceeds the deploy journal's size bound.");
          const [stackHash, changeSetHash] = await Promise.all([
            port.blobs.save(Buffer.from(baseUpdate.stackId)),
            port.blobs.save(Buffer.from(baseUpdate.changeSetId)),
          ]);
          return { id: baseUpdate.id, stackHash, changeSetHash, token: baseUpdate.token };
        })());
      return view(
        await port.journal.replace(current, {
          ...common,
          phase: data.phase,
          initialVersion: current.state.initialVersion,
          sample: data.phase === "released" ? current.state.sample : null,
          ...(hold ? { baseUpdate: hold } : {}),
        }),
      );
    },
  };
}

export function closeWindowInventory(raw: WindowPort, readRole: () => Promise<{ roleArn: string; roleId: string }>) {
  return async (taggedDeadline?: number) => {
    const [role, tags, managed, inlinePolicies] = await Promise.all([
      readRole(),
      raw.roleTags(),
      raw.attachedPolicies(),
      raw.inlinePolicies(),
    ]);
    const hosting = await deploymentWindowHosting(raw);
    const expected = hostingPolicyArns(raw.policyArns, tags, hosting, windowDeployRoleName(raw)).find(isFusePolicy);
    const nonFuseGrants = await nonFuseAttachments(raw, managed, tags, hosting ?? undefined);
    if (!expected || managed.filter((arn) => arn === expected).length !== 1)
      throw new WindowJournalHold("The exact deploy fuse did not read back as attached.");
    const fuse = await readFuse(raw, expected);
    if (
      !("deadlineS" in fuse) ||
      !fuse.versionId ||
      (taggedDeadline !== undefined &&
        (fuse.deadlineS * 1000 < taggedDeadline || fuse.deadlineS * 1000 > taggedDeadline + FUSE_GRACE_SECONDS * 1000))
    )
      throw new WindowJournalHold("The deploy fuse did not read back with its verified document and lease deadline.");
    const after = await readRole();
    if (after.roleArn !== role.roleArn || after.roleId !== role.roleId)
      throw new WindowJournalHold("The physical deploy role changed while reading its inventory.");
    return { ...role, tags, nonFuseGrants, inlinePolicies, fuse: `${expected}:${fuse.versionId}:${fuse.deadlineS}` };
  };
}

const CLOSE_SETTLE_ROUNDS = 3;
const CLOSE_CLOCK_MARGIN_MS = 2000;
type ClockJournal = Pick<Closing["journal"], "read" | "clock">;

async function journalLower(journal: ClockJournal) {
  const head = await journal.read();
  if (!head) throw new WindowJournalHold("The deploy window journal is unreadable during its settle.");
  return journal.clock(head).lower;
}

/**
 * R14'': wait until a fresh journal read proves the gap by requireGap's own measure. S3 front ends date in whole
 * seconds and apart, so the sealed read alone can leave no margin; the wait only ever grows.
 */
export async function awaitCloseGap(
  journal: ClockJournal,
  first: number,
  sleep: (ms: number) => Promise<void>,
  announce: (until: number) => void,
) {
  const until = first + WINDOW_CLOSE_GAP_MS + 1000;
  for (let round = 0; round < CLOSE_SETTLE_ROUNDS; round++) {
    const lower = await journalLower(journal);
    if (Math.floor(lower) - Math.ceil(first) >= WINDOW_CLOSE_GAP_MS) return;
    if (round === 0) announce(until);
    await sleep(Math.max(0, until - lower) + CLOSE_CLOCK_MARGIN_MS);
  }
}

/** Retry only a settle refusal: every close raises it before its first write. Holds and conflicts stop the close. */
export async function retrySettling<T>(
  journal: ClockJournal,
  sleep: (ms: number) => Promise<void>,
  attempt: () => Promise<T>,
): Promise<T> {
  for (let round = 1; ; round++) {
    try {
      return await attempt();
    } catch (error) {
      if (!(error instanceof WindowSettling) || round >= CLOSE_SETTLE_ROUNDS) throw error;
      await sleep(Math.max(0, error.retryAt - (await journalLower(journal))) + CLOSE_CLOCK_MARGIN_MS);
    }
  }
}

export async function completeSealedClose(port: Closing, raw: WindowPort, expected: CloseHead, execution: string) {
  const inspected = await sample1Inspector(port, execution).inspectSample1ForClaim(expected);
  const handle = await finalizingClaims({ ...port, untag: (keys) => raw.untagRole(keys) }).claimFinalizing(
    inspected,
    execution,
    randomUUID(),
  );
  return handle.complete();
}

const scopeOf = (ref: { region?: unknown; stack?: unknown; exact?: { stackId?: unknown; owner?: unknown } }) =>
  JSON.stringify([ref.region, ref.stack, ref.exact?.stackId, ref.exact?.owner]);

/** Saved requests, in dispatch order, are the authority for predecessors on one physical stack. */
export async function retainedStackWrites(port: Pick<Closing, "blobs">, requests: readonly string[]) {
  // Stacks this window actually dispatched a stack write for, from its own saved claim requests: a
  // marker with no dispatched write never started, so there is no terminal token to verify for it.
  const dispatched = new Set<string>();
  const executions = new Map<string, string[]>();
  const lastScope = new Map<string, string>();
  let latest: { id: unknown; request: string; scope: string; synchronous: boolean; stackId: unknown } | undefined;
  const markerKeyOf = (ref: { region?: unknown; stack?: unknown; token?: unknown; exact?: { stackId?: unknown } }) =>
    [ref.region, ref.stack, ref.exact?.stackId ?? "", ref.token]
      .map((part) => (typeof part === "string" ? part : ""))
      .join("\n");
  for (const key of requests) {
    const parsed = parseCanonical(Buffer.from(await port.blobs.get(key)).toString("utf8"));
    if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null)
      throw new WindowJournalHold("A saved deploy window claim request could not be read before closing.");
    const saved = parsed.value as {
      id?: unknown;
      ref?: { region?: unknown; stack?: unknown; token?: unknown; exact?: { stackId?: unknown; owner?: unknown } };
      request?: unknown;
    };
    if (typeof saved.request !== "string" || typeof saved.ref?.stack !== "string")
      throw new WindowJournalHold("A saved deploy window claim request could not be read before closing.");
    // The full reference must be present before this claim can be classified as dispatched or not:
    // an incomplete record is refused, never silently treated as a claim that never started.
    if (
      typeof saved.ref.region !== "string" ||
      saved.ref.region === "" ||
      saved.ref.stack === "" ||
      typeof saved.ref.token !== "string" ||
      saved.ref.token === "" ||
      (saved.ref.exact !== undefined &&
        (typeof saved.ref.exact?.stackId !== "string" || saved.ref.exact.stackId === ""))
    )
      throw new WindowJournalHold("A saved deploy window claim request could not be read before closing.");
    const inner = parseCanonical(Buffer.from(saved.request, "base64").toString("utf8"));
    if (!inner.ok || typeof inner.value !== "object" || inner.value === null)
      throw new WindowJournalHold("A saved deploy window claim request could not be read before closing.");
    const action = (inner.value as { action?: unknown }).action;
    if (typeof action !== "string" || action === "")
      throw new WindowJournalHold("A saved deploy window claim request could not be read before closing.");
    // A request sent by stack ARN must bind to the claim's exact ARN: without it the claim cannot be
    // matched to its marker, so it is refused rather than classified as a claim that never started.
    const sentStack = (inner.value as { input?: { StackName?: unknown } }).input?.StackName;
    if (typeof sentStack === "string" && sentStack.startsWith("arn:") && saved.ref.exact?.stackId !== sentStack)
      throw new WindowJournalHold("A saved deploy window claim request could not be read before closing.");
    const execution = inner.value as {
      region?: unknown;
      input?: { ClientRequestToken?: unknown; ClientToken?: unknown };
    };
    const target = JSON.stringify([saved.ref.region, saved.ref.stack]);
    if (
      action === "ExecuteChangeSet" &&
      saved.ref.exact &&
      sentStack === saved.ref.exact.stackId &&
      execution.region === saved.ref.region &&
      execution.input?.ClientRequestToken === saved.ref.token
    ) {
      const scope = scopeOf(saved.ref);
      lastScope.set(target, scope);
      latest = { id: saved.id, request: key, scope, synchronous: false, stackId: saved.ref.exact.stackId };
      const tokens = executions.get(scope) ?? [];
      if (tokens[0] !== saved.ref.token) tokens.unshift(saved.ref.token);
      executions.set(scope, tokens);
    } else if (key === requests.at(-1) && (action === "CreateChangeSet" || action === "DeleteChangeSet")) {
      // These sends reserve the target, but never start a stack operation. Bind
      // the final reservation independently of the newest execution on that target.
      const scope = lastScope.get(target);
      const named = saved.ref.exact === undefined;
      const token =
        action === "CreateChangeSet"
          ? execution.input?.ClientToken
          : createHash("sha256").update(Buffer.from(saved.request, "base64")).digest("hex");
      if (
        scope &&
        execution.region === saved.ref.region &&
        token === saved.ref.token &&
        (named
          ? sentStack === saved.ref.stack
          : sentStack === saved.ref.exact?.stackId && saved.ref.exact?.owner === "")
      )
        latest = { id: saved.id, request: key, scope, synchronous: true, stackId: saved.ref.exact?.stackId };
    }
    if (
      action === "ExecuteChangeSet" ||
      action === "UpdateStack" ||
      action === "DeleteStack" ||
      action === "ContinueUpdateRollback"
    )
      dispatched.add(markerKeyOf(saved.ref));
  }
  return {
    dispatched: (ref: MarkedStack) => dispatched.has(markerKeyOf(ref)),
    executions: (ref: MarkedStack) => executions.get(scopeOf(ref)) ?? [],
    newest: (ref: MarkedStack, claim: { id: string; request: string; arn: string | null; state: string }) =>
      latest?.request === claim.request &&
      (!latest.synchronous || claim.state === "submitting") &&
      (latest.stackId === undefined
        ? claim.arn === null
        : claim.arn !== null && latest.stackId === ref.exact?.stackId) &&
      latest.id === claim.id &&
      latest.scope === scopeOf(ref) &&
      requests.at(-1) === claim.request &&
      executions.get(latest.scope)?.[0] === ref.token,
  };
}

/** The terminal evidence for a sealed close: every retained stack marker verified against its dispatched claim. */
export async function closeTerminalBytes(
  port: Pick<Closing, "blobs">,
  raw: WindowPort,
  retained: {
    readonly epochs: readonly string[];
    readonly requests: readonly string[];
    readonly pairs: readonly (readonly [string, string])[];
  },
  /** Recovery alone: whether the request a marker was written for is proved never to have started an operation. */
  neverStarted?: (ref: MarkedStack) => Promise<boolean>,
): Promise<Buffer> {
  const terminal: [string, string, string | null][] = [];
  const writes = await retainedStackWrites(port, retained.requests);
  for (const [key, value] of retained.pairs) {
    if (!key.startsWith(`${WINDOW_TAG_PREFIX}stack:`)) continue;
    const ref = markerRef(key, value);
    if (!ref?.token) throw new WindowJournalHold("The deploy window lost an exact stack marker before closing.");
    const status = await raw.stackStatus(ref);
    if (status !== null && inProgress(status))
      throw new WindowJournalHold("A marked stack still needs the deploy role.");
    if ((await raw.stackOperation(ref)) !== ref.token && writes.dispatched(ref) && !(await neverStarted?.(ref))) {
      const tokens = writes.executions(ref);
      const chain = tokens.slice(0, tokens.indexOf(ref.token) + 1);
      // Never accept a stale token merely because it exists in history. Every successor
      // must be a retained, dispatched execution on this exact ARN and install.
      if (
        !ref.exact ||
        chain.length < 2 ||
        new Set(chain).size !== chain.length ||
        !chain.every((token) =>
          retained.pairs.some(([k, v]) => {
            const marker = markerRef(k, v);
            return marker?.token === token && scopeOf(marker) === scopeOf(ref);
          }),
        ) ||
        !(await raw.stackHistory?.({ ...ref, token: ref.token }, chain))
      )
        throw new WindowJournalHold("A retained stack marker no longer verifies its terminal operation token.");
    }
    terminal.push([key, value, status]);
  }
  for (const request of retained.requests) await port.blobs.get(request);
  return windowCloseBytes([retained.epochs, retained.requests, terminal]);
}

export async function closeWindowWriter(
  port: Closing,
  raw: WindowPort,
  deps: {
    readonly execution: string;
    readonly verifySession?: SerialWindowAuthority["verifySession"];
    readonly verify: (binding: SerialBinding, seen?: SerialHead) => ReturnType<Closing["approval"]>;
    readonly nextRun?: Pick<SerialBinding, "run" | "plan">;
    readonly recoverExpired?: (head: SerialHead) => Promise<SerialHead>;
    readonly afterSeal?: (head: CloseHead) => Promise<void>;
  },
) {
  const journal = closeActiveJournal(port);
  const head = await journal.read();
  if (!head) throw new WindowJournalHold("The verified protocol-3 deploy journal is absent.");
  return serialJournalWindowPort(raw, journal, {
    head,
    execution: deps.execution,
    verify: deps.verify,
    ...(deps.verifySession ? { verifySession: deps.verifySession } : {}),
    ...(deps.nextRun ? { nextRun: deps.nextRun } : {}),
    ...(deps.recoverExpired ? { recoverExpired: deps.recoverExpired } : {}),
    ...(deps.afterSeal ? { settlesInProcess: true } : {}),
    blobs: {
      get: (key) => port.blobs.get(key),
      async put(key, bytes) {
        if ((await port.blobs.save(bytes)) !== key)
          throw new WindowJournalHold("The deploy window request address changed.");
      },
    },
    async sealClose(expected) {
      const original = await port.journal.current(expected);
      const sealed = await sealSample1(port, original, deps.execution, async (retained) =>
        closeTerminalBytes(port, raw, retained),
      );
      if (deps.afterSeal) return deps.afterSeal(sealed);
      const sample = sealed.state.sample;
      if (!sample) throw new WindowJournalHold("The sealed deploy window's first observation is missing.");
      throw new WindowSettling(sample.first + WINDOW_CLOSE_GAP_MS + 1000);
    },
  });
}
