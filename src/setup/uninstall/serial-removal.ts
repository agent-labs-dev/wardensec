import { join } from "node:path";
import { z } from "zod";
import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../../install/contract.js";
import {
  inProgress,
  type MarkedStack,
  markerKey,
  markerRef,
  markerValue,
  type OperationRef,
  readWindowHold,
  SERIAL_DEPLOY_ROLE_NAME,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WindowDiagnostic,
  WindowJournalHold,
  type WindowPort,
  WindowSettling,
} from "../../install/deploy-window.js";
import { announceWindowSettling, callerWindowPort } from "../../install/deploy-window-caller.js";
import { recoveryDeadline } from "../../install/journal-window-port.js";
import { stackPhase } from "../../install/removal-stack-binding.js";
import {
  type RemovalScope,
  type RemovalTargets,
  removalArn,
  removalRegion,
  removalToken,
} from "../../install/removal-target.js";
import type { retainedOps } from "../../install/retained.js";
import { serialDigest, serialPhysicalRole, serialRoleArn, serialRunId } from "../../install/serial-window-authority.js";
import { readRemovalStack, removalResources, stackEventAttributed } from "../../install/stack-removal.js";
import { type Closing, readRetainedManifest } from "../../install/window-close.js";
import { closeManifest, readWindowCloseEvidence, windowCloseDigest } from "../../install/window-close-wire.js";
import { awaitCloseGap, retainedStackWrites, retrySettling } from "../../install/window-close-writer.js";
import { serialStackRequestBytes } from "../../install/window-context.js";
import {
  type CloseHead,
  type SerialHead,
  serialJournalIdle,
  WINDOW_JOURNAL_KEY,
} from "../../install/window-journal.js";
import {
  callerCloseWindowJournal,
  callerWindowJournal,
  readSerialWindowEstate,
} from "../../install/window-journal-caller.js";
import { redactString } from "../../redact/log-text.js";
import { canonicalJson } from "../../release/canon.js";
import { shortCommand } from "../../release/command.js";
import { canResumeSealedClose, type Described, setupHistoryReader, setupSerialWindow } from "../a02.js";
import { recoverInstallerWindow } from "../recover-window.js";
import { outputs, type StoppedDeps } from "./kept.js";
import { stoppedApproval, versionProof } from "./local-approval.js";
import { preflightReleaseExit } from "./release-exit.js";
import {
  emptySerialFoundation,
  freezeRemovalWindow,
  freezeUnboundAdmission,
  releaseStoreGone,
  serialBase,
} from "./window-freeze.js";

export function stoppedRemovalScope(
  d: Pick<StoppedDeps, "account" | "partition" | "region">,
  found: ReadonlyMap<string, Described>,
  installId: string | undefined,
): RemovalScope | null {
  return installId === undefined
    ? null
    : {
        install: installId,
        account: d.account,
        region: d.region,
        partition: d.partition ?? "aws",
        ...(outputs(found.get(RELEASE_FOUNDATION_STACK) ?? null).DeployWindowProtocol === "3" ||
        (serialBase(found) &&
          outputs(found.get(STACK_NAMES.base) ?? null).DeployRoleArn ===
            `arn:${d.partition ?? "aws"}:iam::${d.account}:role/Wardensec-DeployV2`)
          ? { deployRoleSuffix: "V2" }
          : {}),
      };
}

/** The signed removal a window belongs to: its record's body hash, as the install service writes it, and its end. */
export interface SignedRetirement {
  readonly ref: string;
  readonly until: number;
}

/** Read when a window opens: the signature can arrive after the ports are built. */
export function signedRetirement(
  record: { readonly body_sha256: string; readonly until_ms: number | null } | undefined,
): SignedRetirement {
  if (record?.until_ms == null)
    throw new WindowJournalHold("The signed removal this deploy window belongs to could not be verified.");
  return { ref: record.body_sha256, until: record.until_ms };
}

export function serialAdminRemovalWindow(
  raw: WindowPort,
  aws: AwsCaller,
  scope: RemovalScope,
  session: {
    readonly serialSessionIssued?: number;
    readonly mfa?: { readonly startedMs: number };
    readonly credentials?: { readonly sessionToken?: string };
    readonly sessionEnds?: Date | null;
  },
  run: () => string,
  beforeWrite: () => void,
  /** The signed removal the install service's own window names. Null only for a step no signed removal covers. */
  retirement: (() => SignedRetirement) | null,
) {
  const scoped = callerWindowPort({
    aws,
    account: scope.account,
    partition: scope.partition,
    roleGeneration: "2",
    now: raw.now,
    sleep: raw.sleep,
    random: raw.random,
    ...(raw.settling ? { settling: raw.settling } : {}),
  });
  return {
    ...scoped,
    async recoverExpired(port: WindowPort) {
      const estate = await readSerialWindowEstate(aws, scope);
      const head = await estate?.journal.read();
      if (!estate?.close || !head) return;
      await estate.verify(head);
      const { state } = head;
      if (serialJournalIdle(state) || state.frozen || state.baseUpdate || state.pending) return;
      const { journal } = estate.close;
      if (journal.clock(await journal.current(head)).lower < recoveryDeadline(head)) return;
      const approval = run();
      const verify = async (seen: SerialHead) => {
        beforeWrite();
        if (run() !== approval) throw new WindowJournalHold("The signed removal scope changed.");
        await estate.verify(seen);
      };
      await recoverInstallerWindow(
        { ...port, stackHistory: setupHistoryReader(aws, scope.install) },
        {
          ...callerWindowJournal(aws, scope.account, scope.install, scope.region),
          serialEstate: () => Promise.resolve({ ...estate, verify }),
          deletedStackHistory: setupHistoryReader(aws, scope.install, true),
          expectedSerial: head,
        },
        "the signed removal",
        () => undefined,
      );
    },
    async openingPort() {
      const issued = session.serialSessionIssued ?? session.mfa?.startedMs;
      const expires = session.sessionEnds?.getTime();
      if (
        !session.credentials?.sessionToken ||
        expires === undefined ||
        !Number.isSafeInteger(expires) ||
        (issued !== undefined && (!Number.isSafeInteger(issued) || issued >= expires))
      )
        throw new Error("The fresh deploy role requires the administrator's verified expiry-bearing removal session.");
      const approval = run();
      const signed = retirement?.();
      const plan = signed?.ref ?? serialDigest(["uninstall", approval, scope.install]);
      const selected = await setupSerialWindow(aws, scope, scoped, {
        run: serialRunId(plan),
        plan,
        identity: signed?.ref ?? approval,
        verify() {
          beforeWrite();
          if (run() !== approval || retirement?.().ref !== signed?.ref)
            throw new Error("The signed removal scope changed.");
          return Promise.resolve({
            ...(issued === undefined ? {} : { issued }),
            expires: Math.min(expires, signed?.until ?? expires),
            approvalExpires: signed?.until ?? expires,
          });
        },
      });
      if (!selected.openingPort) throw new Error("The verified serial removal port could not be opened.");
      return selected.openingPort();
    },
  };
}

const ADMIN_LEASE = /^wardensec:window:admin:[0-9a-f]{16}$/;
const RETIRE_LEASE = /^wardensec:window:retire:[0-9a-f]{16}$/;
type SignedRemoval = {
  readonly targets: RemovalTargets;
  readonly tokenRef: string;
  readonly from: number;
  readonly until: number;
  readonly roleId: string;
  readonly submitted: (name: string, id: string, token: string) => boolean | Promise<boolean>;
};

type CloseStore = Pick<Closing, "blobs">;

/** A sealed sample replaces the claim list with the original writer's immutable marker inventory.
 * Recovery may already have removed the live tags, so identify the displaced writer from that inventory. */
async function removalWriter(close: CloseStore, head: SerialHead, scope: RemovalScope) {
  const { state } = head;
  const invalid = new WindowJournalHold("The signed removal window's deployment inventory could not be verified.");
  if (!state.manifest) throw invalid;
  const data = parseCanonical((await close.blobs.get(state.manifest)).toString("utf8"));
  if (!data.ok) throw invalid;
  let tags: Record<string, string>;
  let sealedWrites: Awaited<ReturnType<typeof retainedStackWrites>> | undefined;
  if (Array.isArray(data.value)) {
    const [, source, , pairs] = readWindowCloseEvidence(closeManifest, data.value);
    if (
      source[0] !== state.run ||
      source[1] !== scope.install ||
      source[2] !== state.plan ||
      source[3] !== scope.partition ||
      source[4] !== scope.account ||
      source[5] !== scope.region ||
      source[6] !== state.plan ||
      source[7] !== serialRoleArn(scope.account, scope.partition) ||
      serialPhysicalRole(source[7], source[8]) !== state.role
    )
      throw invalid;
    tags = Object.fromEntries(pairs);
    // A budget pause can seal an empty role with a marker prepared before DeleteStack.
    // The submission record alone is only intent. The seal binds the original request list.
    if (
      state.phase === "sample1" &&
      RETIRE_LEASE.test(state.lease?.key ?? "") &&
      pairs.some(([key]) => key.startsWith("wardensec:window:stack:"))
    ) {
      const terminal = parseCanonical((await close.blobs.get(source[14])).toString("utf8"));
      if (
        !terminal.ok ||
        !Array.isArray(terminal.value) ||
        terminal.value.length !== 3 ||
        terminal.value[0] !== "terminal-epochs-v3" ||
        typeof terminal.value[1] !== "string"
      )
        throw invalid;
      const original = await readRetainedManifest(close.blobs, terminal.value[1], source[10]);
      if (JSON.stringify(original.pairs) !== JSON.stringify(pairs)) throw invalid;
      sealedWrites = await retainedStackWrites(close, original.requests);
    }
  } else {
    const result = z.object({ tags: z.record(z.string(), z.string()) }).safeParse(data.value);
    if (!result.success) throw invalid;
    tags = result.data.tags;
  }
  const leases = Object.keys(tags).filter((key) => /^wardensec:window:(admin|retire|gate):/.test(key));
  const lease = leases[0];
  if (!lease || leases.length !== 1 || (state.lease && state.lease.key !== lease)) throw invalid;
  return { lease, tags, sealedWrites };
}

/**
 * The two records an administrator window can hold for one exact request. An opener that verifies its close saves the
 * reference with its lease's own identifier (openWindow); a handoff inside the lease saves it without one. A role tag
 * never carries that identifier for an exact stack, so it comes from the lease the journal names: any other owner,
 * stack, token or request still differs.
 */
function claimRequests(id: string, ref: MarkedStack, bytes: Buffer, lease: string): readonly string[] {
  const request = bytes.toString("base64");
  const owner = lease.slice(lease.lastIndexOf(":") + 1);
  return [canon({ id, ref, request }), canon({ id, ref: { ...ref, owner }, request })];
}

/** An admin lease is one administrator DeleteStack, never the gate's delete of the hub.
 * Match the signed target, local pre-send receipt, journal request and AWS's latest root event. */
async function administratorDeletion(
  aws: AwsCaller,
  scope: RemovalScope,
  head: SerialHead,
  close: CloseStore,
  lease: string,
  tags: Record<string, string>,
  saved: SignedRemoval,
): Promise<OperationRef> {
  const invalid = new WindowJournalHold("The administrator window does not prove the approved stack deletion.");
  const markers = Object.entries(tags).filter(([key]) => key.startsWith("wardensec:window:stack:"));
  const marker = markers[0];
  const ref = marker && markerRef(...marker);
  if (
    markers.length !== 1 ||
    !ref?.exact ||
    !ref.token ||
    ref.exact.owner !== scope.install ||
    ref.region !== scope.region ||
    stackPhase(ref.stack) !== "administrator"
  )
    throw invalid;
  const {
    stack,
    token,
    exact: { stackId: id },
  } = ref;
  const role = serialRoleArn(scope.account, scope.partition);
  if (
    head.state.role !== serialPhysicalRole(role, saved.roleId) ||
    !removalArn(id, stack, scope) ||
    saved.targets[stack] !== id ||
    token !== removalToken(id, scope.install, saved.tokenRef) ||
    !(await saved.submitted(stack, id, token))
  )
    throw invalid;
  const [claim] = head.state.claims;
  if (claim) {
    const request = serialStackRequestBytes(scope.region, "DeleteStack", { StackName: id, ClientRequestToken: token });
    if (
      claim.state === "granted" ||
      claim.target !== serialDigest([scope.region, stack]) ||
      claim.arn !== windowCloseDigest(Buffer.from(id)) ||
      !claimRequests(claim.id, ref, request, lease).includes((await close.blobs.get(claim.request)).toString("utf8"))
    )
      throw invalid;
  } else if (head.state.phase === "active" || head.state.phase === "closing") throw invalid;
  const live = await readRemovalStack(aws, scope, stack, id).catch(() => null);
  if (
    live?.RoleARN !== role ||
    !["DELETE_COMPLETE", "DELETE_FAILED", "DELETE_IN_PROGRESS"].includes(live.StackStatus) ||
    !(await stackEventAttributed(aws, scope, stack, id, token, live.StackStatus, saved.from, saved.until, {
      latest: true,
    }).catch(() => false))
  )
    throw invalid;
  return { ...ref, token };
}

/** Before the hub is gone, prove every displaced retire marker against the signed plan,
 * the gate's immutable submission and the latest root event for that exact incarnation. */
async function retirementDeletions(
  aws: AwsCaller,
  scope: RemovalScope,
  head: SerialHead,
  close: CloseStore,
  tags: Record<string, string>,
  saved: SignedRemoval,
  sealedWrites: Awaited<ReturnType<typeof retainedStackWrites>> | undefined,
) {
  const invalid = new WindowJournalHold("The retained window does not prove this signed removal's stack deletions.");
  const role = serialRoleArn(scope.account, scope.partition);
  if (head.state.role !== serialPhysicalRole(role, saved.roleId)) throw invalid;
  const markers = Object.entries(tags).filter(([key]) => key.startsWith("wardensec:window:stack:"));
  const [claim] = head.state.claims;
  // A timeout between a verified untag and the next handoff can leave just the
  // reconciled DeleteStack claim. A sealed recovery has already proved the role empty.
  if (!markers.length) {
    if (head.state.sample) return false;
    if (claim?.state !== "reconciled") throw invalid;
    const approved = Object.entries(saved.targets).find(
      ([, id]) => id && windowCloseDigest(Buffer.from(id)) === claim.arn,
    );
    if (!approved?.[1]) throw invalid;
    const [stack, id] = approved;
    const ref = {
      stack,
      region: removalRegion(stack, scope.region, id),
      token: removalToken(id, scope.install, saved.tokenRef),
      exact: { stackId: id, owner: scope.install },
    };
    markers.push([markerKey(ref), markerValue(ref)]);
  }
  let matched = false;
  let deleting = false;
  for (const [key, value] of markers) {
    const ref = markerRef(key, value);
    if (!ref?.exact || !ref.token || ref.exact.owner !== scope.install || stackPhase(ref.stack) !== "gate")
      throw invalid;
    const {
      stack,
      region,
      token,
      exact: { stackId: id },
    } = ref;
    if (
      saved.targets[stack] !== id ||
      region !== removalRegion(stack, scope.region, id) ||
      !removalArn(id, stack, { ...scope, region }) ||
      token !== removalToken(id, scope.install, saved.tokenRef) ||
      !(await saved.submitted(stack, id, token))
    )
      throw invalid;
    if (sealedWrites && !sealedWrites.dispatched(ref)) {
      // An unstarted delete proves no completion. Only a stable, still-present approved
      // incarnation may proceed to the independent close and subsequent fresh checks.
      const current = await readRemovalStack(aws, scope, stack);
      if (
        current?.StackId !== id ||
        current.RoleARN !== role ||
        inProgress(current.StackStatus) ||
        current.StackStatus.startsWith("DELETE_")
      )
        throw invalid;
      continue;
    }
    if (stack === STACK_NAMES.hub) throw invalid;
    if (claim && claim.target === serialDigest([region, stack])) {
      const request = serialStackRequestBytes(region, "DeleteStack", {
        StackName: id,
        ClientRequestToken: token,
        RoleARN: role,
      });
      if (
        claim.state === "granted" ||
        claim.arn !== windowCloseDigest(Buffer.from(id)) ||
        (await close.blobs.get(claim.request)).toString("utf8") !==
          canon({ id: claim.id, ref, request: request.toString("base64") })
      )
        throw invalid;
      matched = true;
    }
    const deleted = await readRemovalStack(aws, scope, stack, id);
    const current = await readRemovalStack(aws, scope, stack);
    if (
      (deleted?.StackStatus !== "DELETE_COMPLETE" && deleted?.StackStatus !== "DELETE_IN_PROGRESS") ||
      deleted.RoleARN !== role ||
      (current !== null && (current.StackId !== id || current.StackStatus !== deleted.StackStatus)) ||
      !(await stackEventAttributed(aws, scope, stack, id, token, deleted.StackStatus, saved.from, saved.until, {
        latest: true,
      }))
    )
      throw invalid;
    if (deleted.StackStatus === "DELETE_IN_PROGRESS") deleting = true;
  }
  if (claim && !matched) throw invalid;
  return deleting;
}

/** What to run, and when, for a window this removal could not settle by itself. */
function heldWindowNext(until: number, now: number): string {
  const at = new Date(until).toISOString();
  return `The deploy window's hold ${until <= now ? `ended at ${at}. Run` : `ends at ${at}. At or after that time, run`} ${RECOVER_WINDOW_COMMAND} in the administrator session, then warden uninstall. ${shortCommand("setup", "window-status")} shows what holds it.`;
}

/** Finish a sealed close or fence exactly the interrupted writer before the next deploy-role operation. */
export async function settleRetirementWindow(
  aws: AwsCaller,
  scope: RemovalScope,
  window: WindowPort,
  plan: string,
  hub: OperationRef | null,
  verify: () => Promise<void>,
  receipt: (lines: string[]) => void,
  saved: SignedRemoval,
) {
  const estate = await readSerialWindowEstate(aws, scope);
  if (scope.deployRoleSuffix !== "V2" || window.roleGeneration !== "2" || !estate?.close || !window.openingPort)
    throw new WindowJournalHold("The serial removal journal is unavailable.");
  const head = await estate.journal.read();
  if (!head || head.state.baseUpdate || head.state.frozen)
    throw new WindowJournalHold("The serial removal cannot verify the deployment window.");
  await estate.verify(head);
  const { state } = head;
  if (serialJournalIdle(state)) {
    if (!hub && (await readWindowHold(window)) !== null)
      throw new WindowJournalHold("The deploy role is held outside the signed removal journal.");
    return;
  }
  const until = recoveryDeadline(head) + 1000;
  try {
    await settleHeldRetirement(aws, scope, window, plan, hub, verify, receipt, saved, estate, head);
  } catch (error) {
    // A timed wait carries its own time. A conflict or a changed approval is no window to recover.
    if (!(error instanceof WindowJournalHold) || error instanceof WindowSettling) throw error;
    throw new WindowJournalHold(`${error.message} ${heldWindowNext(until, window.now())}`, { cause: error });
  }
}

type RetirementEstate = NonNullable<Awaited<ReturnType<typeof readSerialWindowEstate>>>;

async function settleHeldRetirement(
  aws: AwsCaller,
  scope: RemovalScope,
  window: WindowPort,
  plan: string,
  hub: OperationRef | null,
  verify: () => Promise<void>,
  receipt: (lines: string[]) => void,
  saved: SignedRemoval,
  estate: RetirementEstate,
  head: SerialHead,
) {
  const { state } = head;
  const openingPort = window.openingPort;
  if (!estate.close || !openingPort) throw new WindowJournalHold("The serial removal journal is unavailable.");
  if (
    state.plan !== plan ||
    state.run !== serialRunId(plan) ||
    !["active", "closing", "sample1", "releasing", "recovery"].includes(state.phase) ||
    (!state.lease && !(state.phase === "recovery" && state.sample))
  )
    throw new WindowJournalHold("The deploy window belongs to a different removal.");
  const { journal } = estate.close;
  const { lease, tags, sealedWrites } = await removalWriter(estate.close, head, scope);
  const admin = ADMIN_LEASE.test(lease);
  if (!(admin && hub) && !RETIRE_LEASE.test(lease))
    throw new WindowJournalHold("The deploy window belongs to a different removal.");
  await verify();
  const operation = admin ? await administratorDeletion(aws, scope, head, estate.close, lease, tags, saved) : hub;
  if (operation && tags[markerKey(operation)] !== markerValue(operation))
    throw new WindowJournalHold("The deploy window does not name the approved deletion.");
  const sealed = await journal.current(head);
  const until = recoveryDeadline(head);
  const wait = until - journal.clock(sealed).lower;
  // A sealed first sample has already fenced the writer. A fresh approved observer can
  // finish after the sample gap, while the original lease is still valid.
  const resumable =
    state.phase === "sample1" &&
    state.sample?.first != null &&
    canResumeSealedClose(state, journal.clock(sealed).upper);
  if (!hub) {
    // Prove every marker before offering a wait. A foreign live writer must never become a timed retry.
    for (const [key, value] of Object.entries(await window.roleTags())) {
      if (key.startsWith("wardensec:window:") && tags[key] !== value)
        throw new WindowJournalHold("The deploy role is held outside the signed removal journal.");
    }
    // The seal still names the deletes that never started after its lease has ended.
    const deleting = await retirementDeletions(aws, scope, head, estate.close, tags, saved, sealedWrites);
    if (!resumable && wait > 0 && !(state.phase === "recovery" && state.sample)) throw new WindowSettling(until + 1000);
    if (deleting) throw new WindowSettling(window.now() + 60_000);
  }
  const announce = (until: number) => announceWindowSettling(window, until);
  const released = async (expected: CloseHead | undefined) => {
    if (!expected) throw new WindowJournalHold("The signed removal window has no verified release receipt.");
    const current = await estate.journal.current(expected);
    if (
      current.state.phase !== "released" ||
      !serialJournalIdle(current.state) ||
      current.state.run !== state.run ||
      current.state.plan !== plan ||
      current.state.role !== state.role ||
      !current.state.final ||
      current.state.sample?.second == null
    )
      throw new WindowJournalHold("The signed removal window's release could not be verified.");
    await estate.verify(current);
  };
  if (resumable && state.sample?.first != null) {
    await awaitCloseGap(journal, state.sample.first, window.sleep, announce);
    await retrySettling(journal, window.sleep, async () => {
      await verify();
      await journal.current(head);
      await openingPort();
    });
    const result = await journal.read();
    if (result?.state.sample?.id !== state.sample.id)
      throw new WindowJournalHold("The signed removal window's release could not be verified.");
    return released(result);
  }

  // Never adopt a live writer. An interrupted independent observer resumes its own empty sample.
  if (wait > 0 && !(state.phase === "recovery" && state.sample)) {
    // The verified lower bound trails the server date by one second, as in recoverSerialWindow.
    if (admin) throw new WindowSettling(until + 1000);
    announce(until + 2000);
    await window.sleep(wait + 2000);
  }
  await verify();
  await journal.current(head);
  if (
    operation &&
    state.phase !== "recovery" &&
    state.phase !== "releasing" &&
    (await window.roleTags())[markerKey(operation)] !== markerValue(operation)
  )
    throw new WindowJournalHold("The deploy role does not name the approved stack deletion.");
  let result: CloseHead | undefined;
  const recovered = await recoverInstallerWindow(
    window,
    {
      ...callerWindowJournal(aws, scope.account, scope.install, scope.region),
      serialEstate: () => Promise.resolve(estate),
      expectedSerial: head,
      onReleased: (head) => {
        result = head;
      },
    },
    "the signed removal",
    receipt,
  );
  if (!recovered) throw new WindowJournalHold("The interrupted removal window could not be closed.");
  await released(result);
}

/** A delete in the same lease will supersede the update as the newest operation. Prove it first. */
export async function retirementConfirmed(aws: AwsCaller, scope: RemovalScope, stack: Described) {
  if (!stack.StackId || stack.StackStatus !== "UPDATE_COMPLETE") return false;
  return await stackEventAttributed(
    aws,
    scope,
    RELEASE_STACK,
    stack.StackId,
    `wd-retiring-${scope.install}`,
    "UPDATE_COMPLETE",
    undefined,
    undefined,
    { latest: true },
  ).catch(() => false);
}

export function serialStoppedWindow(
  d: StoppedDeps,
  scope: RemovalScope,
  readTargets: () => RemovalTargets | null,
): WindowPort {
  const raw = callerWindowPort({
    aws: d.aws,
    account: scope.account,
    partition: scope.partition,
    roleGeneration: "2",
    now: d.window.now,
    sleep: d.window.sleep,
    random: d.window.random,
    ...(d.window.settling ? { settling: d.window.settling } : {}),
  });
  return {
    ...raw,
    async openingPort() {
      const authenticated = d.serialSession;
      const targets = readTargets();
      if (
        !authenticated ||
        !targets ||
        (authenticated.issued !== undefined && authenticated.issued >= authenticated.expires)
      )
        throw new WindowJournalHold(
          "The original stopped-removal approval and its expiry-bearing session are unreadable.",
        );
      const plan = serialDigest(["stopped-removal", scope.install, canonicalJson(targets)]);
      const port = await setupSerialWindow(d.aws, scope, raw, {
        run: serialRunId(plan),
        plan,
        identity: plan,
        stoppedRelease: targets[RELEASE_STACK] ?? null,
        verify() {
          if (canonicalJson(readTargets()) !== canonicalJson(targets) || (d.now ?? Date.now)() >= authenticated.expires)
            throw new WindowJournalHold("The stopped-removal approval or sign-in changed.");
          return Promise.resolve({ ...authenticated, approvalExpires: authenticated.expires });
        },
      });
      if (!port.openingPort) throw new WindowJournalHold("The approved stopped-removal port could not be opened.");
      return port.openingPort();
    },
  };
}

const RECOVER_WINDOW_COMMAND = "warden setup recover --window";

/**
 * A02 can stop with its own deploy window still held: the protocol-3 journal active under setup's administrator lease,
 * the grants and the lease's tags still on role/Wardensec-DeployV2. The removal cannot freeze that journal, so it
 * recovers the window first through the one fenced recovery `warden setup recover --window` runs
 * (recoverInstallerWindow, then recoverSerialWindow): it acts only once the verified server clock is past the lease and
 * the settlement after the last journal write, reads the role twice around its own fence, detaches only the hosting's
 * known grants, keeps the fuse attached for the role-deleting step, and seals two empty reads at least 1 minute apart. A
 * gate or retire lease, a base update or a freeze is not this removal's to recover: the freeze refuses those itself.
 * True when a window was recovered; a recovery that cannot finish throws a hold naming the one next command, and an
 * AWS refusal reaches the caller as it is.
 */
export async function recoverStoppedSerialWindow(d: StoppedDeps, scope: RemovalScope): Promise<boolean> {
  const estate = await readSerialWindowEstate(d.aws, scope);
  if (!estate) return false;
  const head = await estate.journal.read();
  if (!head) throw new WindowJournalHold("The serial removal could not verify its deployment journal.");
  await estate.verify(head);
  const { state } = head;
  if (state.frozen || state.baseUpdate || serialJournalIdle(state)) return false;
  if (state.lease ? !ADMIN_LEASE.test(state.lease.key) : !state.pending && state.phase !== "recovery") return false;
  const role = `role/${SERIAL_DEPLOY_ROLE_NAME}`;
  const until = state.lease ? Math.max(state.lease.until, head.modified + WINDOW_CLOSURE_SETTLEMENT_MS) : null;
  const lease = state.lease
    ? `; its lease ${state.lease.until <= (d.now ?? Date.now)() ? "ended" : "ends"} ${new Date(state.lease.until).toISOString()}`
    : "";
  d.print([
    `Setup's deploy window on ${role} is still held${lease}. Once its lease and settlement have passed, Warden recovers it before the removal freezes the deployment journal: it detaches the window's grants, keeps the deploy fuse for the role's deletion, and confirms the role empty twice, at least 1 minute apart.`,
  ]);
  // The estate read above, so the journal carries it and not the caller; its journal and verify read live.
  const journal = {
    ...callerWindowJournal(d.aws, scope.account, scope.install, scope.region),
    serialEstate: () => Promise.resolve(estate),
    deletedStackHistory: setupHistoryReader(d.aws, scope.install, true),
  };
  const receipt = (lines: string[]) => {
    const names = d.names;
    if (!names?.files.writeNew) throw new WindowJournalHold("The deploy window recovery receipt cannot be recorded.");
    names.files.mkdir(join(names.dir, scope.install));
    names.files.writeNew(
      join(names.dir, scope.install, `deploy-window-recovery-${(d.now ?? Date.now)()}.json`),
      JSON.stringify(lines),
    );
    d.print(lines);
  };
  try {
    await recoverInstallerWindow(
      { ...d.window, stackHistory: setupHistoryReader(d.aws, scope.install) },
      journal,
      d.recoveringSession ?? "the stopped-install removal",
      receipt,
    );
  } catch (error) {
    if (error instanceof WindowSettling) {
      const at = new Date(Math.max(error.retryAt, until ?? 0)).toISOString();
      throw new WindowJournalHold(
        `Setup's deploy window on ${role} can be recovered only after its lease and settlement end at ${at}. Run warden uninstall again after ${at}: it recovers the window and continues from what is left.`,
      );
    }
    // A refused AWS call is fixed by allowing it, not by recovery: the caller names it.
    if (error instanceof AwsCallError) throw error;
    const detail = error instanceof Error && error.message ? error.message : "The deploy window recovery stopped.";
    throw new WindowJournalHold(
      `Setup's deploy window on ${role} could not be recovered: ${detail} Run ${RECOVER_WINDOW_COMMAND} in the administrator session, then warden uninstall.`,
    );
  }
  return true;
}

/**
 * The release store the base's freeze is bound to: its approved stack, or, when A02 stopped before it made the store,
 * its name once a conclusive read proves it absent. A read that fails is never absence: the removal stops and says why.
 */
async function approvedReleaseStore(aws: AwsCaller, approvedTargets: RemovalTargets): Promise<string> {
  const approved = approvedTargets[RELEASE_STACK];
  if (approved) return approved;
  await releaseStoreGone(
    aws,
    RELEASE_STACK,
    `${STACK_NAMES.base} stays: give this session cloudformation:DescribeStacks on ${RELEASE_STACK}, or remove a store that appeared after this removal was approved, then run warden uninstall again.`,
  );
  return RELEASE_STACK;
}

export async function prepareStoppedFoundation(
  d: StoppedDeps,
  scope: RemovalScope,
  approvedTargets: RemovalTargets | null,
  stack: string,
  id: string | undefined,
  bucket: string,
) {
  if (stack === STACK_NAMES.base) {
    if (!approvedTargets || !d.names)
      throw new WindowJournalHold("The original release repositories and foundation freeze are unreadable.");
    const released = await approvedReleaseStore(d.aws, approvedTargets);
    const record = stoppedApproval(d.names.files, d.names.dir, scope, approvedTargets);
    if (!record.read()?.frozen_version) {
      const held = "The release repositories must finish removal before the deployment journal is frozen.";
      await releaseStoreGone(d.aws, released, held);
      if (released !== RELEASE_STACK) await releaseStoreGone(d.aws, RELEASE_STACK, held);
      // Before the inventory: the recovery's own sealed evidence joins the versions this freeze approves.
      await recoverStoppedSerialWindow(d, scope);
      const inventory = await preflightReleaseExit(d.aws, scope, bucket);
      const versions = new Set(record.read()?.versions ?? []);
      if (
        inventory.versions.some(
          (version) =>
            !versions.has(versionProof(version)) &&
            version.Key !== WINDOW_JOURNAL_KEY &&
            !/^gate\/window-receipts\/[a-f0-9]{64}$/.test(version.Key),
        )
      )
        throw new WindowJournalHold("The release foundation acquired objects outside the approved removal.");
      const frozen = await freezeRemovalWindow(d.aws, scope, released, d.names, inventory, "stopped", true);
      record.confirmFreeze(frozen.version, frozen.approved.versions.map(versionProof));
    }
    return;
  }
  if (!approvedTargets || !d.names || !id)
    throw new WindowJournalHold("The original release foundation removal approval is unreadable.");
  const approved = stoppedApproval(d.names.files, d.names.dir, scope, approvedTargets);
  if (!approved.read()?.frozen_version && !approvedTargets[STACK_NAMES.base] && !approvedTargets[RELEASE_STACK]) {
    // Proven absent before the admission is frozen; the drain reads it again before any deletion.
    await releaseStoreGone(
      d.aws,
      RELEASE_STACK,
      `${RELEASE_FOUNDATION_STACK} stays: its admission is frozen only once ${RELEASE_STACK} is proven never made.`,
    );
    const inventory = await preflightReleaseExit(d.aws, scope, bucket);
    const allowed = new Set(approved.read()?.versions ?? []);
    if (inventory.versions.some((v) => !allowed.has(versionProof(v))))
      throw new WindowJournalHold("The administrator-owned release foundation changed before freezing admission.");
    const frozen = await freezeUnboundAdmission(d.aws, scope, id, inventory);
    approved.confirmFreeze(frozen.version, frozen.approved.versions.map(versionProof));
  }
  const approval = approved.read();
  if (!approval?.frozen_version) throw new WindowJournalHold("The final deployment freeze is unreadable.");
  await emptySerialFoundation({
    aws: d.aws,
    scope,
    id: id,
    frozenVersion: approval.frozen_version,
    approvedVersions: approval.versions,
    window: d.window,
    sleep: d.sleep,
    beforeWrite: () => undefined,
  });
}

export function stoppedReleaseObjects(
  d: Pick<StoppedDeps, "aws" | "region">,
  scope: RemovalScope,
  ops: Pick<ReturnType<typeof retainedOps>, "liveIdentity">,
  bucket: string,
  options: { bucketOnly: boolean; allowAbsent: boolean },
) {
  const releaseObjects = [
    { kind: "AWS::S3::Bucket", name: bucket, logical: "ReleaseBucket" },
    { kind: "AWS::ECR::Repository", name: `wardensec/${scope.install}/wardensec`, logical: "ImageRepository" },
    { kind: "AWS::ECR::Repository", name: `wardensec/${scope.install}/charts/wardensec`, logical: "ChartRepository" },
  ];
  const verifyStore = async () => {
    for (const obj of releaseObjects) {
      if (options.bucketOnly && obj.logical !== "ReleaseBucket") continue;
      const identity = await ops.liveIdentity(obj.kind, obj.name, d.region, scope.install);
      if (identity !== null && !(options.allowAbsent && identity === "absent"))
        throw new Error(`${obj.name}: the approved physical identity or install tag could not be verified`);
    }
  };
  const protectedImageMessage = `The release repositories ${releaseObjects
    .slice(1)
    .map(({ name }) => name)
    .join(
      " and ",
    )} contain images. Their protection allows only the install's own roles to delete the images, and neither can do so in this stack state.`;
  const retainAbsentReleaseChildren = async (id: string) => {
    const { StackResourceSummaries: resources = [] } = await removalResources(d.aws, scope, id);
    const absent: string[] = [];
    for (const { kind, name, logical } of releaseObjects) {
      if (
        resources.some(
          (r) =>
            r.LogicalResourceId === logical &&
            r.ResourceStatus === "DELETE_FAILED" &&
            r.ResourceType === kind &&
            r.PhysicalResourceId === name,
        ) &&
        (await ops.liveIdentity(kind, name, d.region, scope.install)) === "absent"
      )
        absent.push(logical);
    }
    return absent;
  };
  return { releaseObjects, verifyStore, protectedImageMessage, retainAbsentReleaseChildren };
}

export async function serialWindowHeldAfterRelease(
  signedAdmin: AwsCaller,
  scope: RemovalScope,
  baseLive: boolean,
): Promise<boolean> {
  if (!baseLive) return false;
  const { journal } = callerCloseWindowJournal(signedAdmin, scope.account, scope.install, scope.region);
  const head = await journal.read();
  return head?.state.lease != null || head?.state.phase === "recovery";
}

export function windowDiagnosticMessage(error: WindowDiagnostic): string {
  return error instanceof WindowSettling
    ? `The administrator deploy window is still held. Run warden uninstall again at or after ${new Date(error.retryAt).toISOString()}.`
    : redactString(error.message);
}

export interface SignedSettleGuard {
  readonly run: string;
  readonly plan: string;
  readonly tokenRef: string;
  readonly roleId: string;
  readonly readLocal: () =>
    | {
        readonly run: string;
        readonly binding?: { readonly ref: string; readonly tokenRef?: string };
        readonly evidence: { readonly roleId: string };
      }
    | null
    | undefined;
  readonly confirmAttempt: () => Promise<void> | void;
  readonly sessionToken: string | undefined;
  readonly sessionEndsMs: number | undefined;
  readonly now: () => number;
  readonly verifyDeployRole: () => Promise<void>;
  readonly message: string;
}

export async function verifySignedSettleGuard(g: SignedSettleGuard): Promise<void> {
  const current = g.readLocal();
  if (
    !current ||
    current.run !== g.run ||
    current.binding?.ref !== g.plan ||
    current.binding.tokenRef !== g.tokenRef ||
    current.evidence.roleId !== g.roleId ||
    !g.sessionToken ||
    !g.sessionEndsMs ||
    g.now() >= g.sessionEndsMs
  )
    throw new WindowDiagnostic(g.message);
  await g.confirmAttempt();
  await g.verifyDeployRole();
}
