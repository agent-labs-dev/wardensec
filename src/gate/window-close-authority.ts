import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { S3Client } from "../awslite/s3.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import type { IamClient } from "../awslite/svc/iam.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  inProgress,
  type MarkedStack,
  markerKey,
  markerRef,
  markerValue,
  SERIAL_DEPLOY_ROLE_NAME,
  type StackRef,
  WINDOW_SETTLE_MS,
  WINDOW_TAG_PREFIX,
  WindowJournalHold,
  type WindowLease,
  type WindowPort,
} from "../install/deploy-window.js";
import { recoverSerialWindow, recoveryDeadline } from "../install/journal-window-port.js";
import {
  type SerialEstate,
  serialAdmissionVersion,
  serialDigest,
  serialEstateDigest,
  serialPhysicalRole,
  serialRoleIntent,
  serialRunId,
} from "../install/serial-window-authority.js";
import {
  type Closing,
  observeRecoveryClose,
  readRetainedManifest,
  sealedRetainedManifest,
  sealRecoveryClose,
} from "../install/window-close.js";
import {
  lambdaCloseAuthority,
  lambdaCloseCredentialDigest,
  lambdaRemainingTime,
  signedCloseCredential,
} from "../install/window-close-authority.js";
import { decodeInitialVersion, WINDOW_CLOSE_GAP_MS, windowCloseBytes } from "../install/window-close-wire.js";
import {
  awaitCloseGap,
  closeActiveJournal,
  closeTerminalBytes,
  closeWindowInventory,
  closeWindowWriter,
  completeSealedClose,
  retainedStackWrites,
  retrySettling,
} from "../install/window-close-writer.js";
import type { SignedIamRequest } from "../install/window-context.js";
import {
  type CloseHead,
  closeWindowBlobs,
  closeWindowJournal,
  type SerialHead,
  serialWindowJournal,
  steadyWrite,
  storePause,
  type WindowJournalStore,
} from "../install/window-journal.js";

import {
  noSendProofApplies,
  type StackOutcome,
  type StackSendReads,
  savedStackSend,
  stackSendSettled,
} from "../install/window-no-send.js";
import { logId } from "../obs/fields.js";
import { obsLine } from "../obs/line.js";

const HANDOFF_MS = 90_000;
const STACK_POLL_MS = 5000;
const RECOVERY_RESERVE_MS = 210_000;

interface LambdaJournalInvocation {
  readonly scope: SerialEstate;
  readonly s3: S3Client;
  readonly context: { getRemainingTimeInMillis?: () => number };
  readonly credentials: Parameters<typeof lambdaCloseAuthority>[0]["credentials"];
}

const passingFault = (error: unknown) => error instanceof AwsError && error.status >= 500;

async function startLambdaWindow(deps: LambdaJournalInvocation) {
  const { scope } = deps;
  const bucket = `wardensec-release-${scope.account}-${scope.install}`;
  // Every write here carries its condition, so one S3 fault is sent again and a write that did land is read back.
  const store: WindowJournalStore = {
    retryableRead: passingFault,
    pause: storePause,
    async getObject(bucket, key, opts) {
      const object = await deps.s3.getObject(bucket, key, opts);
      return { ...object, date: object.date?.toUTCString() };
    },
    putObjectIfAbsent: (bucket, key, bytes) =>
      steadyWrite(store, { bucket, key, bytes }, passingFault, () => deps.s3.putObjectIfAbsent(bucket, key, bytes)),
    putObjectIfMatch: (bucket, key, bytes, etag) =>
      steadyWrite(store, { bucket, key, bytes }, passingFault, () =>
        deps.s3.putObjectIfMatch(bucket, key, bytes, etag),
      ),
  };
  const journal = closeWindowJournal(store, bucket);
  const startCredentialDigest = lambdaCloseCredentialDigest(deps.credentials);
  const head = await journal.read();
  if (!head || scope.partition !== "aws")
    throw new WindowJournalHold("The Lambda deploy window's compatible estate could not be read.");
  const authority = lambdaCloseAuthority({ ...deps, journal, invocationStart: head, startCredentialDigest });
  return { store, bucket, journal, authority };
}

const currentInvocation = new AsyncLocalStorage<{
  scope: string;
  ready: ReturnType<typeof startLambdaWindow>;
}>();

export function prepareLambdaWindow(deps: LambdaJournalInvocation) {
  const ready = startLambdaWindow(deps);
  // Only a deployment-window operation consumes this evidence. Other API actions retain their own read behavior.
  void ready.catch(() => undefined);
  return ready;
}

export function withLambdaWindowInvocation<T>(deps: LambdaJournalInvocation, act: () => T): T {
  return currentInvocation.run({ scope: serialEstateDigest(deps.scope), ready: prepareLambdaWindow(deps) }, act);
}

/** Select the per-invocation clock and credential evidence for this operation's approval. */
export async function lambdaCloseWindow(
  deps: LambdaJournalInvocation & {
    readonly raw: WindowPort;
    readonly cfn: Pick<CloudFormationClient, "describeStacks"> &
      Partial<Pick<CloudFormationClient, "describeStackEvents" | "describeChangeSet">>;
    readonly iam: Pick<IamClient, "getRole">;
    readonly invocation?: ReturnType<typeof prepareLambdaWindow>;
    /**
     * The ordinary entry point reloads its exact approval and revocation evidence. A `sealed` window has no grant left:
     * its approval can only finish the close.
     */
    readonly verifyApproval: (binding: {
      run: string;
      plan: string;
      sealed: boolean;
    }) => Promise<{ id: string; expires: number }>;
    readonly nextRun?: { readonly run: string; readonly plan: string };
  },
) {
  const { raw, scope } = deps;
  const bound = currentInvocation.getStore();
  if (raw.roleGeneration !== "2" || (bound && bound.scope !== serialEstateDigest(scope)))
    throw new WindowJournalHold("The Lambda deploy window is outside the invoking installation.");
  const { bucket, store, journal, authority } = await (bound?.ready ?? deps.invocation ?? startLambdaWindow(deps));
  const initialJournal = serialWindowJournal(store, bucket);
  const readRole = async () => {
    const role = await deps.iam.getRole(SERIAL_DEPLOY_ROLE_NAME);
    if (role.roleName !== SERIAL_DEPLOY_ROLE_NAME || role.path !== "/")
      throw new WindowJournalHold("The exact physical deploy role did not read back.");
    return { roleArn: role.arn, roleId: role.roleId };
  };
  const qualify = async (expected: NonNullable<Awaited<ReturnType<typeof journal.read>>>) => {
    const stacks = await collectPages((token) => deps.cfn.describeStacks(STACK_NAMES.base, token), {
      maxPages: 1,
      maxItems: 1,
    });
    const stack = stacks[0];
    if (!stack || stacks.length !== 1)
      throw new WindowJournalHold("The exact base stack did not read back for this deployment window.");
    const keys = stack.parameters.map(({ key }) => key);
    const outputKeys = stack.outputs.map(({ key }) => key);
    if (new Set(keys).size !== keys.length || new Set(outputKeys).size !== outputKeys.length)
      throw new WindowJournalHold("The base stack contains duplicate deployment window evidence.");
    const version = serialAdmissionVersion(
      {
        name: stack.stackName,
        id: stack.stackId,
        status: stack.stackStatus,
        createdAt: stack.creationTime,
        lastUpdatedAt: stack.lastUpdatedTime,
        ...(stack.roleArn === null ? {} : { roleArn: stack.roleArn }),
        parameters: Object.fromEntries(stack.parameters.map(({ key, value }) => [key, value ?? ""])),
        outputs: Object.fromEntries(stack.outputs.map(({ key, value }) => [key, value ?? ""])),
      },
      scope,
    );
    if (version === null || version !== decodeInitialVersion(expected.state.initialVersion))
      throw new WindowJournalHold("The Lambda deploy window's initial journal version changed.");
    const [initial, role] = await Promise.all([initialJournal.readVersion(version), readRole()]);
    if (
      !initial ||
      initial.state.previous !== null ||
      initial.state.phase !== "admitted" ||
      initial.state.role !== serialRoleIntent(scope) ||
      initial.state.scope !== serialEstateDigest(scope) ||
      initial.state.scope !== expected.state.scope ||
      serialPhysicalRole(role.roleArn, role.roleId) !== expected.state.role
    )
      throw new WindowJournalHold(
        "The durable deploy journal does not bind this physical role to the approved installation.",
      );
    return role;
  };
  async function verifyMaintenance(
    expected: NonNullable<Awaited<ReturnType<typeof journal.read>>>,
    signed?: { readonly request: SignedIamRequest | undefined },
  ) {
    await qualify(expected);
    // Scheduled maintenance can only reduce orphan privileges. It carries no ordinary deployment approval.
    const session = await authority.verify(expected, Number.MAX_SAFE_INTEGER);
    if (
      session.kind !== "lambda-managed" ||
      journal.clock(await journal.current(expected)).upper + 60_000 >= session.expires ||
      (signed && signedCloseCredential(signed.request?.headers) !== session.credentialDigest)
    )
      throw new WindowJournalHold("The maintenance invocation cannot verify its signed request and deadline.");
  }
  const port: Closing = {
    journal,
    blobs: closeWindowBlobs(store, bucket),
    scope,
    inventory: closeWindowInventory(raw, readRole),
    async approval(binding, execution) {
      if (execution !== authority.execution)
        throw new WindowJournalHold("The Lambda deployment window belongs to another invocation.");
      const current = await journal.read();
      if (!current || current.state.revision !== binding.revision || current.state.scope !== binding.scope)
        throw new WindowJournalHold("The Lambda deployment authority read a different journal revision.");
      const { run, plan } = binding;
      const sealed = current.state.phase === "sample1" || current.state.phase === "finalizing";
      const [approval, role] = await Promise.all([deps.verifyApproval({ run, plan, sealed }), qualify(current)]);
      return {
        ...(await authority.verify(current, approval.expires)),
        ...role,
        id: approval.id,
        approvalExpires: approval.expires,
        iamHost: "iam.amazonaws.com",
      };
    },
  };
  // Publish the shorter tag through the original signed writer first. Until the
  // final CAS succeeds, recovery still observes the original lease (and any
  // outstanding signed request). The writer makes no further calls after it.
  async function handoff(lease: WindowLease): Promise<never> {
    const writer = lease.journalPort;
    const marker = lease.marker;
    if (
      !writer?.serialWindow ||
      !marker?.exact ||
      marker.exact.owner !== scope.install ||
      lease.attachmentUncertain ||
      lease.markerRefused ||
      lease.opener !== "gate"
    )
      throw new WindowJournalHold("The stack has no verified deployment window to hand off.");
    const head = await journal.read();
    if (
      !head ||
      head.state.owner !== authority.execution ||
      head.state.phase !== "active" ||
      head.state.lease?.key !== lease.key ||
      head.state.lease.until !== lease.expires * 1000 ||
      head.state.baseUpdate ||
      head.state.frozen ||
      head.state.pending ||
      head.state.claims[0]?.state !== "accepted" ||
      head.state.run !== serialRunId(head.state.plan)
    )
      throw new WindowJournalHold("The accepted stack operation no longer owns the deployment window.");
    const expires = Math.ceil((journal.clock(head).upper + HANDOFF_MS) / 1000);
    if (expires < lease.expires) {
      try {
        await writer.tagRole({ [lease.key]: String(expires) });
        const tagged = await journal.read();
        let tags = await raw.roleTags();
        if (tags[lease.key] === String(lease.expires)) {
          // IAM can still show the prior tag. Re-read once without resending.
          await raw.sleep(WINDOW_SETTLE_MS);
          tags = await raw.roleTags();
        }
        if (
          !tagged ||
          tagged.state.owner !== authority.execution ||
          tagged.state.phase !== "active" ||
          tagged.state.epoch !== head.state.epoch ||
          tagged.state.lease?.key !== lease.key ||
          tagged.state.lease.until !== head.state.lease.until ||
          tagged.state.pending ||
          tags[lease.key] !== String(expires) ||
          tags[markerKey(marker)] !== markerValue(marker)
        )
          throw new WindowJournalHold("The shorter lease and stack marker could not be verified.");
        // Recheck the writer's own revision before replacing the exact tag receipt.
        await writer.serialWindow.now();
        await journal.replace(tagged, {
          ...tagged.state,
          lease: { ...tagged.state.lease, until: expires * 1000 },
        });
      } catch {
        throw new WindowJournalHold("The deployment handoff could not be confirmed. The stack marker was retained.");
      }
    }
    throw new WindowJournalHold("The stack is still updating. The gate will close its deployment window.");
  }
  const { describeStackEvents, describeChangeSet } = deps.cfn;
  const stackArnPrefix = (ref: StackRef) => `arn:aws:cloudformation:${ref.region}:${scope.account}:stack/${ref.stack}/`;
  // A change set is read under its stack's ARN. A proposal names only the stack, so CloudFormation resolves it.
  const stackArn = async (ref: StackRef) => {
    if (ref.exact) return ref.exact.stackId;
    const { items, next } = await deps.cfn.describeStacks(ref.stack, null);
    const [stack] = items;
    if (
      !stack ||
      items.length !== 1 ||
      next !== null ||
      stack.stackName !== ref.stack ||
      !stack.stackId.startsWith(stackArnPrefix(ref))
    )
      throw new WindowJournalHold("The proposed stack's identity could not be read.");
    return stack.stackId;
  };
  const sends: StackSendReads | undefined =
    raw.stackSends ??
    (describeStackEvents && describeChangeSet
      ? {
          async tokens(ref) {
            const name = ref.exact?.stackId ?? ref.stack;
            const events = await collectPages((token) => describeStackEvents.call(deps.cfn, name, token), {
              maxPages: 100,
              maxItems: 10_000,
            });
            if (ref.exact && (!events.length || events.some((event) => event.stackId !== ref.exact?.stackId)))
              throw new WindowJournalHold("The marked stack's events could not be read under its identity.");
            return events.map((event) => event.clientRequestToken);
          },
          async changeSet(ref, name) {
            const stackId = await stackArn(ref);
            try {
              const changeSet = await describeChangeSet.call(
                deps.cfn,
                name,
                null,
                name.startsWith("arn:") ? undefined : stackId,
              );
              if (changeSet.stackId !== stackId)
                throw new WindowJournalHold("The saved change set belongs to another stack.");
              return changeSet;
            } catch (error) {
              if (error instanceof AwsError && /^ChangeSetNotFound(?:Exception)?$/.test(error.code)) return null;
              throw error;
            }
          },
        }
      : undefined);
  // Only the applier's gate leases may be displaced here. Recovery holds a distinct
  // conditional fence, never resumes a grant and never borrows the old approval.
  async function recover(current: CloseHead, waitForClose = false) {
    const { state } = current;
    if (
      state.owner === authority.execution ||
      state.baseUpdate ||
      state.frozen ||
      state.run !== serialRunId(state.plan)
    )
      return;
    async function observe(sealed: CloseHead) {
      const sample = sealed.state.sample;
      if (!sample || !("kind" in sample)) throw new WindowJournalHold("The recovery inventory was not sealed.");
      const sleep = async (ms: number) => {
        if (!(lambdaRemainingTime(deps.context) > ms + 90_000))
          throw new WindowJournalHold("The recovery observation needs a fresh invocation.");
        await raw.sleep(ms);
      };
      if (waitForClose) await awaitCloseGap(journal, sample.first, sleep, (until) => raw.settling?.(until));
      else if (journal.clock(sealed).lower < sample.first + WINDOW_CLOSE_GAP_MS) return;
      // The observer has no write authority on the role. Like setup recovery,
      // it reads the sealed fence under a separate identity after the gap.
      const observer = sealed.state.owner === authority.execution ? randomUUID() : authority.execution;
      const complete = () =>
        observeRecoveryClose(
          {
            ...port,
            verify: (expected) => verifyMaintenance(expected),
            page(receipt) {
              obsLine({ component: "gate" }).warn("install_gate.deploy_window_stale", {
                recovered: true,
                receipt: logId("evidence_ref", receipt),
              });
              return Promise.resolve();
            },
          },
          sealed,
          observer,
        );
      if (waitForClose) await retrySettling(journal, sleep, complete);
      else await complete();
    }
    if (state.phase === "recovery" && state.sample && "kind" in state.sample) {
      await observe(current);
      return;
    }
    const lease = state.lease;
    if (
      !lease?.key.startsWith("wardensec:window:gate:") ||
      !state.manifest ||
      !state.epoch ||
      !["opening", "active", "reopening", "closing", "sample1", "finalizing", "recovery"].includes(state.phase)
    )
      return;
    const active = closeActiveJournal(port, true);
    const prior = await active.current(current);
    if (active.clock(prior).lower < recoveryDeadline(prior)) return;
    await verifyMaintenance(current);
    const retained =
      state.sample && !("kind" in state.sample)
        ? await sealedRetainedManifest(port.blobs, state.sample)
        : await readRetainedManifest(port.blobs, state.manifest, state.phase === "recovery" ? null : state.epoch);
    const sourceEpoch = retained.epochs.at(-1);
    if (!sourceEpoch) throw new WindowJournalHold("The displaced deployment has no verified epoch.");
    const writes = await retainedStackWrites(port, retained.requests);
    // A request the displaced execution recorded and never sent leaves its marker with no operation to verify. Only a
    // submitted request is in doubt, or one the journal says never left. After this recovery's fence reconciled the
    // claim and removed its marker, the same reads are repeated from the retained inventory.
    const neverStarted = async (
      { state }: SerialHead,
      claim: SerialHead["state"]["claims"][number],
      tags: Readonly<Record<string, string>>,
      ref?: MarkedStack,
    ) => {
      const fenced = state.phase === "recovery" && claim.state === "reconciled";
      if (!sends || !(fenced || claim.state === "submitting" || claim.state === "granted")) return null;
      const sent = savedStackSend(await port.blobs.get(claim.request), claim);
      if (!sent || !noSendProofApplies(sent, retained.tags, tags, fenced)) return null;
      // The home Region's own client answers for its stacks alone. A request to another Region is left unproved.
      if (!raw.stackSends && sent.ref.region !== scope.region) return null;
      if (ref && (markerKey(ref) !== markerKey(sent.ref) || ref.token !== sent.ref.token)) return null;
      return stackSendSettled(sends, (stack) => raw.stackStatus(stack), sent);
    };
    if (waitForClose && state.phase === "active") {
      // Poll only the retained, dispatched operations. Recovery still checks
      // their exact terminal tokens before and after taking its own fence.
      let pollBudget = lambdaRemainingTime(deps.context) - RECOVERY_RESERVE_MS;
      for (const [key, value] of retained.pairs) {
        const ref = markerRef(key, value);
        if (!ref?.exact || !writes.dispatched(ref)) continue;
        for (;;) {
          if (!(pollBudget > STACK_POLL_MS && lambdaRemainingTime(deps.context) > RECOVERY_RESERVE_MS + STACK_POLL_MS))
            return;
          const status = await raw.stackStatus(ref);
          if (status === null) throw new WindowJournalHold("The marked deployment stack could not be read.");
          if (!inProgress(status)) break;
          pollBudget -= STACK_POLL_MS;
          await raw.sleep(STACK_POLL_MS);
          await journal.current(current);
        }
      }
    }
    const sealed = await recoverSerialWindow(
      raw,
      active,
      {
        execution: authority.execution,
        verify: async (head) => verifyMaintenance(await journal.current(head)),
        verifySigned: async (head, request) => verifyMaintenance(await journal.current(head), { request }),
        async terminal(head, tags, proven) {
          const visible = tags[lease.key];
          const after = active.clock(await active.current(head));
          if (visible !== undefined && (!/^\d+$/.test(visible) || Number(visible) * 1000 > after.lower))
            throw new WindowJournalHold("An unexpired deploy lease still holds the role.");
          for (const [key, value] of Object.entries(tags)) {
            if (
              key.startsWith(WINDOW_TAG_PREFIX) &&
              retained.tags[key] !== value &&
              !(key === lease.key && value === String(lease.until / 1000))
            )
              throw new WindowJournalHold("A deploy marker is outside the displaced inventory.");
          }
          // A marker whose request never started is settled by that proof, not by a token of its own.
          const unstarted = new Map<string, StackOutcome>();
          await closeTerminalBytes(port, raw, retained, async (ref) => {
            for (const claim of head.state.claims) {
              const outcome = await neverStarted(head, claim, tags, ref);
              if (outcome === null) continue;
              unstarted.set(claim.id, outcome);
              return true;
            }
            return false;
          });
          for (const claim of head.state.claims) {
            if (claim.state === "granted" || claim.state === "reconciled") continue;
            // The marker's own terminal token, verified above, settles the claim without a further read.
            const match = retained.pairs.some(([key, value]) => {
              const ref = markerRef(key, value);
              return (
                tags[key] === value &&
                ref?.exact?.owner === scope.install &&
                ref.token &&
                ref.exact.stackId.startsWith(stackArnPrefix(ref)) &&
                claim.target === serialDigest([ref.region, ref.stack]) &&
                writes.newest(ref, claim)
              );
            });
            const outcome =
              unstarted.get(claim.id) ?? (match ? "a completed operation" : await neverStarted(head, claim, tags));
            if (outcome === null)
              throw new WindowJournalHold("The abandoned stack request has no exact terminal proof.");
            proven?.(claim.id, outcome);
          }
        },
        receipt: () => Promise.reject(new WindowJournalHold("Recovery requires an independent inventory.")),
        async sealEmpty(head, displaced, settledAfter) {
          const before = await journal.current(head);
          const expires = Math.ceil(journal.clock(before).upper) + 1_800_000;
          const terminal = windowCloseBytes([
            displaced.version,
            displaced.etag,
            displaced.state.pending,
            retained.tags,
          ]);
          const sealed = await sealRecoveryClose(
            {
              ...port,
              async verify(expected) {
                await verifyMaintenance(expected);
                return { sourceEpoch, expires, settledAfter, terminal };
              },
            },
            before,
            authority.execution,
          );
          return active.current(sealed);
        },
      },
      prior,
    );
    if (waitForClose) await observe(await journal.current(sealed));
  }
  async function maintain({ waitForClose = false } = {}) {
    const current = await journal.read();
    if (!current) throw new WindowJournalHold("The Lambda deployment journal could not be read.");
    await recover(current, waitForClose);
  }
  async function settle() {
    const current = await journal.read();
    if (!current) throw new WindowJournalHold("The Lambda deployment journal could not be read.");
    const { phase, lease } = current.state;
    // Past its lease no approval can finish a seal. Recovery then takes it under a fence of its own.
    if (phase === "sample1" && lease && journal.clock(current).lower < lease.until)
      await completeSealedClose(port, raw, current, authority.execution);
    else await recover(current);
  }
  return {
    journal,
    blobs: port.blobs,
    verify: qualify,
    verifyMaintenance,
    handoff,
    settle,
    maintain,
    async writer() {
      await settle();
      return closeWindowWriter(port, raw, {
        execution: authority.execution,
        ...(deps.nextRun ? { nextRun: deps.nextRun } : {}),
        async verifySession(head) {
          return authority.verify(await journal.current(head), Number.MAX_SAFE_INTEGER);
        },
        async verify(binding) {
          const current = await journal.read();
          const releasedOwner =
            current?.state.phase === "released" &&
            !current.state.baseUpdate &&
            deps.nextRun &&
            binding.run === deps.nextRun.run &&
            binding.plan === deps.nextRun.plan;
          if (
            !current ||
            (!releasedOwner && (current.state.run !== binding.run || current.state.plan !== binding.plan)) ||
            current.state.scope !== binding.scope ||
            current.state.role !== binding.role ||
            binding.owner !== authority.execution
          )
            throw new WindowJournalHold("The Lambda deployment window approval or owner changed.");
          return port.approval({ ...current.state, run: binding.run, plan: binding.plan }, authority.execution);
        },
      });
    },
  };
}
