import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { preGenesisStacks } from "../gate/mode.js";
import { RELEASE_STACK, STACK_NAMES } from "../install/contract.js";
import {
  assertSafeToDetachFuse,
  attachmentRecord,
  CLOCK_SKEW_SECONDS,
  closeWindow,
  completeWindowSet,
  deploymentWindowHosting,
  fuseLast,
  hostingPolicyArns,
  isFusePolicy,
  LEASE_TTL_SECONDS,
  markerRef,
  nonFuseAttachments,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WindowDiagnostic,
  WindowJournalHold,
  type WindowPort,
  WindowSettling,
} from "../install/deploy-window.js";
import { announceWindowSettling } from "../install/deploy-window-caller.js";
import { journalWindowPort, recoverSerialWindow } from "../install/journal-window-port.js";
import { removalArn, removalToken } from "../install/removal-target.js";
import { serialDigest, serialRoleArn } from "../install/serial-window-authority.js";
import { observeRecoveryClose, sealRecoveryClose } from "../install/window-close.js";
import {
  closeManifest,
  packOwnedKeys,
  readWindowCloseEvidence,
  windowCloseBytes,
} from "../install/window-close-wire.js";
import {
  awaitCloseGap,
  closeActiveJournal,
  closeWindowInventory,
  retainedStackWrites,
  retrySettling,
} from "../install/window-close-writer.js";
import { serialStackRequestBytes } from "../install/window-context.js";
import {
  type CloseHead,
  isReceiptClear,
  RECOVERY_PAGE,
  type SerialHead,
  SWEEP_PAGE_RECEIPT,
} from "../install/window-journal.js";
import { noSendProofApplies, type StackOutcome, savedStackSend, stackSendSettled } from "../install/window-no-send.js";
import { readWindowStatus, serialWindowForDiagnostic, settleReceiptClear } from "./window-status.js";
import { TERMINAL_STACK_STATUS, verifySerialTerminal } from "./window-terminal.js";

async function recoveryPolicies(raw: WindowPort, tags: Readonly<Record<string, string>>) {
  // The installation hosting comes from wardensec-base through the port, never from the role tag this
  // check then compares against it: a flipped wardensec:hosting tag must refuse, not select the family.
  return hostingPolicyArns(raw.policyArns, tags, await deploymentWindowHosting(raw));
}

async function verifyTerminal(
  raw: WindowPort,
  marker: string,
  value: string | undefined,
  observed: string[],
  allowedStacks: readonly string[] = [STACK_NAMES.cluster],
) {
  const ref = value === undefined ? null : markerRef(marker, value);
  if (
    !ref ||
    ref.owner !== undefined ||
    ref.exact !== undefined ||
    !ref.token ||
    !allowedStacks.includes(ref.stack) ||
    !/^(?:[a-f0-9]{64}|[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})(?:-retry)?$/.test(ref.token)
  )
    throw new WindowDiagnostic("The marker does not identify a setup stack operation.");
  const { region, stack, token } = ref;
  for (let read = 0; read < 2; read++) {
    const status = await raw.stackStatus(ref);
    if (
      !status ||
      status === "DELETE_COMPLETE" ||
      !TERMINAL_STACK_STATUS.test(status) ||
      (await raw.stackOperation(ref)) !== token
    )
      throw new WindowDiagnostic("The stack is not terminal or its operation token changed. Its marker was retained.");
    observed.push(`${region} ${stack} ${token}: ${status} at ${raw.now()}.`);
  }
}

async function awaitRecoveryPage(raw: WindowPort, journal: Parameters<typeof readWindowStatus>[1]) {
  // The scheduled gate already has the pager grant. Keep waiting after the role is empty so
  // a successful recovery can be followed immediately by an opener or uninstall freeze.
  for (let minute = 0; minute <= 65; minute++) {
    const current = await journal.read();
    if (!current) throw new WindowDiagnostic("The recovery page receipt journal is missing.");
    if (current.state.pending?.target !== RECOVERY_PAGE || current.state.pending.actor !== "journal-recovery") return;
    if ((await raw.roleTags())[SWEEP_PAGE_RECEIPT] === current.state.revision) {
      await journal.acknowledgeRecoveryPage(current);
      return;
    }
    if (minute < 65) await raw.sleep(60_000);
  }
  throw new WindowDiagnostic(
    "The role was cleared. The scheduled gate has not acknowledged the recovery page. Check the sweep and resume recovery.",
  );
}

export async function recoverInstallerWindow(
  raw: WindowPort,
  journal: Parameters<typeof readWindowStatus>[1] & {
    readonly expectedSerial?: SerialHead;
    readonly onReleased?: (head: CloseHead) => void;
  },
  session: string,
  receipt: (observations: string[]) => void,
  confirmEnded?: (message: string, revision: string) => Promise<boolean>,
  report?: (lines: readonly string[]) => void,
) {
  // First-party readback before anything changes: what the journal and the role say holds the window.
  if (report) report((await readWindowStatus(raw, journal)).lines);
  let snapshot: Awaited<ReturnType<typeof journal.read>>;
  try {
    snapshot = await journal.read();
  } catch (error) {
    if (!(error instanceof WindowJournalHold)) throw error;
    const selected = await serialWindowForDiagnostic(raw, journal);
    if (!selected) throw error;
    const { head, estate, port } = selected;
    if (journal.expectedSerial) await estate.journal.current(journal.expectedSerial);
    if (head.state.baseUpdate || head.state.frozen)
      throw new WindowDiagnostic("The deploy role is held by a base update or removal.");
    if (!head.state.lease && !head.state.pending && head.state.phase !== "recovery") return false;
    const execution = randomUUID();
    const close = estate.close && { ...estate.close, inventory: closeWindowInventory(port, estate.close.readRole) };
    const displaced = close && (await close.journal.current(head));
    const observer = async (sealed: NonNullable<typeof displaced>) => {
      if (!close) throw new WindowDiagnostic("The release store's recovery evidence is unreadable.");
      const sample = sealed.state.sample;
      if (!sample || !("kind" in sample)) throw new WindowDiagnostic("The first independent recovery read is missing.");
      await awaitCloseGap(close.journal, sample.first, port.sleep, (until) => announceWindowSettling(port, until));
      const result = await retrySettling(close.journal, port.sleep, () =>
        observeRecoveryClose(
          {
            ...close,
            async verify(expected) {
              const live = await estate.journal.read();
              if (!live || live.version !== expected.version)
                throw new WindowDiagnostic("The recovery journal changed.");
              await estate.verify(live);
            },
            page(committed) {
              receipt([
                `Recovering administrator ${session}.`,
                `An independent recovery closed the abandoned deployment window. Receipt ${committed}.`,
              ]);
              return Promise.resolve();
            },
          },
          sealed,
          randomUUID(),
        ),
      );
      journal.onReleased?.(result.head);
      return result.outcome === "recoveredClosed";
    };
    if (displaced?.state.sample && "kind" in displaced.state.sample) return observer(displaced);
    let requests: readonly string[] = [];
    let knownTags: Readonly<Record<string, string>> | null = null;
    if (close && displaced?.state.manifest) {
      const sealed = await close.blobs.get(displaced.state.manifest);
      const data = parseCanonical(sealed.toString("utf8"));
      if (!data.ok) throw new WindowDiagnostic("The displaced deployment inventory is not canonical.");
      if (Array.isArray(data.value))
        knownTags = Object.fromEntries(readWindowCloseEvidence(closeManifest, data.value)[3]);
      else {
        const manifest = z
          .object({
            tags: z.record(z.string(), z.string()),
            requests: z.array(z.string().regex(/^[0-9a-f]{64}$/)).optional(),
          })
          .parse(data.value);
        knownTags = manifest.tags;
        requests = manifest.requests ?? [];
      }
      packOwnedKeys(Object.keys(knownTags).sort());
    }
    const active = close ? closeActiveJournal(close, true) : estate.journal;
    // A signed handoff must fence exactly the revision whose lease and markers were verified.
    const pinned = journal.expectedSerial ? { ...active, read: () => active.current(head) } : active;
    await recoverSerialWindow(port, pinned, {
      execution,
      attachFuse: true,
      verify: estate.verify,
      async terminal(seen, tags, proven) {
        if (close) {
          const lease = displaced?.state.lease;
          // The displaced lease's own key may also hold the value it wrote at open: a planned renewal that never
          // landed leaves the inventory ahead of the role. Every other window tag must match exactly.
          const ownLease = (key: string, value: string) =>
            lease !== undefined &&
            lease !== null &&
            key === lease.key &&
            seen.state.lease?.key === lease.key &&
            value === String(Math.floor(lease.until / 1000));
          const outside = Object.entries(tags).flatMap(([key, value]) =>
            key.startsWith("wardensec:window:") && knownTags?.[key] !== value && !ownLease(key, value)
              ? [`${key} = ${value} (inventory ${knownTags?.[key] ?? "absent"})`]
              : [],
          );
          if (outside.length)
            throw new WindowDiagnostic(
              `The abandoned deploy window has a tag outside its durable displaced inventory: ${outside.join("; ")}.`,
            );
          const shown = lease ? tags[lease.key] : undefined;
          const visible = shown === undefined ? 0 : Number(shown.split(":", 1)[0]) * 1000;
          if (!Number.isSafeInteger(visible))
            throw new WindowDiagnostic(`The lease tag ${lease?.key} holds ${shown}, which is not an expiry time.`);
          // The server's time after the role read; a journal that moved since `seen` refuses.
          const after = close.journal.clock(await close.journal.current(seen));
          if (visible > after.lower) throw new WindowSettling(visible + 1000);
        }
        const verifyOperation = async (claim: (typeof seen.state.claims)[number]) => {
          const markers = Object.keys(tags).filter((key) => key.startsWith("wardensec:window:stack:"));
          const refs = markers
            .map((key) => markerRef(key, tags[key] ?? ""))
            .filter((ref) => ref && claim.target === serialDigest([ref.region, ref.stack]));
          const missing = Object.entries(knownTags ?? {}).some(([key, value]) => {
            const expected = markerRef(key, value);
            return expected && claim.target === serialDigest([expected.region, expected.stack]) && tags[key] !== value;
          });
          let ref = refs.length === 1 ? refs[0] : null;
          let removal = false;
          let history: readonly string[] | undefined;
          // The stopped release has a distinct retire and delete proof.
          // Match the durable delete request byte for byte before using the newer marker.
          if (close && refs.length === 2) {
            const { scope } = close;
            const update = refs.find((r) => r?.token === `wd-retiring-${scope.install}`);
            const id = update?.exact?.stackId;
            if (
              id &&
              update?.exact?.owner === scope.install &&
              update.stack === RELEASE_STACK &&
              update.region === scope.region &&
              removalArn(id, RELEASE_STACK, scope)
            ) {
              const token = removalToken(id, scope.install);
              const deletion = refs.find((r) => r?.token === token);
              const request = serialStackRequestBytes(scope.region, "DeleteStack", {
                StackName: id,
                ClientRequestToken: token,
                RoleARN: serialRoleArn(scope.account, scope.partition),
              });
              if (
                deletion?.exact?.stackId === id &&
                deletion.exact.owner === scope.install &&
                claim.arn === createHash("sha256").update(id).digest("hex") &&
                (await close.blobs.get(claim.request)).toString("utf8") ===
                  canon({ id: claim.id, ref: deletion, request: request.toString("base64") })
              ) {
                ref = deletion;
                removal = true;
              }
            }
          }
          if (close && refs.length > 1 && !removal) {
            const writes = await retainedStackWrites(close, requests);
            const newest = refs.find((candidate) => candidate && writes.newest(candidate, claim));
            if (
              newest?.token &&
              newest.exact?.owner === close.scope.install &&
              newest.exact.stackId.startsWith(
                `arn:${close.scope.partition}:cloudformation:${newest.region}:${close.scope.account}:stack/${newest.stack}/`,
              )
            ) {
              const tokens = writes.executions(newest);
              if (
                tokens.length === refs.length &&
                new Set(tokens).size === tokens.length &&
                tokens.every((token) =>
                  refs.some(
                    (item) =>
                      item?.token === token &&
                      item.exact?.owner === close.scope.install &&
                      item.exact.stackId === newest.exact?.stackId,
                  ),
                )
              ) {
                ref = newest;
                history = tokens;
              }
            }
          }
          if (
            missing ||
            !ref?.exact ||
            !ref.token ||
            (claim.arn !== null && claim.arn !== createHash("sha256").update(ref.exact.stackId).digest("hex"))
          )
            throw new WindowDiagnostic(
              `Recovery could not verify the exact reserved stack operation: claim ${claim.id}, target ${claim.target}, markers found: ${markers.join(", ") || "none"}.`,
            );
          await verifySerialTerminal(
            port,
            { ...ref, token: ref.token },
            removal,
            history ?? [ref.token],
            journal.deletedStackHistory,
          );
        };
        for (const claim of seen.state.claims) {
          if (claim.state === "granted" || claim.state === "reconciled") continue;
          let outcome: StackOutcome | null = "a completed operation";
          try {
            await verifyOperation(claim);
          } catch (error) {
            // No operation ended under this claim. It is settled only if its own saved request never started one.
            if (
              !(error instanceof WindowDiagnostic) ||
              claim.state !== "submitting" ||
              !close ||
              !knownTags ||
              !port.stackSends
            )
              throw error;
            const sent = savedStackSend(await close.blobs.get(claim.request), claim);
            if (!sent || !noSendProofApplies(sent, knownTags, tags)) throw error;
            outcome = await stackSendSettled(port.stackSends, (ref) => port.stackStatus(ref), sent);
            if (outcome === null) throw error;
          }
          proven?.(claim.id, outcome);
        }
      },
      receipt(seen, first, second) {
        receipt([
          `Recovering administrator ${session}.`,
          `The serial role's two empty inventories read back at journal versions ${first.version} and ${second.version}.`,
        ]);
        return Promise.resolve(serialDigest([seen.state.revision, first.version, second.version]));
      },
      ...(close && displaced
        ? {
            async sealEmpty(head, _old, settledAfter) {
              const before = await close.journal.current(head);
              const sourceEpoch = displaced.state.sample?.sourceEpoch ?? displaced.state.epoch;
              if (!sourceEpoch) throw new WindowDiagnostic("The displaced writer has no verified epoch.");
              const expires = Math.floor(close.journal.clock(before).upper) + 1_800_000;
              await sealRecoveryClose(
                {
                  ...close,
                  async verify(expected) {
                    const fresh = await estate.journal.read();
                    if (!fresh || fresh.version !== expected.version)
                      throw new WindowDiagnostic("The recovery fence changed.");
                    await estate.verify(fresh);
                    return {
                      sourceEpoch,
                      settledAfter,
                      expires,
                      terminal: windowCloseBytes([
                        displaced.version,
                        displaced.etag,
                        displaced.state.pending,
                        knownTags,
                      ]),
                    };
                  },
                },
                before,
                execution,
              );
              const sealed = await estate.journal.read();
              if (!sealed || sealed.state.phase !== "recovery")
                throw new WindowDiagnostic("The recovery sample did not read back.");
              return sealed;
            },
          }
        : {}),
    });
    if (close) {
      const sealed = await close.journal.read();
      if (!sealed) throw new WindowDiagnostic("The independent recovery sample did not read back.");
      return observer(sealed);
    }
    return true;
  }
  if (journal.expectedSerial) throw new WindowJournalHold("The approved serial journal was replaced.");
  const pending = snapshot?.state.pending;
  const tags = await raw.roleTags();
  if (snapshot && pending) {
    if (pending.target === RECOVERY_PAGE && pending.actor === "journal-recovery") {
      await awaitRecoveryPage(raw, journal);
      receipt(["The scheduled gate acknowledged the journal recovery page."]);
      return true;
    }
    if (isReceiptClear(pending)) {
      receipt([`Recovering administrator ${session}.`, await settleReceiptClear(raw, journal, snapshot)]);
      return true;
    }
    const sweepEvidence = (k: string, v: string) =>
      (k === SWEEP_PAGE_RECEIPT && /^[a-f0-9-]{36}$/.test(v)) ||
      (k.startsWith("wardensec:window:orphan:") && v === "reported");
    const evidence = [
      `Reservation by ${pending.actor} for ${pending.action} ${pending.target} at ${new Date(pending.at).toISOString()}. Recovering administrator ${session}.`,
    ];
    if (pending.senderProtocol !== 2) {
      const message = `${evidence[0]} The older journal did not record the originating host. Run warden setup recover --window in a terminal and confirm the originating process has ended. If that process resumes, the hourly sweep or uninstall detaches unowned grants and pages.`;
      if (!confirmEnded || !(await confirmEnded(message, snapshot.state.revision))) throw new WindowDiagnostic(message);
      evidence.push("The operator confirmed the originating process had ended.");
    }
    const target = pending.target.split(",");
    const leases = target.filter((k) => /^wardensec:window:admin:[a-f0-9]{16}$/.test(k));
    const lease = leases[0];
    if (!lease || leases.length !== 1 || !["tag", "untag"].includes(pending.action))
      throw new WindowDiagnostic("The reservation does not identify one installer lease.");
    const record = lease.replace("wardensec:window:", "wardensec:window:targets:");
    const ownsKey = (k: string) => k === lease || k === record || /^wardensec:window:stack:[a-f0-9]{16}$/.test(k);
    if (!target.every(ownsKey)) throw new WindowDiagnostic("The reservation includes unrelated keys.");
    const keys = Object.keys(tags).filter(
      (k) =>
        k.startsWith("wardensec:window:") &&
        !sweepEvidence(k, tags[k] ?? "") &&
        !(k.startsWith("wardensec:window:proof:") && tags[k] === "closed"),
    );
    if (!keys.every(ownsKey) || keys.filter((k) => k.startsWith("wardensec:window:stack:")).length > 1)
      throw new WindowDiagnostic("Another window owns or may own the role.");
    const policies = await recoveryPolicies(raw, tags);
    // An absent record stops recovery, except when the reservation itself is the untag that deleted it.
    const recordDeletedByReservation = pending.action === "untag" && target.includes(record);
    if (!recordDeletedByReservation && tags[record] !== attachmentRecord(policies))
      throw new WindowDiagnostic("The reserved role policy set has changed.");
    const expiry = tags[lease]?.split(":")[0];
    if (expiry !== undefined && !/^\d+$/.test(expiry)) throw new WindowDiagnostic("The lease expiry is unreadable.");
    const deadline =
      Math.max(Number(expiry ?? 0) * 1000, pending.at + LEASE_TTL_SECONDS * 1000) + CLOCK_SKEW_SECONDS * 1000;
    const expired = (now: number) => {
      if (now < deadline) throw new WindowDiagnostic("The reserved lease has not passed its expiry margin.");
    };
    expired(raw.now());
    const onEcs = completeWindowSet(raw.policyArns, policies) === "ecs";
    const stacks = preGenesisStacks(onEcs).map((k) => STACK_NAMES[k as keyof typeof STACK_NAMES]);
    for (const key of keys.filter((k) => k.startsWith("wardensec:window:stack:")))
      await verifyTerminal(raw, key, tags[key], evidence, stacks);
    const unchanged = async () => {
      const latest = await raw.roleTags();
      if (
        Object.keys(tags).length !== Object.keys(latest).length ||
        Object.keys(tags).some((k) => tags[k] !== latest[k])
      )
        throw new WindowDiagnostic("Role tags changed during reservation recovery.");
    };
    await journal.reconcileReservation(
      snapshot,
      expired,
      async (checkFence) => {
        const attached = await nonFuseAttachments(raw, await raw.attachedPolicies(), tags);
        if (
          attached.some((arn) => !policies.includes(arn)) ||
          (attached.length && tags[record] !== attachmentRecord(policies))
        )
          throw new WindowDiagnostic("Reservation recovery cannot establish ownership of all attachments.");
        // Grants first, then fresh readback under the same reservation/fence proving non-fuse grants are empty before any fuse detach.
        const ordered = fuseLast(attached);
        const grants = ordered.filter((arn) => !isFusePolicy(arn));
        const fuses = ordered.filter(isFusePolicy);
        for (const arn of grants) {
          await unchanged();
          await checkFence();
          await raw.detachPolicy(arn);
        }
        if (fuses.length > 0) {
          await unchanged();
          await checkFence();
          await assertSafeToDetachFuse(raw);
          for (const arn of fuses) {
            await unchanged();
            await checkFence();
            await assertSafeToDetachFuse(raw);
            await raw.detachPolicy(arn);
          }
        }
        await unchanged();
        await checkFence();
        if (keys.length) await raw.untagRole(keys);
      },
      async () => {
        const [latest, managed, inline] = await Promise.all([
          raw.roleTags(),
          raw.attachedPolicies(),
          raw.inlinePolicies(),
        ]);
        if (
          (await nonFuseAttachments(raw, managed, latest)).length ||
          inline.length ||
          Object.entries(latest).some(
            ([k, v]) =>
              k.startsWith("wardensec:window:") &&
              !sweepEvidence(k, v) &&
              !(k.startsWith("wardensec:window:proof:") && v === "closed"),
          )
        )
          throw new WindowDiagnostic("The complete role inventory is not empty.");
      },
      (ms) => {
        if (ms >= WINDOW_CLOSURE_SETTLEMENT_MS) announceWindowSettling(raw, raw.now() + ms);
        return raw.sleep(ms);
      },
      (first, second) =>
        receipt([
          ...evidence,
          `Journal recovery verified empty inventories between ${first} and ${second}. Recovery queued an operator page for the scheduled gate. Scheduled policy cleanup is separate.`,
        ]),
    );
    await awaitRecoveryPage(raw, journal);
    return true;
  }
  const markers = Object.keys(tags).filter((key) => key.startsWith("wardensec:window:stack:"));
  const leases = Object.keys(tags).filter((key) => /^wardensec:window:(admin|gate|retire):/.test(key));
  if (!markers.length && !leases.length) return false;
  const marker = markers[0];
  const lease = leases[0];
  if (
    markers.length !== 1 ||
    leases.length !== 1 ||
    !marker ||
    !lease ||
    !/^wardensec:window:admin:[a-f0-9]{16}$/.test(lease)
  )
    throw new WindowDiagnostic("Recovery requires one installer marker and its expired administrator lease.");
  const record = lease.replace("wardensec:window:", "wardensec:window:targets:");
  const keys = [lease, record, marker];
  const expiry = Number(tags[lease]);
  if (
    tags[record] !== attachmentRecord(await recoveryPolicies(raw, tags)) ||
    !/^\d+$/.test(tags[lease] ?? "") ||
    !Number.isSafeInteger(expiry) ||
    Object.keys(tags).some(
      (key) =>
        key.startsWith("wardensec:window:") &&
        !keys.includes(key) &&
        !(key.startsWith("wardensec:window:proof:") && tags[key] === "closed"),
    )
  )
    throw new WindowDiagnostic("The lease or its ownership record is ambiguous.");
  const observed: string[] = [`Administrator ${session}; lease ${lease}, expires ${expiry}.`];
  const same = async () => {
    const current = await raw.roleTags();
    if (
      Object.keys(current).length !== Object.keys(tags).length ||
      Object.keys(tags).some((key) => current[key] !== tags[key])
    )
      throw new WindowDiagnostic("The role tags changed during recovery. Its marker was retained.");
    return current;
  };
  await verifyTerminal(raw, marker, tags[marker], observed);
  if (raw.now() < (expiry + CLOCK_SKEW_SECONDS) * 1000)
    throw new WindowDiagnostic("The lease has not passed the expiry margin.");
  const server = await journal.serverNow();
  if (server === null || server < (expiry + CLOCK_SKEW_SECONDS) * 1000)
    throw new WindowDiagnostic("The journal cannot confirm that the lease expired by the clock margin.");
  await same();
  const policyScope = completeWindowSet(raw.policyArns, await recoveryPolicies(raw, tags));
  if (!policyScope) throw new WindowDiagnostic("Recovery requires a complete hosting policy set.");
  const port = journalWindowPort({ ...raw, policyScope, roleTags: same }, journal);
  const closed = await closeWindow(port, null, { conservative: true, detachOnly: true, retainMarkers: true });
  if (
    !closed.detached ||
    closed.detachFailed ||
    closed.attached ||
    closed.restored ||
    closed.inProgress.length ||
    closed.unread.length ||
    closed.unnamed ||
    closed.liveLeases ||
    closed.outsideScope
  )
    throw new WindowDiagnostic(
      `Detach was not confirmed (${closed.detachError ?? "the role or stack is still held"}). Its marker was retained.`,
    );
  observed.push(`Detach confirmed at ${raw.now()}.`);
  const actor = randomUUID();
  const sample: { firstVersion?: string; firstTime?: number; secondTime?: number } = {};
  const confirm = () =>
    journal.confirmedEmpty(
      raw.now,
      async () => {
        await same();
        const [attached, inline] = await Promise.all([raw.attachedPolicies(), raw.inlinePolicies()]);
        const grants = await nonFuseAttachments(raw, attached, tags);
        if (grants.length || inline.length)
          throw new WindowDiagnostic(
            `Read back ${grants.length} attached and ${inline.length} inline policies at ${raw.now()}. Its marker was retained.`,
          );
        observed.push(`Complete attached and inline policy lists empty at ${raw.now()}.`);
        return true;
      },
      async () => {
        await same();
        await raw.untagRole(keys);
      },
      actor,
      keys.join(","),
      sample,
      () => {
        observed.push(
          `Journal settlement bracket: ${sample.firstTime} to ${sample.secondTime}. Verified marker ${marker} for release.`,
        );
        receipt(observed);
      },
    );
  try {
    await confirm();
  } catch (err) {
    if (!(err instanceof WindowSettling)) throw err;
    announceWindowSettling(raw, err.retryAt);
    await raw.sleep(Math.max(0, err.retryAt - raw.now()));
    await confirm();
  }

  return true;
}
