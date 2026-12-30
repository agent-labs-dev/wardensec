import type { WindowPort, WindowReport } from "../install/deploy-window.js";
import {
  ambiguousLeaseReceipt,
  detachFrozenOrphans,
  isOpenWindowReceipt,
  judgeAndExtendHeldWindowFuse,
  nonFuseAttachments,
  windowDeployRoleName,
} from "../install/deploy-window.js";
import {
  journalWindowPort,
  type SerialWriterJournal,
  serialSweepTags,
  sweepSerialWindow,
} from "../install/journal-window-port.js";
import { serialRunId } from "../install/serial-window-authority.js";
import { iamReservation, type SignedIamRequest } from "../install/window-context.js";
import {
  isReceiptClear,
  RECOVERY_PAGE,
  receiptClearDeadline,
  type SerialHead,
  SWEEP_PAGE_RECEIPT,
  type windowJournal,
} from "../install/window-journal.js";
import { closeLeftWindow } from "./apply/window.js";

export function gateWindowMaintenance(
  raw: WindowPort,
  journal: ReturnType<typeof windowJournal>,
  timeLeftMs: () => number,
  report: ((value: WindowReport | null) => void) | undefined,
  page: (message: string) => Promise<void>,
  serial?: SerialWriterJournal,
  verifySerialRole?: (head: SerialHead) => Promise<void>,
  verifySerialSignature?: (head: SerialHead, request: SignedIamRequest | undefined) => Promise<void>,
) {
  const gw = { port: journalWindowPort(raw, journal), timeLeftMs };
  const pageCleanup = async (arns: readonly string[]) =>
    page(
      `The install service found orphaned policies on ${windowDeployRoleName(raw)}. Check their detach results: ${arns.join(", ")}.`,
    );
  async function serialRing(scheduled: boolean) {
    if (!serial) throw new Error("The serial deploy role requires its verified maintenance journal.");
    const head = await serial.read();
    if (!head) throw new Error("The serial deploy journal is unread.");
    await verifySerialRole?.(head);
    const observed = {
      ...raw,
      roleTags: async () => {
        const tags = await raw.roleTags();
        const fresh = await serial.current(head);
        await verifySerialRole?.(fresh);
        // The role's checks can outlast the clock observation: judge the leases by a read taken after them.
        return serialSweepTags(fresh, serial.clock(await serial.current(fresh)).lower, tags);
      },
    };
    const judged = await judgeAndExtendHeldWindowFuse(observed);
    report?.(judged.report);
    if (
      scheduled &&
      !judged.held &&
      (await sweepSerialWindow(raw, serial, pageCleanup, verifySerialRole, verifySerialSignature))
    )
      throw new Error("The scheduled check found an unowned deployment policy and notified the administrator.");
    if (scheduled && judged.report.foreign > 0)
      throw new Error("Deploy-window cleanup requires another complete sweep.");
  }
  // An installer receipt keeps a marked operation protected after sign-in ends.
  // A gate marker without that receipt still follows the existing orphan sweep.
  const installerOwnsWindow = (tags: Readonly<Record<string, string>>) =>
    Object.entries(tags).some(
      ([key, value]) => /^wardensec:window:proof:[0-9a-f]{16}$/.test(key) && isOpenWindowReceipt(value),
    );
  const ring = async (scheduled = false) => {
    if (raw.roleGeneration === "2") return serialRing(scheduled);
    const tags = await raw.roleTags();
    const marked = Object.keys(tags).some((key) => key.startsWith("wardensec:window:stack:"));
    let orphan = false;
    const notify = (arns: readonly string[]) => {
      orphan = true;
      return pageCleanup(arns);
    };
    const detached =
      (scheduled || !marked) && (await detachFrozenOrphans(gw.port, notify, !scheduled || installerOwnsWindow(tags)));
    const result = await closeLeftWindow(gw, notify);
    report?.(detached && result ? { ...result, unleasedAttachment: true, detached: true } : result);
    // Another hosting's window policy is not this sweep's to detach: it fails every run until a read shows it gone.
    if (scheduled && (orphan || !result || result.detachFailed || result.outsideScope))
      throw new Error("Deploy-window cleanup requires another complete sweep.");
  };
  class SweepReceiptMoved extends Error {}
  async function frozenWindow(
    check: boolean | "sweepRetry",
    approvedDefend?: (plan: string) => Promise<"prepare" | "activate" | null>,
  ) {
    // While waiting for the writer, read the journal and lease receipts without repeating scheduled maintenance.
    const sweep = check === true;
    if (raw.roleGeneration === "2") {
      if (!serial) throw new Error("The serial deploy role requires its verified maintenance journal.");
      const record = await serial.read();
      if (!record) throw new Error("The serial deploy journal is unread.");
      if (sweep) await serialRing(true);
      const { phase, lease, pending, run, plan } = record.state;
      if (
        approvedDefend &&
        !sweep &&
        (phase === "opening" || phase === "active" || phase === "sample1") &&
        lease?.key.startsWith("wardensec:window:gate:") &&
        run === serialRunId(plan) &&
        pending?.state !== "unknown" &&
        serial.clock(record).upper < lease.until
      ) {
        const stage = await approvedDefend(plan);
        if (stage) return { stage };
      }
      return record.state.frozen
        ? ("frozen" as const)
        : record.state.pending || record.state.baseUpdate
          ? ("ambiguous" as const)
          : null;
    }
    const record = await journal.read();
    const checkIdleReceipt = async () => {
      const fresh = await journal.read();
      if (fresh?.version !== record?.version || fresh?.state.frozen || fresh?.state.pending)
        throw new SweepReceiptMoved();
    };
    if (record?.state.pending?.target === RECOVERY_PAGE && record.state.pending.actor === "journal-recovery") {
      if (!sweep) return "ambiguous" as const;
      await page(
        "Setup closed an abandoned deployment window after two checks found no work in progress. Check the administrator recovery receipt.",
      );
      await journal.acknowledgeRecoveryPage(record);
      return null;
    }
    const tags = check ? await raw.roleTags() : {};
    const pending = record?.state.pending ? record.state.revision : ambiguousLeaseReceipt(tags, raw.now());
    if (!record?.state.frozen && !pending) {
      // No unresolved write remains: a page receipt from an earlier revision is stale once the role itself
      // reads verified empty (no lease, no marker, no policy), so the sweep clears its own tag.
      if (
        sweep &&
        tags[SWEEP_PAGE_RECEIPT] !== undefined &&
        !Object.keys(tags).some(
          (key) =>
            key.startsWith("wardensec:window:") &&
            key !== SWEEP_PAGE_RECEIPT &&
            !key.startsWith("wardensec:window:proof:"),
        )
      ) {
        const [attached, inline] = await Promise.all([raw.attachedPolicies(), raw.inlinePolicies()]);
        if ((await nonFuseAttachments(raw, attached, tags)).length === 0 && inline.length === 0) {
          try {
            await checkIdleReceipt();
            await iamReservation.run(checkIdleReceipt, () => raw.untagRole([SWEEP_PAGE_RECEIPT]));
          } catch (error) {
            if (!(error instanceof SweepReceiptMoved)) throw error;
          }
        }
      }
      return null;
    }
    // Run token-bound marker judgment and extend the fuse when held, independently of detach/marker writes barred by
    // a frozen or ambiguous journal.
    const judged = sweep ? await judgeAndExtendHeldWindowFuse(raw).catch(() => null) : null;
    if (judged !== null) report?.(judged.report);
    // Under a frozen or ambiguous journal (unresolved pending IAM write), raw orphan cleanup runs outside the journal's
    // settlement fence and must retain the fuse policy until the pending write is reconciled and both managed and
    // inline inventories are verified settled.
    const detached =
      sweep &&
      !judged?.held &&
      (await detachFrozenOrphans(
        raw,
        async (arns) => {
          await page(
            `The deploy-window cleanup found an unowned policy on Wardensec-Deploy. Check the detach result for ${arns.join(", ")}.`,
          );
        },
        installerOwnsWindow(tags),
        true,
      ));
    // While setup's removal of the receipt may still be sent, the receipt is that removal's: a page and receipt written
    // now could be erased by it. Past its send time the reservation pages like any other unresolved write.
    const held = record?.state.pending;
    const removing = !!held && isReceiptClear(held) && raw.now() < receiptClearDeadline(held);
    if (sweep && pending && !removing && tags[SWEEP_PAGE_RECEIPT] !== pending) {
      const receipt = SWEEP_PAGE_RECEIPT;
      const check = async () => {
        const liveTags = await raw.roleTags();
        const fresh = await journal.read();
        const live = fresh?.state.pending;
        const clearLive = !!live && isReceiptClear(live) && raw.now() < receiptClearDeadline(live);
        if (
          fresh?.version !== record?.version ||
          clearLive ||
          (!held && ambiguousLeaseReceipt(liveTags, raw.now()) !== pending)
        )
          throw new SweepReceiptMoved();
        return liveTags[receipt] === pending;
      };
      const tag = async () => {
        if (await check()) return;
        await iamReservation.run(
          async () => {
            await check();
          },
          () => raw.tagRole({ [receipt]: pending }),
        );
      };
      try {
        if (!(await check())) {
          const finish = await journal.reserveSweepPage(pending, raw.now);
          if (finish === "sent") await tag();
          else if (finish !== null) {
            try {
              if (!(await check()))
                await page(
                  "An IAM change is unresolved. The deployment role still has its setup tag. Run warden setup recover --window before resuming.",
                );
            } catch (error) {
              // A failed release can still be reclaimed once the publishing invocation has ended.
              await finish(false).catch(() => undefined);
              throw error;
            }
            // Keep the tag for Setup's readback. A retry can restore it using the durable delivery record.
            await finish(true).finally(tag);
          }
        }
      } catch (error) {
        if (!(error instanceof SweepReceiptMoved)) throw error;
      }
    }
    if (detached)
      throw new Error("The scheduled check found an unowned deployment policy and notified the administrator.");
    return record?.state.frozen ? ("frozen" as const) : ("ambiguous" as const);
  }
  async function sealedPlan() {
    if (!serial) return null;
    const head = await serial.read();
    if (!head) throw new Error("The serial deploy journal is unread.");
    const { phase, run, plan, lease } = head.state;
    return phase === "sample1" && lease?.key.startsWith("wardensec:window:gate:") && run === serialRunId(plan)
      ? plan
      : null;
  }
  return { ring, sweepRing: () => ring(true), frozenWindow, sealedPlan };
}
