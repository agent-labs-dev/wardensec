import { randomUUID } from "node:crypto";
import { z } from "zod";
import { type AwsCaller, callAllListed } from "../../install/aws-call.js";
import { RELEASE_STACK } from "../../install/contract.js";
import {
  markerKey,
  markerValue,
  type WindowHosting,
  WindowJournalHold,
  type WindowPort,
} from "../../install/deploy-window.js";
import { announceWindowSettling, callerWindowPort } from "../../install/deploy-window-caller.js";
import { removalArn, removalToken } from "../../install/removal-target.js";
import type { SerialEstate } from "../../install/serial-window-authority.js";
import { releaseRemovalEvents } from "../../install/stack-removal.js";
import { CLOSE_MARGIN_MS, type Closing } from "../../install/window-close.js";
import { decodeInitialVersion, WINDOW_CLOSE_GAP_MS } from "../../install/window-close-wire.js";
import {
  awaitCloseGap,
  closeWindowInventory,
  closeWindowWriter,
  completeSealedClose,
  retrySettling,
} from "../../install/window-close-writer.js";
import type { CloseHead, SerialBinding, SerialHead } from "../../install/window-journal.js";
import {
  callerFuseLock,
  callerWindowJournal,
  readSerialRoleIdentity,
  readSerialWindowEstate,
  serialAdmissionVersion,
} from "../../install/window-journal-caller.js";

import { recoverInstallerWindow } from "../recover-window.js";
import { TERMINAL_STACK_STATUS } from "../window-terminal.js";

const StackEvents = z.object({
  NextToken: z.string().min(1).optional(),
  StackEvents: z.array(
    z.object({
      StackId: z.string(),
      ClientRequestToken: z.string().optional(),
      ResourceType: z.string(),
      PhysicalResourceId: z.string().optional(),
      LogicalResourceId: z.string(),
      ResourceStatus: z.string(),
    }),
  ),
});

export async function setupStackHistory(
  aws: AwsCaller,
  region: string,
  stack: string,
  id: string,
  tokens: readonly string[],
  afterDelete = false,
) {
  const history = await callAllListed(
    aws,
    "cloudformation",
    "DescribeStackEvents",
    { StackName: id },
    StackEvents,
    "StackEvents",
    { region, maxPages: 100 },
  );
  const events = history.StackEvents;
  let start = 0;
  if (afterDelete) {
    // The console's delete may have no client token. Only skip that one completed
    // deletion on the exact ARN. A different update between it and our claim stops recovery.
    const latest = events[0];
    if (
      !latest ||
      latest.StackId !== id ||
      latest.PhysicalResourceId !== id ||
      latest.LogicalResourceId !== stack ||
      latest.ResourceType !== "AWS::CloudFormation::Stack" ||
      latest.ResourceStatus !== "DELETE_COMPLETE" ||
      latest.ClientRequestToken === tokens[0]
    )
      return false;
    for (const event of events) {
      if (event.ClientRequestToken !== latest.ClientRequestToken) break;
      if (event.StackId !== id || !event.ResourceStatus.startsWith("DELETE_")) return false;
      start++;
    }
  }
  let index = 0;
  for (const event of events.slice(start)) {
    if (event.StackId !== id) return false;
    if (index && event.ClientRequestToken === tokens[index - 1]) continue;
    if (
      event.ClientRequestToken !== tokens[index] ||
      event.ResourceType !== "AWS::CloudFormation::Stack" ||
      event.PhysicalResourceId !== id ||
      event.LogicalResourceId !== stack ||
      (index === 0
        ? !TERMINAL_STACK_STATUS.test(event.ResourceStatus) ||
          (afterDelete && event.ResourceStatus === "DELETE_COMPLETE")
        : !["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(event.ResourceStatus))
    )
      return false;
    if (++index === tokens.length) return true;
  }
  return false;
}

export function setupHistoryReader(
  aws: AwsCaller,
  install: string,
  afterDelete = false,
): NonNullable<WindowPort["stackHistory"]> {
  return async (ref, tokens) =>
    ref.exact?.owner === install &&
    setupStackHistory(aws, ref.region, ref.stack, ref.exact.stackId, tokens, afterDelete);
}

export interface SerialSetupApproval {
  /** For scheduling alone. The writer still authenticates the session on every journal change. */
  readonly deadline?: number;
  readonly execution?: string;
  readonly stoppedRelease?: string | null;
  readonly recoverExpired?: true;
  readonly run: string;
  readonly plan: string;
  readonly identity: string;
  verify(): Promise<{ readonly issued?: number; readonly expires: number; readonly approvalExpires: number }>;
}

export function canResumeSealedClose({ sample, lease }: SerialHead["state"] | CloseHead["state"], upper: number) {
  return (
    sample?.first != null &&
    !!lease &&
    Math.max(upper, sample.first + WINDOW_CLOSE_GAP_MS) + CLOSE_MARGIN_MS < lease.until
  );
}

export async function setupSerialWindow(
  aws: AwsCaller,
  scope: SerialEstate,
  raw: WindowPort,
  approval: SerialSetupApproval,
) {
  const estate = await readSerialWindowEstate(aws, scope);
  const found = estate?.close;
  if (!estate || !found || !serialAdmissionVersion(estate.base, scope))
    throw new WindowJournalHold("Setup could not verify its admitted protocol-3 deploy role.");
  const observed = await found.journal.read();
  if (!observed) throw new WindowJournalHold("Setup could not authenticate the deployment journal clock.");
  const sessionObservedAt = found.journal.clock(observed).lower;
  const readRole = () => readSerialRoleIdentity(aws, scope.account, scope.partition);
  const lock = callerFuseLock(aws, scope.account, scope.install, scope.region);
  const selected = callerWindowPort({
    aws,
    account: scope.account,
    partition: scope.partition,
    roleGeneration: "2",
    now: raw.now,
    sleep: raw.sleep,
    random: raw.random,
    ...(raw.settling ? { settling: raw.settling } : {}),
  });
  // The base stack's Hosting cannot change under an admitted journal. Only a read that established it is kept.
  let hosting: WindowHosting | undefined;
  const rolePort = {
    ...selected,
    fuse: { ...selected.fuse, lock, lockNow: selected.now, lockSleep: selected.sleep },
    installationHosting: async () => {
      hosting ??= (await selected.installationHosting?.()) ?? undefined;
      return hosting ?? null;
    },
  };
  /**
   * The approval, the session, the admitted base and the physical role, each read once and side by side. `state` is
   * the journal the caller has just read and reads again before it uses the answer: that version brackets every fact.
   */
  const authorize = async (
    state: Pick<SerialHead["state"], "plan" | "run" | "scope" | "role" | "initialVersion"> & {
      readonly phase: string;
      readonly baseUpdate?: unknown;
    },
    binding: Pick<SerialBinding, "run" | "plan">,
  ) => {
    const ours = (named: Pick<SerialBinding, "run" | "plan">) =>
      named.plan === approval.plan && named.run === approval.run;
    if (!ours(state) && !(state.phase === "released" && !state.baseUpdate && ours(binding)))
      throw new WindowJournalHold("Setup's approved run or its deploy-window journal changed.");
    const reading = readRole();
    const [session, role] = await Promise.all([approval.verify(), reading, estate.verify({ state }, reading)]);
    // The first authenticated read also supplies a conservative start for an already-issued SSO session.
    const issued = session.issued ?? sessionObservedAt;
    return {
      kind: "expiring-session" as const,
      ...session,
      issued,
      ...role,
      id: approval.identity,
      iamHost: "iam.amazonaws.com",
    };
  };
  const port: Closing = {
    ...found,
    scope,
    inventory: closeWindowInventory(rolePort, readRole),
    approval: (state) => authorize({ ...state, initialVersion: decodeInitialVersion(state.initialVersion) }, state),
  };
  const execution = approval.execution ?? randomUUID();
  // Stopped removal has its own ordered proof for retiring and deleting the release.
  const id = approval.stoppedRelease;
  const closingPort: WindowPort = !id
    ? {
        ...rolePort,
        stackHistory: setupHistoryReader(aws, scope.install),
      }
    : {
        ...rolePort,
        async stackOperation(ref) {
          const newest = await rolePort.stackOperation(ref);
          if (
            ref.stack !== RELEASE_STACK ||
            ref.region !== scope.region ||
            ref.exact?.stackId !== id ||
            ref.exact.owner !== scope.install ||
            !removalArn(id, RELEASE_STACK, scope) ||
            !("token" in ref) ||
            ref.token !== `wd-retiring-${scope.install}` ||
            newest !== removalToken(id, scope.install)
          )
            return newest;
          const update = { ...ref, token: ref.token };
          const deletion = { ...ref, token: newest };
          const tags = await rolePort.roleTags();
          if (
            tags[markerKey(update)] !== markerValue(update) ||
            tags[markerKey(deletion)] !== markerValue(deletion) ||
            (await rolePort.stackStatus(deletion)) !== "DELETE_COMPLETE"
          )
            throw new WindowJournalHold("The release removal could not verify its paired operations.");
          return releaseRemovalEvents(aws, scope, id, update.token, deletion.token);
        },
      };
  const recoverExpired = async (idle: SerialHead) => {
    const { journal } = estate;
    const approved = await port.approval((await found.journal.current(idle)).state, execution);
    const verify = async (seen: SerialHead) => {
      const current = await port.approval((await found.journal.current(seen)).state, execution);
      const { lower, upper } = journal.clock(await journal.current(seen));
      const reserve = CLOSE_MARGIN_MS + (seen.version === idle.version ? WINDOW_CLOSE_GAP_MS : 0);
      if (
        !current.id ||
        !Number.isSafeInteger(current.issued) ||
        current.issued < 0 ||
        current.issued > lower ||
        current.issued !== approved.issued ||
        !Number.isSafeInteger(current.expires) ||
        !Number.isSafeInteger(current.approvalExpires) ||
        upper + reserve >= Math.min(current.expires, current.approvalExpires)
      )
        throw new WindowJournalHold("Renew your AWS sign-in before resuming deploy window recovery.");
    };
    // The recovery handle alone can advance a sealed journal. Pin both the displaced version
    // and the independent observer's exact release before the normal idle handoff.
    let released: CloseHead | undefined;
    const recovered = await recoverInstallerWindow(
      closingPort,
      {
        ...callerWindowJournal(aws, scope.account, scope.install, scope.region),
        expectedSerial: idle,
        serialEstate: async () => ({ ...estate, verify }),
        onReleased: (head) => {
          released = head;
        },
      },
      approval.identity,
      () => undefined,
    );
    if (!recovered || !released) throw new WindowJournalHold("Setup could not verify the recovery receipt.");
    return journal.current(released);
  };
  async function finishSealed(sealed: CloseHead, closer: string) {
    const first = sealed.state.sample?.first;
    if (first === undefined || !canResumeSealedClose(sealed.state, port.journal.clock(sealed).upper))
      throw new WindowJournalHold(
        "The sealed deploy window has insufficient lease time. Run warden setup recover --window.",
      );
    await awaitCloseGap(port.journal, first, selected.sleep, (until) => announceWindowSettling(rolePort, until));
    await retrySettling(port.journal, selected.sleep, () => completeSealedClose(port, rolePort, sealed, closer));
  }
  return {
    ...rolePort,
    /** Closes a window an interrupted run of this approval left. One that can still be live stops with its end time. */
    async recoverExpired(window: WindowPort) {
      const head = await port.journal.read();
      if (!head || ["admitted", "released"].includes(head.state.phase)) return;
      await (await window.openingPort?.())?.serialWindow?.now();
    },
    async openingPort() {
      const head = await port.journal.read();
      if (!head) throw new WindowJournalHold("Setup's protocol-3 deploy window is unreadable.");
      if (head.state.phase === "sample1" && (!approval.recoverExpired || head.state.owner === execution))
        await finishSealed(head, execution);
      return closeWindowWriter(port, closingPort, {
        execution,
        nextRun: { run: approval.run, plan: approval.plan },
        ...(approval.recoverExpired ? { recoverExpired } : {}),
        async verify(binding, seen) {
          const current = seen ?? (await estate.journal.read());
          if (
            !current ||
            binding.owner !== execution ||
            binding.plan !== approval.plan ||
            binding.run !== approval.run ||
            binding.role !== current.state.role ||
            binding.scope !== current.state.scope
          )
            throw new WindowJournalHold("Setup's approved deployment write no longer has its exact scope.");
          return authorize(current.state, binding);
        },
        afterSeal: (sealed) => finishSealed(sealed, randomUUID()),
      });
    },
  } satisfies WindowPort;
}
