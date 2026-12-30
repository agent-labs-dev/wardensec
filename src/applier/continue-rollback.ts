import { fold } from "../authority/kernel/fold.js";
import { REGION } from "../authority/kernel/kinds/read.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { applyWindowOf, type GateWindow } from "../gate/apply/window.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import { applierStackScope } from "../install/deployment-intent.js";
import { serialDigest } from "../install/serial-window-authority.js";
import { removalStarted } from "../verifier/removal.js";
import type { ledgerReader } from "./ledger-reader.js";
import { attemptProof, executeRecordedRollback, rollbackAttemptKey, rollbackTarget } from "./rollback.js";

const ACCEPTED = new Set([
  "UPDATE_ROLLBACK_IN_PROGRESS",
  "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
  "UPDATE_ROLLBACK_COMPLETE",
]);

export interface RollbackPorts {
  readonly account: string;
  readonly installId: string;
  readonly homeRegion: string;
  /** The deploy role. The failed update must have run under it. */
  readonly role: string;
  /** The install has the serial deploy window. */
  readonly serial: boolean;
  readonly cfnIn: (region: string) => CloudFormationClient;
  readonly readLedger: ReturnType<typeof ledgerReader>["readLedger"];
  readonly windowOf: (plan: string, verify: () => Promise<boolean>) => Promise<GateWindow>;
  /** One object of the applier's own journal. */
  readonly evidence: (key: string) => Promise<Uint8Array | null>;
  readonly remember: (key: string, bytes: Uint8Array) => Promise<void>;
  readonly sleep: (ms: number) => Promise<void>;
}

/** Continue a failed rollback of an update that this applier sent, to a state that an approval named. */
export async function continueFailedRollback(request: object, ports: RollbackPorts) {
  const { account, installId, homeRegion, role, serial, cfnIn, readLedger, evidence, remember, sleep } = ports;
  const refuse = { ok: false, code: "APPLIER_ROLLBACK_UNPROVEN" } as const;
  if (
    Object.keys(request).length !== 3 ||
    !("stack" in request) ||
    typeof request.stack !== "string" ||
    !("region" in request) ||
    typeof request.region !== "string" ||
    !REGION.test(request.region) ||
    !applierStackScope({ kind: "stack", name: request.stack }, request.region, homeRegion)
  )
    return refuse;
  const scope = { account, region: request.region, stack: request.stack, role };
  const targetCfn = cfnIn(scope.region);
  const founded = async () => {
    const ledger = await readLedger();
    const state = fold(ledger.input, ledger.now);
    return state.status === "folded" && state.degraded === null && state.genesis !== null && !removalStarted(state);
  };
  if (!(await founded().catch(() => false))) return refuse;
  const known = await rollbackTarget(targetCfn, evidence, scope);
  if (known === null) return refuse;
  const plan = serialDigest(["continue-rollback", known.stackId, known.token, known.beforeSha256]);
  const window = await ports.windowOf(plan, founded);
  const execution = await applyWindowOf(window, {
    ...(serial ? { rollbackOwner: installId } : {}),
    canDispatch: founded,
    execute: (stackId, token) =>
      executeRecordedRollback(
        () => remember(rollbackAttemptKey(stackId, token), attemptProof(stackId, known.beforeSha256)),
        founded,
        () =>
          guardedCloudFormationSend({
            operation: "ContinueUpdateRollback",
            target: stackId,
            send: () => targetCfn.continueUpdateRollback(stackId, token, scope.role),
            read: async () => {
              const live = (await targetCfn.describeStacks(scope.stack, null)).items[0];
              return live?.stackId === stackId && ACCEPTED.has(live.stackStatus) ? { accepted: undefined } : null;
            },
            sleep,
          }),
      ),
    async read(ref) {
      const live = (await targetCfn.describeStacks(ref.stack, null)).items[0];
      return live ? { status: live.stackStatus, updated: live.lastUpdatedTime?.getTime() ?? null } : null;
    },
    regionOf: () => scope.region,
  })();
  if (!execution.ok) return refuse;
  try {
    await execution.execute(known.stackId, scope.stack, undefined, async () => {
      const held = await rollbackTarget(targetCfn, evidence, scope);
      if (
        !(await founded()) ||
        held?.stackId !== known.stackId ||
        held.token !== known.token ||
        held.beforeSha256 !== known.beforeSha256
      )
        throw new Error("rollback evidence changed");
    });
    return { ok: true } as const;
  } finally {
    await execution.close();
  }
}
