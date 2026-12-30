import type { InstallInventory } from "../../footprint/record.js";
import type { FrontDoorScope } from "../../footprint/uninstall-plan.js";
import { runtimeAwsCaller } from "../../install/aws-call.js";
import { readStack } from "../../install/context.js";
import { SIGN_IN_STACK, STACK_NAMES } from "../../install/contract.js";
import { callerWindowPort } from "../../install/deploy-window-caller.js";
import { guardedRemovalWindow, type RemovalEvidence, type StackEvidence } from "../../install/removal-evidence.js";
import type { RemovalScope, RemovalTargets } from "../../install/removal-target.js";
import { serialDigest } from "../../install/serial-window-authority.js";
import { captureRemovalTargets, readDeployRole, readStackEvidence } from "../../install/stack-removal.js";
import { frontDoorRun, UNINSTALL_ACTIONS, uninstallPortsOf } from "../../install/uninstall-ports.js";
import { serialAdmissionVersion, sharedAdministratorWindow } from "../../install/window-journal-caller.js";
import { dnsChangeJournal } from "../dns-change-journal.js";
import { edgeLogsKept } from "../edge-words.js";
import type { installedRecords, UninstallEntryDeps } from "../uninstall-entry.js";
import { uninstallCredentials } from "../uninstall-gate.js";
import type { StepRun } from "./execute.js";
import { batchRecorder } from "./local-approval.js";
import { nodeNamesIo } from "./names.js";
import { serialAdminRemovalWindow } from "./serial-removal.js";

/**
 * The front door's removal (`warden edge remove`): the uninstall's own steps for the edge stack, or the address
 * stack and its retained zone, run through the uninstall's ports under the administrator's session, each delete of a
 * stack that runs as Wardensec-Deploy inside its window. Null when the hub or the inventory could not be read.
 */
export function frontDoorRemovalOf(
  d: UninstallEntryDeps,
  recordsOf: typeof installedRecords,
  timeoutMs: number,
): (
  scope: FrontDoorScope,
  approveAddress?: (inventory: InstallInventory, evidence: RemovalEvidence, bucket: string) => void,
) => Promise<{ text: string; outcome: StepRun }[] | null> {
  return async (scope, approveAddress) => {
    const records = await recordsOf("inventory", d).catch(() => null);
    const inventory = await records?.inventory().catch(() => null);
    if (!records || !inventory) return null;
    const { hub } = records;
    const admin = runtimeAwsCaller({
      region: d.region,
      credentials: d.credentials,
      allow: UNINSTALL_ACTIONS,
      ...(d.loader === undefined ? {} : { loader: d.loader }),
      timeoutMs,
    });
    const credentials = uninstallCredentials(d);
    const address = { account: d.account, partition: d.partition, region: d.region, install: inventory.install_id };
    const owned: RemovalScope = { ...address };
    try {
      const base = await readStack(d.readOnly, STACK_NAMES.base, d.region, { conclusive: true });
      if (base && serialAdmissionVersion(base, address)) Object.assign(owned, { deployRoleSuffix: "V2" });
    } catch {
      return null;
    }
    const name = scope === "edge" ? STACK_NAMES.edge : STACK_NAMES.address;
    let targets: RemovalTargets;
    let evidence: RemovalEvidence;
    try {
      targets = await captureRemovalTargets(admin, owned, [name]);
      if (scope === "edge" && targets[name]) {
        // The firewall owner supplies verification evidence. Only the edge stack enters the removal plan.
        const signIn = await captureRemovalTargets(admin, owned, [SIGN_IN_STACK]);
        targets = { ...targets, ...signIn };
        if (signIn[SIGN_IN_STACK] === null) {
          const base = await captureRemovalTargets(admin, owned, [STACK_NAMES.base]);
          if (!base[STACK_NAMES.base]) return null;
          targets = { ...targets, ...base };
        }
      }
      if (
        scope === "address" &&
        targets[name] &&
        inventory.rows.some(
          (row) =>
            row.origin === `stack:${STACK_NAMES.base}` &&
            row.name === "PublicZone" &&
            row.kind === "AWS::Route53::HostedZone",
        )
      ) {
        targets = { ...targets, ...(await captureRemovalTargets(admin, owned, [STACK_NAMES.base])) };
      }
      const stacks: Record<string, StackEvidence> = {};
      for (const [stack, id] of Object.entries(targets)) {
        if (id) stacks[stack] = await readStackEvidence(admin, owned, stack, id);
      }
      evidence = { roleId: await readDeployRole(admin, owned), stacks };
    } catch {
      return null;
    }
    if (scope === "address") approveAddress?.(inventory, evidence, records.edgeLogBucket);
    const details: string[] = [];
    const verifyDeployRole = async () => {
      await readDeployRole(admin, owned, evidence.roleId);
    };
    const raw = callerWindowPort({
      aws: admin,
      account: d.account,
      partition: d.partition,
      now: d.now,
      sleep: d.sleep,
    });
    const window =
      owned.deployRoleSuffix === "V2"
        ? serialAdminRemovalWindow(
            raw,
            admin,
            owned,
            d,
            () => serialDigest([name, JSON.stringify(targets)]),
            () => undefined,
            null,
          )
        : sharedAdministratorWindow(raw, admin, d.account, d.partition, d.region);
    const ports = uninstallPortsOf({
      admin,
      targets,
      removalEvidence: () => evidence,
      dnsChanges: d.journalDir ? dnsChangeJournal(d.journalDir, d.namesIo) : undefined,
      report: (line) => details.push(line),
      verifyDeployRole,
      window: guardedRemovalWindow(window, verifyDeployRole),
      ...owned,
      // The front door's steps reach no retire step.
      retire: () => Promise.reject(new Error("the console endpoint's removal asks the uninstall nothing")),
      credentials,
      ...(d.transport === undefined ? {} : { transport: d.transport }),
      account: d.account,
      region: d.region,
      inventory,
      hub: { outputs: hub.outputs, parameters: hub.parameters },
      decommissionRef: null,
      now: d.now,
      sleep: d.sleep,
      // The zone's delegation withdrawal is journaled here, so a later run can show its NS lifetime has passed.
      ...(d.journalDir === undefined ? {} : { recordBatch: batchRecorder(d.namesIo ?? nodeNamesIo(), d.journalDir) }),
    });
    d.print([edgeLogsKept(records.edgeLogBucket)]);
    const steps = await frontDoorRun(ports, inventory, scope);
    const last = steps.at(-1);
    if (last && typeof last.outcome === "object" && details.length) last.text += ` — ${details.join(" ")}`;
    return steps;
  };
}

/** The console's Uninstall page, from the edge stack's hostname; null when it cannot be read. */
