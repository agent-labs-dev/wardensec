import { SETUP_KEYS_LOST } from "../../model/recovery-words.js";
import { type AdministratorDoor, doorStackOps } from "../doors.js";
import { type GateClient, type Ledger, type LocalStackOps, type SetupTransport, transportFor } from "../gate-client.js";

// A18, a new generation, after genesis: which transport it takes.

export const NEW_GENERATION_ACT = "A18";

/** A18's own transport: the administrator's door, writing only wardensec-hub. */
export type DoorTransport = { readonly kind: "door"; readonly ops: LocalStackOps };
export type ActTransport = SetupTransport | DoorTransport;

/** The transport an act takes: A18 through the administrator's door after genesis, any other as transportFor says. */
export function transportForAct(
  act: { readonly id: string },
  ledger: Ledger,
  opts: {
    aws: Parameters<typeof transportFor>[1]["aws"];
    gate: GateClient | null;
    door: AdministratorDoor | null;
    protectedDeployment?: boolean;
  },
): ActTransport {
  if (act.id !== NEW_GENERATION_ACT) return transportFor(ledger, { aws: opts.aws, gate: opts.gate });
  if (ledger === "pre_genesis") {
    return {
      kind: "refused",
      why: "A18 starts a new approver set of an install that was founded, and this one holds no first signature yet: found it on the first-signature page with its setup words. Nothing was submitted",
    };
  }
  if (ledger !== "genesis") {
    return {
      kind: "refused",
      why: `whether the ledger holds a first signature was not read (${ledger.unread}), and A18 moves only a founded generation. Nothing was submitted`,
    };
  }
  if (opts.protectedDeployment === true) {
    return {
      kind: "refused",
      why: `SETUP_APPLIER_APPROVAL_REQUIRED ${SETUP_KEYS_LOST} A18 submitted nothing`,
    };
  }
  if (opts.door === null) {
    return {
      kind: "refused",
      why: "A18 runs with your own administrator session through its own door, and this build carries none. Nothing was submitted",
    };
  }
  return { kind: "door", ops: doorStackOps(opts.door, "A18") };
}

/**
 * A06c's recovery writes after genesis: the administrator's door, which may change wardensec-gate alone (and
 * src/setup/a06c.ts sets only its AuthorityBucket, only when empty or an older generation of this install).
 */
export function a06cRecoveryOps(
  ledger: Ledger,
  door: AdministratorDoor | null,
  protectedDeployment = false,
): LocalStackOps | null {
  if (ledger !== "genesis" || door === null || protectedDeployment) return null;
  return doorStackOps(door, "A06c");
}
