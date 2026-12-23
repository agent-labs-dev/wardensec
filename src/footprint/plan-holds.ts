import { z } from "zod";
import { defendOn } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { isDefendClusterStack, type RemovalTargets } from "../install/removal-target.js";
import { type DefendEntry, loadLedger, openTranches, parseStoredEntry } from "../verifier/ledger.js";
import { type DefendStore, ledgerKey } from "../verifier/store.js";
import type { InstallInventory } from "./record.js";

export async function planHolds(
  state: FoldState | null,
  inventory: InstallInventory | null,
  count: () => Promise<number | null>,
  targets?: RemovalTargets,
) {
  if (!state || state.degraded !== null) return null;
  const absent = targets
    ? defendStacksAbsent(targets)
    : inventory !== null &&
      !inventory.unread.some((gap) => gap.source === "stack") &&
      !inventory.rows.some((row) => row.origin === "stack:wardensec-defend");
  const canProveEmpty =
    absent &&
    (targets === undefined ? state.defend.on === null && state.defend.off_by === null : neverEnabledDefend(state));
  try {
    const live = await count();
    if (live === 0 && canProveEmpty) return { on: false, live_items: 0 };
    return live !== null && Number.isSafeInteger(live) && live >= 0 ? { on: defendOn(state), live_items: live } : null;
  } catch (error) {
    if (canProveEmpty) return { on: false, live_items: 0 };
    throw error;
  }
}

export function defendStacksAbsent(targets: RemovalTargets): boolean {
  return targets["wardensec-defend"] === null && defendExecutorsAbsent(targets);
}

export function defendExecutorsAbsent(targets: RemovalTargets): boolean {
  return (
    targets["wardensec-member-defend"] === null &&
    !Object.keys(targets).some((name) => isDefendClusterStack(name) && targets[name] !== null)
  );
}

// A preparation can allocate a network but cannot install a verifier. Require the
// kernel's explicit preparation evidence for every effective enable, including older ones.
export function neverEnabledDefend(state: FoldState): boolean {
  const enabled =
    state.decisions?.filter(
      (d) => d.kind === "defend.enable" && (d.status === "applied" || d.status === "ended" || d.status === "lapsed"),
    ) ?? [];
  return (
    state.degraded === null &&
    state.install?.generation === 1 &&
    state.epoch === 1 &&
    state.genesis_defend?.effective !== true &&
    enabled.every(
      (d) =>
        d.source === "hub" &&
        d.cls === "defend" &&
        d.status === "applied" &&
        Number.isSafeInteger(d.defend_preparation_expires_ms) &&
        d.defend_activation_expires_ms === undefined,
    ) &&
    (state.defend.on === null || (enabled.length > 0 && enabled.at(-1)?.body_sha256 === state.defend.on.by)) &&
    state.defend.off_by === null
  );
}

/**
 * Defend's live items, and each plan tranche taken and not yet done, whose next step the verifier's recovery may still
 * start (ledger.ts openTranches): both are held. Null when the ledger is not whole.
 */
export async function defendHeldCount(ledger: DefendStore): Promise<number | null> {
  const loaded = await loadLedger(ledger);
  if (!loaded.ok) return null;
  const entries: DefendEntry[] = [];
  for (let seq = 0; seq <= (loaded.state.tip?.seq ?? -1); seq++) {
    const stored = await ledger.read(ledgerKey(seq));
    if (stored.state !== "present") return null;
    entries.push(parseStoredEntry(stored.text, seq));
  }
  return loaded.state.active.size + openTranches(entries).length;
}

/** An applied enable or a previous disable requires a verified count, even while Defend is off. */
export async function readPlanHolds(
  state: FoldState,
  ledger: DefendStore,
  inventory: InstallInventory,
  targets?: RemovalTargets,
) {
  const held = await planHolds(state, inventory, () => defendHeldCount(ledger), targets);
  if (!held?.live_items) return held;
  // The count above always decides the hold. Display only actions from a stable head that
  // agrees with the verified count. A plan cursor has no accepted act for the undo printer.
  const before = await ledger.readHead();
  if (before.state !== "present" || (await defendHeldCount(ledger)) !== held.live_items) return held;
  const head = z
    .object({
      seq: z.number().int().nonnegative(),
      active: z.array(z.object({ act12: z.string().regex(/^[a-f0-9]{12}$/), action: z.string() })),
    })
    .parse(JSON.parse(before.text));
  if (head.active.length > held.live_items || (await ledger.read(ledgerKey(head.seq + 1))).state !== "absent")
    return held;
  const accepted = new Set<string>();
  const ids = new Set(head.active.map((a) => a.act12));
  for (let seq = head.seq; seq >= 0 && accepted.size < ids.size; seq--) {
    const row = await ledger.read(ledgerKey(seq));
    if (row.state !== "present") return held;
    const entry = z.object({ kind: z.string(), act: z.string().nullish() }).parse(JSON.parse(row.text));
    if (entry.kind === "accepted" && entry.act && ids.has(entry.act)) accepted.add(entry.act);
  }
  const after = await ledger.readHead();
  if (after.state !== "present" || after.versionId !== before.versionId) return held;
  return { ...held, acts: head.active.map(({ act12, action }) => ({ act12, action, plan: !accepted.has(act12) })) };
}
