import { stackSetOf } from "../../footprint/expected.js";
import { type FootprintRow, type InstallInventory, isAwsPlace } from "../../footprint/record.js";
import type { PlanStep } from "../../footprint/uninstall-plan.js";
import { STACK_NAMES } from "../../install/contract.js";

// v0.1.0 makes its steps from the inventory in the approval file, and numbers the organization's work, each member
// stack by its instance's name and Defend's finished acts among them. A customer can return to it part way, so the
// file keeps the inventory from which v0.1.0 makes the steps that were approved. The whole one is kept beside it.
// v0.1.0's final search answers "not read" for a row in any account but its own, so the file has none.

const ORG = `stack:${STACK_NAMES.org}`;
const WATCH_MEMBERS = "wardensec-member";

const elsewhere = ({ place }: Pick<FootprintRow, "place">, account: string) =>
  isAwsPlace(place) && place.account !== account;

function rowForV010(row: FootprintRow, account: string): FootprintRow[] {
  if (row.origin.startsWith("defend:")) return [];
  // v0.1.0 searches this account for a row marked global, and never takes one for the hub's own Defend stack.
  const place = elsewhere(row, account) ? { account, region: "global" } : row.place;
  // The decommission step names the guard policy from this row. v0.1.0 numbers no stack for a row marked not read.
  if (row.origin === ORG) return row.name === "InstallGuardPolicy" ? [{ ...row, place, state: "not_read" }] : [];
  if (!row.origin.startsWith("stack:")) return place === row.place ? [row] : [];
  const name = row.origin.slice("stack:".length);
  const set = stackSetOf(name) ?? name;
  if (name === set && name !== WATCH_MEMBERS && place === row.place) return [row];
  if (set !== STACK_NAMES.memberDefend) return [];
  // Only the StackSet's two steps come from these: with no id, none names a resource of this account.
  return [{ ...row, origin: `stack:${set}`, place: { account, region: "global" }, id: "" }];
}

/** The inventory an approval file keeps, for the account the removal runs in. */
export const inventoryForV010 = (inv: InstallInventory, account: string): InstallInventory => ({
  ...inv,
  rows: inv.rows.flatMap((row) => rowForV010(row, account)),
  drift: {
    missing: inv.drift.missing.filter((row) => !elsewhere(row, account)),
    // No step comes from these, so none has to stand in for its StackSet.
    unexpected: inv.drift.unexpected.flatMap((row) =>
      rowForV010(row, account).filter(({ place }) => place === row.place),
    ),
  },
});

const identity = ({ count: _, usd_month: __, place, ...step }: PlanStep): string =>
  JSON.stringify([
    step,
    place && (isAwsPlace(place) ? [place.account, place.region] : [place.cluster, place.namespace]),
  ]);

/** Whether two plans do the same things under the same numbers, which receipts and progress are kept by. */
export const sameSteps = (a: readonly PlanStep[], b: readonly PlanStep[]): boolean =>
  a.length === b.length && a.every((step, i) => identity(step) === identity(b[i] as PlanStep));
