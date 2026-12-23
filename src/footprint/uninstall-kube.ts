import { expectedFromChart } from "./expected.js";
import type { FootprintRow, InstallInventory, MissingRow } from "./record.js";

export interface ChartIdentity {
  readonly apiVersion: string;
  readonly kind: string;
  readonly name: string;
  readonly namespace: string | null;
  readonly uid: string | null;
}

/** The scanner writes AWS rows. Only the install service's live read supplies the uninstall's chart rows. */
export function withChartInventory(
  inventory: InstallInventory,
  cluster: string,
  objects: readonly ChartIdentity[],
): InstallInventory {
  const expected = expectedFromChart({
    cluster,
    namespace: "wardensec",
    objects: objects.map(({ apiVersion, kind, name, namespace }) => ({
      apiVersion,
      kind,
      metadata: { name, namespace },
    })),
  });
  const rows: FootprintRow[] = [];
  const missing: MissingRow[] = [];
  for (const [i, { match: _match, ...row }] of expected.entries()) {
    const uid = objects[i]?.uid;
    if (uid == null) missing.push(row);
    else rows.push({ ...row, id: uid, state: "present", quarantined: false });
  }
  return mergeChart(inventory, rows, missing);
}

export function replaceChartInventory(inventory: InstallInventory, chart: InstallInventory): InstallInventory {
  return mergeChart(
    inventory,
    chart.rows.filter((r) => r.origin === "chart"),
    chart.drift.missing.filter((r) => r.origin === "chart"),
  );
}

function mergeChart(
  inventory: InstallInventory,
  rows: readonly FootprintRow[],
  missing: readonly MissingRow[],
): InstallInventory {
  return {
    ...inventory,
    rows: [...inventory.rows.filter((r) => r.origin !== "chart"), ...rows],
    drift: {
      ...inventory.drift,
      missing: [...inventory.drift.missing.filter((r) => r.origin !== "chart"), ...missing],
    },
  };
}
