import { expect, it, vi } from "vitest";
import { VulnInventoryDoc, VulnViewDoc } from "../vulns/read.js";
import { vulnHeld } from "./pages/vuln-read.js";
import type { RequestContext } from "./types.js";
import { vulnDetailReader, vulnReaders } from "./vulns-readers.js";

const run_id = "01JB0000000000000000000000";
const at = "2026-11-12T15:50:00.000Z";
const handle = "e/111111111111";
const now = () => Date.parse(at);
const view = VulnViewDoc.parse({
  v: 1,
  run_id,
  at,
  matches_sha256: "c".repeat(64),
  view: { items: [], code: [], cells: [], blind: [{ row: "suppressed", eid: handle, reach: false }] },
});

function scan(inventoryRun = run_id) {
  const head = { run_id, report_hash: "a".repeat(64) };
  const inventory = VulnInventoryDoc.parse({ v: 1, run_id: inventoryRun, at, release_sha256: null, inventory: [] });
  return {
    scope: "wardensec" as never,
    getLedgerHead: () => Promise.resolve(head as never),
    getManifest: () =>
      Promise.resolve({ ...head, started: at, state: "COMPLETE", knowledge: { source: "feed" } } as never),
    getJson: (schema: unknown) =>
      Promise.resolve((schema === VulnViewDoc ? view : schema === VulnInventoryDoc ? inventory : null) as never),
    getFindings: vi.fn(() => Promise.resolve(null)),
  };
}

it("reports an inventory for a different run as a failed read", async () => {
  const detail = vulnDetailReader(scan("01JB0000000000000000000001"), now);
  await expect(detail.products()).rejects.toThrow("inventory could not be read");
  await expect(detail.resource(handle)).resolves.toMatchObject({ handle, account: "" });
});

it("reads the finding board and ledger once on the resource page and skips them for status only", async () => {
  const store = scan();
  const fold = vi.fn(() => Promise.reject(new Error("ledger unread")));
  const readers = vulnReaders(store, () => "live", now, undefined, undefined, fold);
  const ctx = { deps: readers as RequestContext["deps"], now: new Date(at) };
  expect(await vulnHeld(ctx)).toBeNull();
  expect(store.getFindings).not.toHaveBeenCalled();
  expect(fold).not.toHaveBeenCalled();
  await expect(vulnDetailReader(store, now, fold).resource(handle)).resolves.toMatchObject({
    handle,
    exceptions_unread: true,
  });
  expect(store.getFindings).toHaveBeenCalledExactlyOnceWith(run_id);
  expect(fold).toHaveBeenCalledTimes(1);
  await readers.vulns();
  expect(store.getFindings).toHaveBeenCalledTimes(2);
  expect(fold).toHaveBeenCalledTimes(2);
});
