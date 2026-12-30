import { expect, it, vi } from "vitest";
import { stateKeys } from "../model/manifest.js";
import { OWN_HEALTH_RULE } from "../model/own-finding.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { ADVISORIES_STALE_CAUSES } from "../rules/selfcodes/index.js";
import { VulnInventoryDoc, VulnViewDoc } from "../vulns/read.js";
import { uncheckedOf } from "./model/verdict-read.js";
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

/** A run that could match nothing, and the 5-minute check's match of it: a valid pair, under this manifest and head. */
function firstMatched(manifestRun = run_id, headHash = "a".repeat(64)) {
  const store = scan();
  const list = "b".repeat(64);
  const chain = {
    last: { seq: 90, sha256: list, at: 1, signers: [], from: "head" },
    snapshotSerial: 1,
    resetSerial: 0,
    lastIssued: "2026-11-12T12:00:00.000Z",
  };
  const held = { delegation: null, snapshotSerial: 1, feedSeq: 90 };
  const objects: Record<string, unknown> = {
    [stateKeys.firstMatchKnowledge(store.scope, run_id as never)]: { v: 1, first_run_at: at, chain, held, guard: [] },
    [stateKeys.firstMatchView(store.scope, run_id as never, list as never)]: view,
  };
  const manifest = { run_id: manifestRun, report_hash: "a".repeat(64), started: at, state: "COMPLETE" };
  const state = {
    ...store,
    getLedgerHead: () => Promise.resolve({ run_id, report_hash: headHash } as never),
    getManifest: () => Promise.resolve(manifest as never),
    getJson: (schema: { parse: (v: unknown) => unknown }, key: string) =>
      Promise.resolve((key in objects ? schema.parse(objects[key]) : null) as never),
  };
  return { read: vulnReaders(state, () => "live", now).vulnsState, detail: vulnDetailReader(state, now) };
}

const UNREAD = { kind: "unread", part: "results", since_ms: now() };

it("does not show a first match when the manifest names another run", async () => {
  await expect(firstMatched().read()).resolves.toMatchObject({ kind: "model" });
  const other = firstMatched("01JB0000000000000000000001");
  await expect(other.read()).resolves.toEqual(UNREAD);
  await expect(other.detail.resource(handle)).rejects.toThrow("scan record mismatch");
});

it("does not show a first match when the ledger head names another report", async () => {
  await expect(firstMatched().read()).resolves.toMatchObject({ kind: "model" });
  const other = firstMatched(run_id, "c".repeat(64));
  await expect(other.read()).resolves.toEqual(UNREAD);
  await expect(other.detail.resource(handle)).rejects.toThrow("scan record mismatch");
});

it("counts software as compared after the first signature only on a first match that verifies", async () => {
  const board = dashboardInput();
  const [sample] = board.findings;
  const { title } = ADVISORIES_STALE_CAUSES.first_signature;
  const waits = { ...sample, rule_id: OWN_HEALTH_RULE, title, state: "BASELINE", resources: [] } as typeof sample;
  const gaps = async (read: ReturnType<typeof firstMatched>["read"], signed = true) =>
    uncheckedOf({ ...board, findings: [waits as NonNullable<typeof waits>] }, null, { signed, match: await read() })
      .gaps.filter((g) => g.key === "software")
      .map((g) => g.href);
  expect(await gaps(firstMatched().read)).toEqual([]);
  expect(await gaps(firstMatched("01JB0000000000000000000001").read)).toEqual(["/runs#run-now"]);
  expect(await gaps(firstMatched(run_id, "c".repeat(64)).read)).toEqual(["/runs#run-now"]);
  expect(await gaps(firstMatched().read, false)).toEqual(["/genesis"]);
});
