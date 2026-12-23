import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { seal } from "../authority/kernel/seal.js";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig } from "../config/load.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { ledgerStreamName, type RunChainBlock, type RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import {
  BUCKET,
  FAKE_INGEST_BASE,
  type FakeBucket,
  type FakeLogGroup,
  fakeBucket,
  fakeLogGroup,
  INSTANCE,
  ledgerFor,
  manifestFor,
  RUN_A,
  RUN_B,
  RUN_C,
  silentLog,
  snapshotFor,
} from "../state/__fixtures__/fakes.js";
import { canonicalJson, linkChain, reportHash } from "../state/chain.js";
import { objectsListBytes, type RunObjectEntry, sealRun } from "../state/rc.js";
import { StateStore, ulidTimeMs } from "../state/s3.js";
import { LEDGER_RETENTION_DAYS, type StoredObjectStat, type WalkNow } from "../state/verify.js";
import { ACCOUNT, INSTANCE as LEDGER_INSTANCE, type Ledger } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import { actKey, estate, foldNow } from "../testing/defend-authority.js";
import { rosterOf } from "../verifier/authority.js";
import { letterDraft } from "../witness/courier/letter.js";
import { defendLedger } from "./__fixtures__/defend-ledger.js";
import { type Command, parseArgv } from "./args.js";
import { foldSnapshot, snapshotAt } from "./authority.js";
import { COMMANDS } from "./commands.js";
import { dispatch } from "./dispatch.js";
import type { CommandContext } from "./types.js";
import { KERNEL_SEAL_WORDS, makeVerifyCommand, type VerifyDeps } from "./verify.js";
import { anchorJudgeFrom } from "./verify-defend.js";

// `warden verify` is what an auditor runs: the bucket and the analyst role, no estate read, no egress, no write.
// Its exit code is the whole point — a hole in the history must not exit 0 with a reassuring sentence.

const RUNS: RunId[] = [RUN_A, RUN_B, RUN_C];

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list (as verify-defend.test.ts).
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

async function chain(store: StateStore, breakAt: RunId | null = null) {
  let prev: string | null = null;
  for (const run of RUNS) {
    const report = reportHash([]);
    const link = linkChain(prev as never, report, run);
    const prevHash = run === breakAt ? GENESIS_CHAIN_HASH : link.prev_chain_hash;
    await store.putManifest(
      manifestFor(run, {
        prev_chain_hash: prevHash,
        report_hash: report,
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
    );
    prev = linkChain(prevHash as never, report, run).chain_hash;
  }
}

function harness() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const paths = makeEstate({});
  const config = loadConfig({ paths, env: {}, needs: { policy: true } });
  const out: string[] = [];
  const verify = makeVerifyCommand({ store: () => store });
  const run = () =>
    verify({
      command: { name: "verify" },
      config,
      log: createObsLogger({ level: "silent" }),
      paths,
      env: {},
      stdout: (s) => void out.push(s),
    } satisfies CommandContext);
  return { bucket, store, run, text: () => out.join("") };
}

describe("warden verify", () => {
  it("leads with the chain verdict, prints what it read, and exits 0", async () => {
    const h = harness();
    await chain(h.store);
    expect(await h.run()).toEqual({ kind: "exit", code: 0 });
    expect(h.text()).toMatch(/^The run chain verifies /);
    const text = h.text();
    expect(text).toContain("verifies from the first run in this bucket (3 links)");
    expect(text).toContain(`oldest ${RUN_A}`);
    expect(text).toContain(`newest ${RUN_C}`);
    expect(text).toContain("read 3 of 3 listed manifests");
    expect(text).toContain("first signature asserted");
    expect(text).toContain(`s3://${BUCKET}/`);
  });

  // A run that wrote its manifest and stopped before the ledger recorded it forks the chain; the run after it chained
  // from the ledger head and named it in `set_aside`. The auditor sees it stepped over and named, and exit 0.
  it("steps over a run the next run set aside, names it, and exits 0", async () => {
    const h = harness();
    const report = reportHash([]);
    const stub = { report_hash: report, baseline_run_id: null, baseline_status: "NONE" as const };
    const a = linkChain(null as never, report, RUN_A);
    await h.store.putManifest(manifestFor(RUN_A, { ...stub, prev_chain_hash: a.prev_chain_hash }));
    await h.store.putManifest(manifestFor(RUN_B, { ...stub, prev_chain_hash: a.chain_hash }));
    await h.store.putManifest(manifestFor(RUN_C, { ...stub, prev_chain_hash: a.chain_hash, set_aside: [RUN_B] }));
    expect(await h.run()).toEqual({ kind: "exit", code: 0 });
    const text = h.text();
    expect(text).toContain("verifies from the first run in this bucket (2 links)");
    expect(text).toContain(
      `set aside: ${stateKeys.manifest(INSTANCE, RUN_B)} — the run stopped before the ledger recorded it`,
    );
  });

  it("names the break, points at the runbook, refuses to call it proof of tampering, and exits 1", async () => {
    const h = harness();
    await chain(h.store, RUN_C);
    expect(await h.run()).toEqual({ kind: "exit", code: 1 });
    const text = h.text();
    expect(text).toContain(`BREAK at ${RUN_C}: prev_link`);
    expect(text).toContain("runbooks/R-01.md");
    expect(text).toContain("not proof of tampering by itself");
  });

  // The reassuring-sentence failure: the walk that stopped at a hole still verified what it read, and exiting 0 on
  // that would hand an auditor a pass over a history with a piece missing.
  it("exits 1 when a listed manifest could not be read, even though what it read verified", async () => {
    const h = harness();
    await chain(h.store);
    h.bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_B), new Uint8Array(Buffer.from("{", "utf8")));
    expect(await h.run()).toEqual({ kind: "exit", code: 1 });
    const text = h.text();
    expect(text).toContain(`unreadable: ${stateKeys.manifest(INSTANCE, RUN_B)}`);
    expect(text).toContain("list-object-versions");
    expect(text).toContain("first signature not reached");
  });

  // The same failure one step further out. A run whose post record did not write has a manifest and nothing else, so
  // one delete marker takes its only key out of the listing and the run is not in `listRuns()` at all — the walk
  // cannot call it unreadable, and what is left chains perfectly. An auditor got "verifies from the first run in this
  // bucket" and exit 0 over a history with its newest run removed. The ledger head is the record that still names it.
  it("exits 1 when the ledger records a run the bucket lists nothing of", async () => {
    const h = harness();
    await chain(h.store);
    await h.store.putLedgerHead(ledgerFor(RUN_C, GENESIS_CHAIN_HASH));
    h.bucket.objects.delete(stateKeys.manifest(INSTANCE, RUN_C));
    expect((await h.store.listRuns()).map((r) => r.run_id)).toEqual([RUN_B, RUN_A]);

    expect(await h.run()).toEqual({ kind: "exit", code: 1 });
    const text = h.text();
    expect(text).toContain(`not listed: runs/${RUN_C}.*`);
    expect(text).toContain("the ledger records this run and the bucket lists none of its objects");
    expect(text).toContain("list-object-versions");
  });

  // And the object that reads, parses and is the wrong one: a manifest under a key that is not its own run id.
  it("exits 1 when a manifest's payload names a run other than its key", async () => {
    const h = harness();
    await chain(h.store);
    const moved = h.bucket.objects.get(stateKeys.manifest(INSTANCE, RUN_B));
    h.bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_C), moved as Uint8Array);
    expect(await h.run()).toEqual({ kind: "exit", code: 1 });
    expect(h.text()).toContain(`BREAK at ${RUN_C}: key_identity`);
    expect(h.text()).toContain("names a different run");
  });
});

// ---------------------------------------------------------------------------------------------------------------
// `warden verify --ledger` and `--expect-seal`. The ledger walk reads what
// AWS recorded: every run stream, in the order AWS ingested the records, both chains, each sealed objects list and
// every object it names. A seal copied from a letter, a copy from outside the hub, is held against it.

const DAY = 24 * 60 * 60 * 1000;
const T_A = FAKE_INGEST_BASE;
const NOW: WalkNow = { early: T_A + 10 * DAY, late: T_A + 10 * DAY };
const SPOOL_KEY = (run: RunId) => `tails/${run}-${run}.json.gz`;

// A stand-in for the kernel's seal(): six words of ten bits each from the first 60 bits of the hash. The real word
// list is the authority kernel's; this one only has to be a function of the hash.
const LETTERS = "abcdefghijklmnopqrstuvwxyz";
function fakeSeal(hash: string): string[] {
  const bits = BigInt(`0x${hash.slice(0, 15)}`);
  return Array.from({ length: 6 }, (_, i) => {
    const n = Number((bits >> BigInt(50 - i * 10)) & 1023n);
    return `w${LETTERS[Math.floor(n / 26) % 26]}${LETTERS[n % 26]}`;
  });
}

interface Sealed {
  run: RunId;
  record: RunLedgerRecord;
  ingested: number;
  snapshotKey: string;
}

interface LedgerRig {
  bucket: FakeBucket;
  store: StateStore;
  group: FakeLogGroup;
  spool: Map<string, StoredObjectStat>;
  sealed: Sealed[];
  run: (command: Extract<Command, { name: "verify" }>, deps?: Partial<VerifyDeps>) => Promise<unknown>;
  text: () => string;
}

function streamOf(run: RunId): string {
  return `${INSTANCE}/${run}`;
}

function land(group: FakeLogGroup, run: RunId, record: RunLedgerRecord, ingestionTime: number): void {
  const name = streamOf(run);
  const events = group.streams.get(name) ?? [];
  const stamps = group.stamps.get(name) ?? [];
  stamps[events.length] = { timestamp: T_A, ingestionTime };
  events.push(canonicalJson(record));
  group.streams.set(name, events);
  group.stamps.set(name, stamps);
}

// Three full runs, each a manifest, a snapshot and (optionally) one spool object, each objects list stored and each
// record sealed over it, landed an hour apart from T_A. The manifests chain too, so the manifest walk verifies.
// With `setAside`, two more runs follow: RUN_X wrote its manifest and stopped before the ledger recorded it, and
// RUN_D chained past it from RUN_C and named it in its manifest's set_aside, as a run after a crash does.
const RUN_X: RunId = "01J9Q800000000000000000001";
const RUN_D: RunId = "01J9Q800000000000000000002";

async function ledgerRig(options: { spool?: boolean; setAside?: boolean } = {}): Promise<LedgerRig> {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const group = fakeLogGroup();
  const spool = new Map<string, StoredObjectStat>();
  const sealed: Sealed[] = [];
  const report = reportHash([]);
  let prev: string = GENESIS_CHAIN_HASH;
  let prevRc: RunChainBlock | null = null;
  const runs = options.setAside === true ? [...RUNS, RUN_X, RUN_D] : RUNS;
  for (const [i, run] of runs.entries()) {
    if (run === RUN_X) {
      await store.putManifest(
        manifestFor(run, {
          prev_chain_hash: prev,
          report_hash: report,
          baseline_run_id: null,
          baseline_status: "NONE",
        }),
      );
      continue;
    }
    const listed: RunObjectEntry[] = [];
    const sink = (o: { key: string; sha256: string; bytes: number }) => void listed.push({ ...o });
    await store.putManifest(
      manifestFor(run, {
        prev_chain_hash: prev,
        report_hash: report,
        baseline_run_id: null,
        baseline_status: "NONE",
        ...(run === RUN_D ? { set_aside: [RUN_X] } : {}),
      }),
      sink,
    );
    await store.putSnapshot(snapshotFor(run), sink);
    if (options.spool === true) {
      const bytes = Buffer.from(`tail of ${run}`, "utf8");
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      listed.push({ key: SPOOL_KEY(run), sha256, bytes: bytes.byteLength, bucket: "spool" });
      spool.set(SPOOL_KEY(run), { bytes: bytes.byteLength, sha256 });
    }
    const list = objectsListBytes(listed);
    await store.putObjectsList(run, list);
    const record: RunLedgerRecord = sealRun(ledgerFor(run, prev as never, {}, report), list, prevRc);
    const ingested = T_A + i * 3_600_000;
    land(group, run, record, ingested);
    sealed.push({ run, record, ingested, snapshotKey: stateKeys.snapshot(INSTANCE, run) });
    prev = record.chain_hash;
    prevRc = record.rc ?? null;
  }
  const paths = makeEstate({});
  const config = loadConfig({ paths, env: {}, needs: { policy: true } });
  const out: string[] = [];
  const run = (command: Extract<Command, { name: "verify" }>, deps: Partial<VerifyDeps> = {}) =>
    makeVerifyCommand({
      store: () => store,
      logs: () => group.client,
      now: () => NOW,
      seal: fakeSeal,
      spool: async (key) => spool.get(key) ?? null,
      ...deps,
    })({
      command,
      config,
      log: createObsLogger({ level: "silent" }),
      paths,
      env: {},
      stdout: (s) => void out.push(s),
    } satisfies CommandContext);
  return { bucket, store, group, spool, sealed, run, text: () => out.join("") };
}

function sealedAt(rig: LedgerRig, run: RunId): Sealed {
  const s = rig.sealed.find((x) => x.run === run);
  if (s === undefined) throw new Error(`no sealed run ${run}`);
  return s;
}

function rcHash(s: Sealed): string {
  if (s.record.rc === undefined) throw new Error("unsealed");
  return s.record.rc.hash;
}

const LEDGER = { name: "verify", ledger: true } as const;

describe("warden verify --ledger", () => {
  it("walks every run stream from the first signature in ingestion order, checks every listed object, and exits 0", async () => {
    const rig = await ledgerRig();
    expect(await rig.run(LEDGER)).toEqual({ kind: "exit", code: 0 });
    const text = rig.text();
    expect(text).toContain("verifies from the first run in this bucket (3 links)");
    expect(text).toContain(
      "full: 3 records in ingestion order, 3 sealed, from the first signature (3 streams listed) · verified",
    );
    expect(text).toContain("objects: 6 listed, 6 checked, 0 expired, 0 unread");
    expect(text).toContain("log: no records (0 streams listed) · empty");
    expect(text).toContain("ledger outcome: verified");
    // Nothing claims more than it read: the statements this build cannot check are said to be unchecked.
    expect(text).not.toMatch(/Watchdog|not checked by this build/);
  });

  // The writer chooses `timestamp` and the stream name; AWS chooses `ingestionTime`. Here every timestamp and name
  // reads in honest order, and AWS ingested run A's record after run B's: the walk follows AWS and breaks on order.
  it("orders records by ingestion time, never by name or the writer's timestamp", async () => {
    const rig = await ledgerRig();
    const a = sealedAt(rig, RUN_A);
    rig.group.streams.delete(streamOf(RUN_A));
    rig.group.stamps.delete(streamOf(RUN_A));
    land(rig.group, RUN_A, a.record, sealedAt(rig, RUN_B).ingested + 1000);
    expect(await rig.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    const text = rig.text();
    expect(text).toContain(`BREAK at ${RUN_A}: chain_hash order`);
    expect(text).toContain("ledger outcome: break");
    expect(text).toContain("runbooks/R-run-forged.md");
  });

  it("breaks on a stream that holds a later record with other bytes", async () => {
    const rig = await ledgerRig();
    const b = sealedAt(rig, RUN_B);
    land(rig.group, RUN_B, { ...b.record, state: "DEGRADED" }, b.ingested + 1000);
    expect(await rig.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(rig.text()).toContain(
      `BREAK at ${RUN_B}: the stream holds a later record with other bytes (LEDGER_REWRITE)`,
    );
  });

  it("breaks on a listed object that holds a second version or other bytes", async () => {
    const twice = await ledgerRig();
    twice.bucket.noncurrent.set(sealedAt(twice, RUN_B).snapshotKey, 1);
    expect(await twice.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(twice.text()).toContain(
      `BREAK at ${RUN_B}: ${sealedAt(twice, RUN_B).snapshotKey} the key holds more than one version`,
    );
    expect(twice.text()).toContain("ledger outcome: break");

    const changed = await ledgerRig();
    changed.bucket.putGzJson(sealedAt(changed, RUN_C).snapshotKey, { other: true });
    expect(await changed.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(changed.text()).toContain(
      `BREAK at ${RUN_C}: ${sealedAt(changed, RUN_C).snapshotKey} the stored SHA-256 is not the listed one`,
    );
  });

  // a log run's counters file lives under the instance's obs/counters/log/, outside the log profile's prefix. It is
  // listed and sealed like any other run object, so the auditor checks it like one.
  it("checks a log run's counters file, which sits outside the log profile's prefix", async () => {
    async function withLogRun(rig: LedgerRig) {
      const scope = { instance_id: INSTANCE, profile: "log" as const };
      const logStore = rig.store.withProfile("log");
      const listed: RunObjectEntry[] = [];
      const sink = (o: { key: string; sha256: string; bytes: number }) => void listed.push({ ...o });
      const report = reportHash([]);
      await logStore.putManifest(
        manifestFor(RUN_A, {
          profile: "log",
          prev_chain_hash: GENESIS_CHAIN_HASH,
          report_hash: report,
          baseline_run_id: null,
          baseline_status: "NONE",
        }),
        sink,
      );
      const countersKey = stateKeys.counters(scope, RUN_A);
      await rig.store.putBytesOnce(countersKey, Buffer.from('{"v":1}', "utf8"), "application/json", sink);
      const list = objectsListBytes(listed);
      await logStore.putObjectsList(RUN_A, list);
      const record = sealRun(ledgerFor(RUN_A, GENESIS_CHAIN_HASH, { profile: "log" }, report), list, null);
      const name = ledgerStreamName(INSTANCE, RUN_A, "log");
      rig.group.streams.set(name, [canonicalJson(record)]);
      rig.group.stamps.set(name, [{ timestamp: T_A, ingestionTime: T_A + 60_000 }]);
      return countersKey;
    }

    const rig = await ledgerRig();
    const countersKey = await withLogRun(rig);
    expect(countersKey).toBe(`wardensec/${INSTANCE}/obs/counters/log/${RUN_A}.json`);
    expect(await rig.run(LEDGER)).toEqual({ kind: "exit", code: 0 });
    expect(rig.text()).toContain("objects: 2 listed, 2 checked, 0 expired, 0 unread");

    const changed = await ledgerRig();
    const key = await withLogRun(changed);
    changed.bucket.objects.set(key, Buffer.from('{"v":2}', "utf8"));
    expect(await changed.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(changed.text()).toContain(`BREAK at ${RUN_A}: ${key} the stored SHA-256 is not the listed one`);
  });

  it("calls a delete-marked object or a missing objects list a hole, and exits 1", async () => {
    const hidden = await ledgerRig();
    const key = sealedAt(hidden, RUN_A).snapshotKey;
    hidden.bucket.objects.delete(key);
    hidden.bucket.deleteMarkers.add(key);
    expect(await hidden.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(hidden.text()).toContain(`HOLE at ${RUN_A}: ${key} a delete marker hides the listed object`);
    expect(hidden.text()).toContain("ledger outcome: hole");

    const listless = await ledgerRig();
    listless.bucket.objects.delete(stateKeys.objects(INSTANCE, RUN_B));
    expect(await listless.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(listless.text()).toContain(
      `HOLE at ${RUN_B}: the record is sealed over an objects list the bucket does not hold`,
    );
  });

  // A version listing that fails for a non-refusal fault leaves every state object unread and fails with a hole; a
  // refused version listing stops with that refusal and prints no verdict.
  it("reports every state object unread on a non-refusal version-listing failure, and stops without a verdict on refusal", async () => {
    const fault = await ledgerRig();
    fault.bucket.failVersions = new Error("socket hang up");
    expect(await fault.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(fault.text()).toContain("objects: 6 listed, 0 checked, 0 expired, 6 unread");
    expect(fault.text()).toContain("ledger outcome: hole");

    const rig = await ledgerRig();
    const denied = Object.assign(new Error("AccessDenied"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403 },
    });
    let listVersionsCalled = false;
    let getBytesAfterList = 0;
    const realList = rig.store.listVersions.bind(rig.store);
    vi.spyOn(rig.store, "listVersions").mockImplementation(async (...args) => {
      listVersionsCalled = true;
      return await realList(...args);
    });
    const realGetBytes = rig.store.getBytes.bind(rig.store);
    const getBytes = vi.spyOn(rig.store, "getBytes").mockImplementation((...args) => {
      if (listVersionsCalled) getBytesAfterList += 1;
      return realGetBytes(...args);
    });
    const headChecksum = vi.spyOn(rig.store, "headChecksum");
    rig.bucket.failVersions = denied;
    await expect(rig.run(LEDGER)).rejects.toBe(denied);
    expect(rig.text()).toBe("");
    expect(listVersionsCalled).toBe(true);
    expect(getBytesAfterList).toBe(0);
    expect(getBytes.mock.calls.some(([key]) => key.endsWith(".objects.json"))).toBe(false);
    expect(headChecksum).not.toHaveBeenCalled();
  });

  // On a non-full profile (log), refusing the outside counters prefix listVersions also stops before getBytes/headChecksum.
  it("stops before getBytes and headChecksum when a profile's outside listVersions is refused", async () => {
    const rig = await ledgerRig();
    const scope = { instance_id: INSTANCE, profile: "log" as const };
    const logStore = rig.store.withProfile("log");
    const listed: RunObjectEntry[] = [];
    const sink = (o: { key: string; sha256: string; bytes: number }) => void listed.push({ ...o });
    const report = reportHash([]);
    await logStore.putManifest(
      manifestFor(RUN_A, {
        profile: "log",
        prev_chain_hash: GENESIS_CHAIN_HASH,
        report_hash: report,
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
      sink,
    );
    await rig.store.putBytesOnce(
      stateKeys.counters(scope, RUN_A),
      Buffer.from('{"v":1}', "utf8"),
      "application/json",
      sink,
    );
    const list = objectsListBytes(listed);
    await logStore.putObjectsList(RUN_A, list);
    const record = sealRun(ledgerFor(RUN_A, GENESIS_CHAIN_HASH, { profile: "log" }, report), list, null);
    const name = ledgerStreamName(INSTANCE, RUN_A, "log");
    rig.group.streams.set(name, [canonicalJson(record)]);
    rig.group.stamps.set(name, [{ timestamp: T_A, ingestionTime: T_A + 60_000 }]);

    const denied = Object.assign(new Error("AccessDenied"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403 },
    });
    const countersPrefix = stateKeys.countersDir(scope);
    const realListVersions = rig.store.listVersions.bind(rig.store);
    vi.spyOn(rig.store, "listVersions").mockImplementation(async (maxPages, under) => {
      if (under === countersPrefix) throw denied;
      return await realListVersions(maxPages, under);
    });
    const logObjectsKey = stateKeys.objects(scope, RUN_A);
    const countersKey = stateKeys.counters(scope, RUN_A);
    const protoGetBytes = vi.spyOn(StateStore.prototype, "getBytes");
    const protoHeadChecksum = vi.spyOn(StateStore.prototype, "headChecksum");
    try {
      await expect(rig.run(LEDGER)).rejects.toBe(denied);
      expect(rig.text()).toBe("");
      expect(protoGetBytes.mock.calls.some(([key]) => key === logObjectsKey)).toBe(false);
      expect(protoHeadChecksum.mock.calls.some(([key]) => key === countersKey)).toBe(false);
    } finally {
      protoGetBytes.mockRestore();
      protoHeadChecksum.mockRestore();
    }
  });

  // A refused read of one recorded object stops with that refusal and prints no verdict line.
  it("ends a walk that hit a refused object read with that refusal and prints no verdict", async () => {
    const rig = await ledgerRig();
    const denied = Object.assign(new Error("AccessDenied"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403 },
    });
    const list = stateKeys.objects(INSTANCE, RUN_B);
    rig.bucket.failGet = (key) => (key === list ? denied : null);
    await expect(rig.run(LEDGER)).rejects.toBe(denied);
    expect(rig.text()).toBe("");
    const other = await ledgerRig();
    const broken = new Error("socket hang up");
    other.bucket.failGet = (key) => (key === list ? broken : null);
    expect(await other.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
  });

  it("refuses a denied listVersions even when objects.json is [] and never prints verified", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const group = fakeLogGroup();
    const empty = objectsListBytes([]);
    const report = reportHash([]);
    await store.putManifest(
      manifestFor(RUN_A, {
        prev_chain_hash: GENESIS_CHAIN_HASH,
        report_hash: report,
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
    );
    await store.putObjectsList(RUN_A, empty);
    const record: RunLedgerRecord = sealRun(ledgerFor(RUN_A, GENESIS_CHAIN_HASH as never, {}, report), empty, null);
    land(group, RUN_A, record, T_A);
    const denied = Object.assign(new Error("AccessDenied"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403 },
    });
    bucket.failVersions = denied;
    const paths = makeEstate({});
    const config = loadConfig({ paths, env: {}, needs: { policy: true } });
    const out: string[] = [];
    const cmd = makeVerifyCommand({
      store: () => store,
      logs: () => group.client,
      now: () => NOW,
      seal: fakeSeal,
    });
    await expect(
      cmd({
        command: LEDGER,
        config,
        log: createObsLogger({ level: "silent" }),
        paths,
        env: {},
        stdout: (s) => void out.push(s),
      }),
    ).rejects.toBe(denied);
    expect(out.join("")).toBe("");
    const dOut: string[] = [];
    const dErr: string[] = [];
    expect(
      await dispatch(["verify", "--ledger"], {
        paths,
        env: {},
        log: createObsLogger({ level: "silent" }),
        stdout: (s) => void dOut.push(s),
        stderr: (s) => void dErr.push(s),
        commands: { ...COMMANDS, verify: cmd },
      }),
    ).toBe(ExitCode.FAILED);
    expect(dOut.join("")).toBe("");
    expect(dErr.join("")).toContain("STATE_READ_REFUSED");
    expect(dErr.join("")).not.toContain("verified");
  });

  it("stops with ExpiredToken mid-chain without printing any verdict to stdout", async () => {
    const rig = await ledgerRig();
    const expired = Object.assign(new Error("ExpiredToken"), {
      name: "ExpiredToken",
      $metadata: { httpStatusCode: 400 },
    });
    const manifestB = stateKeys.manifest(INSTANCE, RUN_B);
    rig.bucket.failGet = (key) => (key === manifestB ? expired : null);
    await expect(rig.run({ name: "verify" })).rejects.toBe(expired);
    expect(rig.text()).toBe("");
    const paths = makeEstate({});
    const dOut: string[] = [];
    const dErr: string[] = [];
    expect(
      await dispatch(["verify", "--chain"], {
        paths,
        env: {},
        log: createObsLogger({ level: "silent" }),
        stdout: (s) => void dOut.push(s),
        stderr: (s) => void dErr.push(s),
        commands: {
          ...COMMANDS,
          verify: makeVerifyCommand({ store: () => rig.store, logs: () => rig.group.client, now: () => NOW }),
        },
      }),
    ).toBe(ExitCode.CONFIG_INVALID);
    expect(dOut.join("")).toBe("");
    expect(dErr.join("")).toContain("SESSION_UNUSABLE: This AWS session has expired");
  });

  // OBSERVABILITY-FIT 1.5 row: the spool bucket expires its objects by lifecycle, so a spool object past its retention
  // is gone on purpose. It is reported `expired`, never `hole`, and the walk still verifies.
  it("reports a spool object past its retention as expired, never as a hole", async () => {
    const rig = await ledgerRig({ spool: true });
    rig.spool.clear();
    const later: WalkNow = { early: T_A + 31 * DAY, late: T_A + 31 * DAY };
    expect(await rig.run(LEDGER, { now: () => later })).toEqual({ kind: "exit", code: 0 });
    const text = rig.text();
    expect(text).toContain("objects: 9 listed, 6 checked, 3 expired, 0 unread");
    expect(text).toContain("expired: 3 spool objects are gone after their retention, as the spool's lifecycle intends");
    expect(text).toContain("ledger outcome: verified");
    expect(text).not.toMatch(/hole/i);

    // The same with no spool bucket named at all: past retention there is nothing to read.
    const unnamed = await ledgerRig({ spool: true });
    expect(await unnamed.run(LEDGER, { now: () => later, spool: undefined })).toEqual({ kind: "exit", code: 0 });
    expect(unnamed.text()).toContain("3 expired");
    expect(unnamed.text()).not.toMatch(/hole/i);
  });

  it("calls a spool object gone inside its retention a hole, and checks one that is there", async () => {
    const gone = await ledgerRig({ spool: true });
    gone.spool.delete(SPOOL_KEY(RUN_C));
    expect(await gone.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(gone.text()).toContain(`HOLE at ${RUN_C}: ${SPOOL_KEY(RUN_C)} no object under the listed key`);

    const present = await ledgerRig({ spool: true });
    expect(await present.run(LEDGER)).toEqual({ kind: "exit", code: 0 });
    expect(present.text()).toContain("objects: 9 listed, 9 checked, 0 expired, 0 unread");

    const changed = await ledgerRig({ spool: true });
    changed.spool.set(SPOOL_KEY(RUN_A), { bytes: 1, sha256: "f".repeat(64) });
    expect(await changed.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(changed.text()).toContain(`BREAK at ${RUN_A}: ${SPOOL_KEY(RUN_A)} the stored SHA-256 is not the listed one`);
  });

  it("says a spool object inside its retention was not read when no spool bucket is named, and does not pass", async () => {
    const rig = await ledgerRig({ spool: true });
    expect(await rig.run(LEDGER, { spool: undefined })).toEqual({ kind: "exit", code: 1 });
    expect(rig.text()).toContain("objects: 9 listed, 6 checked, 0 expired, 3 unread");
    expect(rig.text()).toContain("ledger outcome: hole");
  });

  // The ledger group keeps 400 days. An install older than that does not hold its first record, and that is the
  // retention working; a young first record whose predecessor is gone is a hole.
  it("starts inside the retention when the oldest record is that old, and calls a young cut a hole", async () => {
    const old = await ledgerRig();
    old.group.streams.delete(streamOf(RUN_A));
    const aged: WalkNow = { early: T_A + 395 * DAY, late: T_A + 395 * DAY };
    expect(await old.run(LEDGER, { now: () => aged })).toEqual({ kind: "exit", code: 0 });
    expect(old.text()).toContain("full: 2 records in ingestion order, 2 sealed, from inside the retention");
    expect(old.text()).toContain(`the oldest record held, ${RUN_B}, is old enough that the records before it left`);

    const young = await ledgerRig();
    young.group.streams.delete(streamOf(RUN_A));
    expect(await young.run(LEDGER)).toEqual({ kind: "exit", code: 1 });
    expect(young.text()).toContain(`HOLE: the oldest record held, ${RUN_B}, does not chain from the first signature`);
    expect(young.text()).toContain("ledger outcome: hole");
  });

  // The bucket's listing and the ledger are held against each other. A ledger group deleted and recreated empty, or
  // config naming the wrong group, reads as `empty` on its own; with the manifests beside it, every run the bucket
  // lists inside the ledger's retention is a run the ledger should hold.
  const YOUNG: WalkNow = { early: ulidTimeMs(RUN_C) + DAY, late: ulidTimeMs(RUN_C) + DAY };

  it("calls an empty ledger beside a bucket of sealed runs a hole naming each run, and exits 1", async () => {
    const rig = await ledgerRig();
    rig.group.streams.clear();
    rig.group.stamps.clear();
    expect(await rig.run(LEDGER, { now: () => YOUNG })).toEqual({ kind: "exit", code: 1 });
    const text = rig.text();
    for (const run of RUNS)
      expect(text).toContain(`HOLE at ${run}: the bucket lists this run and the ledger holds no record of it`);
    expect(text).toContain("ledger outcome: hole");
    expect(text).not.toContain("ledger outcome: empty");
  });

  it("names a listed run the ledger lost at its newest end, which the chain alone cannot see", async () => {
    const rig = await ledgerRig();
    rig.group.streams.delete(streamOf(RUN_C));
    rig.group.stamps.delete(streamOf(RUN_C));
    expect(await rig.run(LEDGER, { now: () => YOUNG })).toEqual({ kind: "exit", code: 1 });
    expect(rig.text()).toContain(`HOLE at ${RUN_C}: the bucket lists this run and the ledger holds no record of it`);
    expect(rig.text()).toContain("ledger outcome: hole");
  });

  it("expects no record of a listed run older than the ledger's retention, and none of a run set aside", async () => {
    // Past the retention: the group removed it, as it should.
    const old = await ledgerRig();
    old.group.streams.clear();
    old.group.stamps.clear();
    const aged: WalkNow = { early: ulidTimeMs(RUN_C) + 395 * DAY, late: ulidTimeMs(RUN_C) + 395 * DAY };
    expect(await old.run(LEDGER, { now: () => aged })).toEqual({ kind: "exit", code: 0 });
    expect(old.text()).toContain("ledger outcome: empty");
  });

  it("expects no record of a run a later run set aside: it stopped before the ledger recorded it", async () => {
    const rig = await ledgerRig({ setAside: true });
    const now: WalkNow = { early: ulidTimeMs(RUN_D) + DAY, late: ulidTimeMs(RUN_D) + DAY };
    expect(await rig.run(LEDGER, { now: () => now })).toEqual({ kind: "exit", code: 0 });
    const text = rig.text();
    expect(text).toContain(`set aside: ${stateKeys.manifest(INSTANCE, RUN_X)}`);
    expect(text).toContain("full: 4 records in ingestion order, 4 sealed, from the first signature");
    expect(text).not.toContain(`HOLE at ${RUN_X}`);
    expect(text).toContain("ledger outcome: verified");
  });

  it("holds LEDGER_RETENTION_DAYS equal to the ledger group's retention in the hub template", () => {
    const yaml = readFileSync(new URL("../../infra/cloudformation/wardensec-hub.yaml", import.meta.url), "utf8");
    const block = /\n {2}LedgerLogGroup:\n(?: {4,}.*\n)+/.exec(yaml)?.[0] ?? "";
    expect(block).toContain(`RetentionInDays: ${LEDGER_RETENTION_DAYS}`);
  });
});

describe("warden verify --expect-seal", () => {
  it("verifies a head copied from a daily letter, with the kernel's own seal words", async () => {
    const rig = await ledgerRig();
    const head = seal(rcHash(sealedAt(rig, RUN_C)));
    const letter = letterDraft({
      runs: null,
      findings: null,
      unread_scopes: null,
      chain: { full: { count: 3, seal: head?.words.join(" ") ?? "" }, log: null },
      authority: null,
      license: [],
      delivery: null,
      assurance: null,
    });
    const line = letter.lines.join(" ");
    const m = /Chain: full #(\d+) ((?:[a-z]+ ){5}[a-z]+)\./.exec(line);
    expect(m).not.toBeNull();
    const command = parseArgv(["verify", "--ledger", "--expect-seal", `${m?.[1]}:"${m?.[2]}"`]);
    if (command.name !== "verify") throw new Error("not verify");
    expect(await rig.run(command, { seal: KERNEL_SEAL_WORDS })).toEqual({ kind: "exit", code: 0 });
    expect(rig.text()).toContain(`letter: #3 "${m?.[2]}" matches full run ${RUN_C}, record #3`);
    expect(rig.text()).toContain("ledger outcome: verified");
  });

  it("matches the seal a letter carries at its count", async () => {
    const rig = await ledgerRig();
    const words = fakeSeal(rcHash(sealedAt(rig, RUN_C)));
    expect(await rig.run({ ...LEDGER, expect_seal: { count: 3, words } })).toEqual({ kind: "exit", code: 0 });
    expect(rig.text()).toContain(`letter: #3 "${words.join(" ")}" matches full run ${RUN_C}, record #3`);
  });

  it("is differs_from_letter when the words or the count do not match a record here", async () => {
    const rig = await ledgerRig();
    const words = fakeSeal(rcHash(sealedAt(rig, RUN_C)));
    expect(await rig.run({ ...LEDGER, expect_seal: { count: 2, words } })).toEqual({ kind: "exit", code: 1 });
    expect(rig.text()).toContain(
      `DIFFERS FROM LETTER: no record in this ledger carries the seal #2 "${words.join(" ")}" at #2`,
    );
    expect(rig.text()).toContain("ledger outcome: differs_from_letter");

    // The head a letter named is gone from the ledger: someone cut the newest run, and what is left verifies.
    const cut = await ledgerRig();
    const head = fakeSeal(rcHash(sealedAt(cut, RUN_C)));
    cut.group.streams.delete(streamOf(RUN_C));
    expect(await cut.run({ ...LEDGER, expect_seal: { count: 3, words: head } })).toEqual({ kind: "exit", code: 1 });
    expect(cut.text()).toContain("full: 2 records in ingestion order, 2 sealed, from the first signature");
    expect(cut.text()).toContain("ledger outcome: differs_from_letter");
  });

  it("refuses --expect-seal when it has no seal word list, before reading anything", async () => {
    const rig = await ledgerRig();
    await expect(
      rig.run({ ...LEDGER, expect_seal: { count: 1, words: ["a", "b", "c", "d", "e", "f"] } }, { seal: undefined }),
    ).rejects.toThrow(UsageError);
    expect(rig.text()).toBe("");
  });
});

describe("verify arguments", () => {
  it("parses --ledger and --expect-seal, and refuses malformed ones", () => {
    expect(parseArgv(["verify"])).toEqual({ name: "verify" });
    // --chain names the same walk: the form the launcher hands the deployed entry.
    expect(parseArgv(["verify", "--chain"])).toEqual({ name: "verify" });
    expect(() => parseArgv(["verify", "--chain", "--ledger"])).toThrow(/no other flag/);
    expect(() => parseArgv(["verify", "--chain=yes"])).toThrow(UsageError);
    expect(parseArgv(["verify", "--ledger"])).toEqual({ name: "verify", ledger: true });
    expect(parseArgv(["verify", "--expect-seal", '412:"Kindle quiet basalt lantern spark morrow"'])).toEqual({
      name: "verify",
      ledger: true,
      expect_seal: { count: 412, words: ["kindle", "quiet", "basalt", "lantern", "spark", "morrow"] },
    });
    expect(() => parseArgv(["verify", "--expect-seal", "412:kindle quiet basalt"])).toThrow(UsageError);
    expect(() => parseArgv(["verify", "--expect-seal", "0:a b c d e f"])).toThrow(UsageError);
    expect(() => parseArgv(["verify", "--ledger", "--witness-store", "wardensec-witness-1"])).toThrow(UsageError);
    expect(() => parseArgv(["verify", "extra"])).toThrow(UsageError);
  });
});

// `verify --defend` judges every accepted act's authority anchor with the scanner's own judge (anchorJudgeFrom, the one
// the recompute uses), over the authority ledger read the production way (readLedger with the caller's session; here an
// in-memory ledger behind the same seam). An older anchor, a keeper set from before an authority change, is refused by
// both; the head the verifier folded verifies.
describe("warden verify --defend: one anchor judge with the scanner", () => {
  const LOG = createObsLogger({ level: "silent" });
  const ENTRY_AT = Date.parse("2026-10-09T12:02:00Z");
  const CONFIG = {
    config: { instance_id: LEDGER_INSTANCE, state: { bucket: "wd-state" }, authority: { generation: 1 } },
  } as unknown as LoadedConfig;
  const access = (L: Ledger) => ({
    account: ACCOUNT,
    close: () => undefined,
    sources: (_bucket: string, signal: AbortSignal) => ledgerSources(L)(signal),
  });

  async function verifyAt(L: Ledger, anchor: { seq: number; hash: string }, key: Parameters<typeof actKey>[0]) {
    const st = foldNow(L);
    const signer = actKey(key, rosterOf(st, new Map()));
    const w = await defendLedger({
      anchor: { head: anchor.hash, hash: anchor.hash, count: st.chain.size, seq: anchor.seq },
      key: signer,
    });
    const out: string[] = [];
    const cmd = makeVerifyCommand({
      defend: {
        store: () => w.store,
        authority: { open: async () => access(L), clock: () => new FoldClock({ wall: () => L.t, mono: () => 0 }) },
      },
    });
    const res = await cmd({
      command: { name: "verify", defend: true },
      config: CONFIG,
      log: LOG,
      stdout: (t) => void out.push(t),
    });
    // What the scanner's recompute decides for the same anchor at the same entry time.
    const entry = w.entries().find((e) => e.kind === "accepted");
    const scanner = anchorJudgeFrom({ input: L.input(), now: L.now(), aws_answers: 0 })({
      seq: anchor.seq,
      hash: anchor.hash,
      at_ms: Date.parse(String(entry?.at)),
    });
    return { code: res.kind === "exit" ? res.code : -1, text: out.join(""), scanner: scanner.kind };
  }

  it("refuses an older anchor the scanner refuses, and verifies the head the verifier folded", async () => {
    const { L, a } = estate(false);
    const st = foldNow(L);
    // The head the verifier folded just before it wrote the entry (the fixture's entries are written at ENTRY_AT).
    const head = foldSnapshot(snapshotAt({ input: L.input(), now: L.now(), aws_answers: 0 }, ENTRY_AT)).state.head;
    if (head === null) throw new Error("no head at the entry's time");
    const first = Math.min(...st.chain.keys());
    expect(first).not.toBe(head.seq);
    // The genesis record: real, but the authority moved past it (a second keeper joined) days before the entry.
    const old = await verifyAt(L, { seq: first, hash: st.chain.get(first) as string }, a);
    expect(old.scanner).toBe("split");
    expect(old.code).toBe(ExitCode.FAILED);
    expect(old.text, old.text).toContain("refused: its anchor is not an approver set the verifier could have read");
    // The head as the entry was written: the same keeper's signature verifies, exit 0.
    const honest = await verifyAt(L, { seq: head.seq, hash: head.hash }, a);
    expect(honest.scanner).toBe("roster");
    expect(honest.code, honest.text).toBe(ExitCode.OK);
    expect(honest.text).toContain("Verified:");
  });
});
