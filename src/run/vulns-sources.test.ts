import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { bucket } from "../advisories/__fixtures__/bucket.js";
import { advisory, feedTrust, memoryObjects } from "../advisories/__fixtures__/feed.js";
import { MIRROR_PREFIX, mirrorStocked } from "../advisories/fetch/mirror.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import { BUILT_IN, Bucket, indexText, release, stock } from "../gate/__fixtures__/stocked.js";
import { verifyStocked } from "../gate/release-load.js";
import { createObsLogger } from "../log.js";
import { RunObjectsList, SnapshotManifest, stateKeys } from "../model/index.js";
import { StateStore } from "../state/s3.js";
import { readVulnView, VulnInventoryDoc } from "../vulns/read.js";
import { T0 } from "./__fixtures__/estate.js";
import { vulnSourceCalls } from "./__fixtures__/estate-vulns.js";
import { runDays } from "./__fixtures__/run-days.js";
import { memoRematch, tickRematch } from "./tick-vulns.js";
import {
  advisoriesBucketOf,
  KnowledgeState,
  STATUS_OBJECT,
  sdkAdvisories,
  stockedReleaseFiles,
  stockedRoot,
} from "./vuln-chain.js";

// the scanner's own sources, its trust in the knowledge it stands on, and the root it verifies, on the production
// composition: the real vulns step over the offline estate's SDK mocks, the real chain, rules and persist.

const silent = createObsLogger({ level: "silent" });
const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const npm = (id: string, fixed: string): RecordLine => ({
  identity: identityOf({ purl: "pkg:npm/left-pad" }),
  advisory: advisory({
    id,
    affects: [{ target: { purl: "pkg:npm/left-pad" }, ranges: [{ introduced: "0", fixed }], fixed_sources: ["osv"] }],
  }),
});
const rds = (id: string): RecordLine => ({
  identity: identityOf({ aws_engine: "rds/postgres" }),
  advisory: advisory({
    id,
    affects: [
      {
        target: { aws_engine: "rds/postgres" },
        ranges: [{ introduced: "0", fixed: "99.0" }],
        fixed_sources: ["aws_bulletin"],
      },
    ],
    source: "aws_bulletin",
  }),
});
const FEED = () =>
  bucket({
    shards: { "osv-aws": [rds("CVE-2026-1001")], "osv-npm": [npm("CVE-2026-2002", "1.3.1")] },
    issued: at(T0 - 600_000),
  });
const NPM = { scenario: { vulnNpm: { name: "left-pad", version: "1.3.0" } } };

// The run's board, one JSON text per finding.
const boardOf = (b: { objects: Map<string, unknown> }, instance: string, run: string): string[] => {
  const bytes = b.objects.get(stateKeys.findings(instance, run as never)) as Buffer | undefined;
  if (bytes === undefined) throw new Error("the run wrote its board");
  return (JSON.parse(gunzipSync(bytes).toString("utf8")) as { findings: unknown[] }).findings.map((f) =>
    JSON.stringify(f),
  );
};

const reader = (b: { objects: Map<string, unknown>; getJson(key: string): unknown }) =>
  ({
    getJson: (schema: { parse: (v: unknown) => unknown }, key: string) =>
      Promise.resolve(b.objects.has(key) ? schema.parse(b.getJson(key)) : null),
  }) as never;

describe("the scanner's sources reach the view", () => {
  it("collects every source in every planned scope and matches a package end to end into the view", async () => {
    const { out, bucket: b, instance } = await runDays(FEED, undefined, 1, NPM);
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    const view = await readVulnView(reader(b), instance, day.run_id as never);
    if (!view.read) throw new Error("the view reads");
    // One cell per source the sweep read in the home region, each read whole.
    const home = view.value.view.cells.filter((c) => c.region === "us-east-1").map((c) => [c.cell, c.status]);
    for (const cell of ["vuln.inspector", "vuln.images", "vuln.ecr", "vuln.ssm", "vuln.lambda", "vuln.beanstalk"]) {
      expect(home, cell).toContainEqual([cell, "OK"]);
    }
    // Every planned region was read, not only the home one.
    const regions = new Set(view.value.view.cells.filter((c) => c.cell === "vuln.inspector").map((c) => c.region));
    expect(regions.size).toBeGreaterThan(1);
    // The npm package Inspector reported on the function is below the fix: an item citing its own record.
    const item = view.value.view.items.find((i) => i.match.advisory === "CVE-2026-2002");
    expect(item?.match.source).toBe("inspector");
    expect(item?.eid).toMatch(/\S/);
    // The platform match still stands beside it.
    expect(view.value.view.items.map((i) => i.match.advisory)).toContain("CVE-2026-1001");
    // The rules judged it: V-046's package check ran and found it.
    const pkg = day.rules.rules.find((r) => r.rule === "V-046")?.checks.find((c) => c.id === "PACKAGE_VULNERABLE");
    expect(pkg?.outcome).toBe("ran");
    expect(pkg?.findings_open).toBeGreaterThanOrEqual(1);
    // The inventory it matched is written once and listed with the run, for the tick.
    const key = stateKeys.vulnsInventory(instance, day.run_id as never);
    const inv = VulnInventoryDoc.parse(b.getJson(key));
    expect(inv.inventory.some((r) => r.packages.some((p) => p.kind === "package" && p.purl.name === "left-pad"))).toBe(
      true,
    );
    const listed = RunObjectsList.parse(b.getJson(stateKeys.objects(instance, day.run_id as never)));
    expect(listed.map((o) => o.key)).toContain(key);
  }, 120_000);
});

describe("vulns/knowledge.json is trusted state", () => {
  it("binds the object by version, and a rewrite between runs is refused and announced", async () => {
    const forged = "2020-01-01T00:00:00.000Z";
    const {
      out,
      bucket: b,
      instance,
    } = await runDays(
      FEED,
      (n, bk, inst) => {
        if (n !== 1) return;
        const k = KnowledgeState.parse(bk.getJson(stateKeys.knowledgeState(inst)));
        // An insider rewrites the floor away and the install's age with it.
        bk.putJson(stateKeys.knowledgeState(inst), { ...k, first_run_at: forged, chain: null, held: null, guard: [] });
      },
      2,
      NPM,
    );
    const [one, two] = out;
    if (one === undefined || two === undefined) throw new Error("two runs");
    expect(one.manifest.trusted_state?.vuln_knowledge?.key).toBe(stateKeys.knowledgeState(instance));
    expect(two.manifest.trusted_state?.vuln_knowledge?.version_id).not.toBe(
      one.manifest.trusted_state?.vuln_knowledge?.version_id,
    );
    // The second run stood on the version the first bound: what it wrote carries the first run's date, not the forgery.
    const now = KnowledgeState.parse(b.getJson(stateKeys.knowledgeState(instance)));
    expect(now.first_run_at).not.toBe(forged);
    expect(now.held?.feedSeq).toBe(90);
    const rewritten = boardOf(b, instance, two.run_id).filter((f) => f.includes("STATE_OBJECT_REWRITTEN"));
    expect(rewritten.some((f) => f.includes("vuln_knowledge"))).toBe(true);
    expect(SnapshotManifest.safeParse(two.manifest).success).toBe(true);
  }, 120_000);
});

describe("the scanner's root", () => {
  it("with no root stocked the run says ADVISORIES_STALE with the reason, never zero vulnerabilities", async () => {
    // The production sources: the scanner does not know its release (no WARDEN_RELEASE_* in its environment).
    const { out, bucket: b, instance } = await runDays(FEED, undefined, 1, { ...NPM, advisories: sdkAdvisories });
    const day = out[0];
    if (day === undefined) throw new Error("one run");
    expect(day.manifest.knowledge).toMatchObject({ source: "none", none_reason: "no_root", matches: 0 });
    // No knowledge, no view: the pages say "not read", and no check reads clean.
    expect(b.objects.has(stateKeys.vulnsView(instance, day.run_id as never))).toBe(false);
    const v046 = day.rules.rules.find((r) => r.rule === "V-046")?.checks.map((c) => c.outcome) ?? [];
    expect(v046).not.toContain("ran");
    const stale = boardOf(b, instance, day.run_id).filter((f) => f.includes("ADVISORIES_STALE"));
    expect(stale.some((f) => f.includes("no_root") && f.includes("release_unknown"))).toBe(true);
  }, 120_000);

  it("reads nothing of the advisory bucket before the first signature, its status included", async () => {
    const status = {
      v: 1,
      mode: "live",
      last_success: null,
      failing_since: null,
      failed: [],
      last_error: null,
      rejected: { kind: "head", check: "split_view", since: at(T0 - 600_000) },
    };
    const files = new Map([...FEED(), [STATUS_OBJECT, Buffer.from(JSON.stringify(status))] as const]);
    const run = async (adopted: string | null) => {
      const calls: { op: string; bucket?: string; key?: string }[] = [];
      const s3 = {
        send: (command: { constructor: { name: string }; input: { Bucket?: string; Key?: string } }) => {
          const { Bucket, Key = "" } = command.input;
          calls.push({ op: command.constructor.name, ...(Bucket === undefined ? {} : { bucket: Bucket }), key: Key });
          const bytes = files.get(Key);
          return bytes === undefined
            ? Promise.reject(Object.assign(new Error("absent"), { name: "NoSuchKey" }))
            : Promise.resolve({
                ContentLength: bytes.length,
                Body: { transformToByteArray: () => Promise.resolve(new Uint8Array(bytes)) },
              });
        },
      };
      const asked: (string | null | undefined)[] = [];
      const days = await runDays(FEED, undefined, 1, {
        ...NPM,
        advisories: (ctx, hub, release) => {
          asked.push(release);
          return sdkAdvisories({ ...ctx, clients: { client: () => s3 } } as never, hub, adopted);
        },
      });
      // No run here adopted a release: the production step asks for none.
      expect(asked).toEqual([null]);
      return { calls, ...days };
    };

    const unsigned = await run(null);
    expect(unsigned.calls).toEqual([]);
    expect(unsigned.out[0]?.manifest.knowledge).toMatchObject({ source: "none", none_reason: "no_root" });
    const told = boardOf(unsigned.bucket, unsigned.instance, unsigned.out[0]?.run_id as string);
    expect(told.some((f) => f.includes("ADVISORIES_SPLIT_VIEW"))).toBe(false);

    // The same bucket under an adopted release is read, and what its status says is told.
    const signed = await run("e".repeat(64));
    const bucketName = advisoriesBucketOf(signed.config.config.state.bucket);
    expect(signed.calls.filter((c) => c.bucket === bucketName).map((c) => c.key)).toContain(STATUS_OBJECT);
    const board = boardOf(signed.bucket, signed.instance, signed.out[0]?.run_id as string);
    expect(board.some((f) => f.includes("ADVISORIES_SPLIT_VIEW"))).toBe(true);
  }, 180_000);

  it("verifies the stocked chain like the fetch function, and names why when it cannot", async () => {
    const store = new Bucket();
    const r = release();
    stock(store, r, [indexText({ serial: 1, releases: [r] })]);
    const get = (key: string) => store.get(key);
    const ok = await stockedRoot({ release_sha256: r.sha, builtInRoot: BUILT_IN, get, allowTestRoots: true });
    expect(ok.root).not.toBeNull();
    // This release lists no baseline (names are not in it): none, never a guess.
    expect(ok.baseline).toBeNull();
    // A production scanner never accepts the test root the suites sign with.
    expect(await stockedRoot({ release_sha256: r.sha, builtInRoot: BUILT_IN, get })).toMatchObject({
      root: null,
      root_reason: "release_unverified",
    });
    expect(await stockedRoot({ release_sha256: null, builtInRoot: BUILT_IN, get })).toMatchObject({
      root: null,
      root_reason: "release_unknown",
    });
    expect(await stockedRoot({ release_sha256: r.sha, builtInRoot: null, get })).toMatchObject({
      root: null,
      root_reason: "no_builtin_root",
    });
    const unread = await stockedRoot({
      release_sha256: r.sha,
      builtInRoot: BUILT_IN,
      get: () => Promise.reject(new Error("bucket down")),
      allowTestRoots: true,
    });
    expect(unread).toMatchObject({ root: null, root_reason: "release_unread" });
  });

  it("verifies the same chain from the fetch function's copies, and the copies are only what verification read", async () => {
    const store = new Bucket();
    const r = release();
    stock(store, r, [indexText({ serial: 1, releases: [r] })]);
    // The fetch function's verification, recording what it read, then its copy into its own bucket.
    const read = new Map<string, Uint8Array>();
    const verified = await verifyStocked(
      {
        get: async (k) => {
          const b = await store.get(k);
          if (b !== null) read.set(k, b);
          return b;
        },
      },
      r.sha,
      BUILT_IN,
      true,
    );
    expect(verified.ok).toBe(true);
    read.set("gate/derived/x.json", new Uint8Array([1]));
    const mirror = new Map<string, Uint8Array>();
    const copied = await mirrorStocked(
      {
        putOnce: (k, b) => {
          mirror.set(k, b);
          return Promise.resolve();
        },
      },
      read,
    );
    expect(copied).toBe(read.size - 1);
    expect([...mirror.keys()].every((k) => /^release\/(stock|sha256)\//.test(k))).toBe(true);
    // The scanner's read of the copies: the same verification from its own built-in root.
    const get = (k: string) => Promise.resolve(mirror.get(`${MIRROR_PREFIX}${k}`) ?? null);
    expect(
      (await stockedRoot({ release_sha256: r.sha, builtInRoot: BUILT_IN, get, allowTestRoots: true })).root,
    ).not.toBeNull();
    // A copy that was altered verifies nothing.
    const [k0] = [...mirror.keys()].filter((k) => k.startsWith("release/sha256/"));
    if (k0 === undefined) throw new Error("a content-addressed copy");
    mirror.set(k0, new TextEncoder().encode("altered"));
    expect(
      await stockedRoot({ release_sha256: r.sha, builtInRoot: BUILT_IN, get, allowTestRoots: true }),
    ).toMatchObject({
      root: null,
    });
  });

  it("reads a release file only by its content address and only when it hashes to its line", async () => {
    const store = new Bucket();
    const h = store.content("manifest-bytes");
    const files = stockedReleaseFiles(
      (k) => store.get(k),
      [{ name: "advisories-baseline.manifest", sha256: h, bytes: 14 }],
    );
    expect(Buffer.from((await files.bytes("advisories-baseline.manifest", 1024)) ?? []).toString()).toBe(
      "manifest-bytes",
    );
    store.objects.set(`sha256/${h}`, new TextEncoder().encode("tampered-bytes"));
    expect(await files.bytes("advisories-baseline.manifest", 1024)).toBeNull();
    expect(await files.bytes("not-listed", 1024)).toBeNull();
  });
});

describe("the tick re-matches the stored inventory (2.4)", () => {
  it("matches the last full run's inventory against the knowledge with no estate read, and refuses a changed one", async () => {
    const { bucket: b, instance, config } = await runDays(FEED, undefined, 1, NPM);
    const store = new StateStore({
      s3: b.client,
      bucket: config.config.state.bucket,
      instance_id: instance,
      log: silent,
    });
    const trust = feedTrust();
    const deps = {
      store,
      advisories: () => Promise.resolve({ objects: memoryObjects(FEED()), root: trust.state, baseline: null }),
      hub: "123456789012" as never,
      mode: config.policy.intel.advisories.fetch,
      now: () => new Date(T0 + 3_600_000),
    };
    const calls = vulnSourceCalls();
    const first = await tickRematch(deps);
    expect(first).toMatchObject({ status: "matched", new_matches: 0 });
    expect(first.affected).toBeGreaterThanOrEqual(2);
    expect(first.resources).toBeGreaterThanOrEqual(2);
    // No source was read again: a new advisory needs no new estate read.
    expect(vulnSourceCalls()).toBe(calls);
    // Matches the last full run did not hold open are new to the tick.
    b.objects.delete(stateKeys.vulnsOpen(instance));
    expect((await tickRematch(deps)).new_matches).toBe(first.affected);
    // A memoised tick over the same run and head answers `unchanged` without matching again.
    const memo = memoRematch({
      ...deps,
      listHead: () => Promise.resolve({ file_sha256: "a".repeat(64), body_sha256: null }),
    });
    expect((await memo()).status).toBe("matched");
    expect((await memo()).status).toBe("unchanged");
    // The inventory object does not hash to the entry the run listed: nothing is matched.
    const head = await store.getLedgerHead();
    const key = stateKeys.vulnsInventory(instance, head?.run_id as never);
    const doc = VulnInventoryDoc.parse(b.getJson(key));
    b.putJson(key, { ...doc, inventory: [] });
    expect(await tickRematch(deps)).toMatchObject({ status: "unread", affected: 0 });
  }, 120_000);
});
