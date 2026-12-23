import { gunzipSync } from "node:zlib";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { derivedBytes, FIXTURE_PARAMS, FIXTURE_PARAMS_SHA } from "../authority/__fixtures__/trust-release.js";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { BUILT_IN, Bucket, indexText, release, stock } from "../gate/__fixtures__/stocked.js";
import { createObsLogger } from "../log.js";
import { Finding, type LoadedConfig } from "../model/index.js";
import { RULEPACK_CTX, type RulePack, rulePackBytes, rulePackLine, rulePackSha256 } from "../release/rulepack.js";
import { rule } from "../rules/custom/__fixtures__/estate.js";
import { FIELDS_SHA256 } from "../rules/custom/fields.js";
import type { PackRule } from "../rules/custom/types.js";
import { HOUR, type Key, keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { signPolicy } from "../testing/policy-change.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import { readStockedPacks } from "./vendor-pack.js";

// whole scanner runs over the offline estate with the ledger as their authority. The release the ledger adopted is
// stocked with `rulepack.json` and the index that signs it; a keeper signs `rules.vendor_pack` naming that pack. The
// run's fold classes the change from the body the trust facts read out of the release (the gate's stocking into
// trust.manifests), the rules step loads the pack through the production reader, verified from the built-in root, and
// its P- rule runs after the vendor rules, its finding on the board, the rule in shadow. A pack the index does not sign
// is never evaluated, and the run says so.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const TIMEOUT = 180_000;
const log = createObsLogger({ level: "silent" });
const day = 86_400_000;

// The offline estate's instance requires a session token for its metadata service; the pack's rule finds it optional
// nowhere but still matches the fixture instance that reads `optional` (the rule, as a vendor pack rule).
const P001 = rule(
  { over: "asset", kind: "ec2.instance", where: { eq: ["MetadataOptions.HttpTokens", "required"] } },
  { id: "P-001" as never, severity: "high" as never, title: "Instances that require IMDSv2" },
) as unknown as PackRule;
const PACK: RulePack = {
  v: 1,
  ctx: RULEPACK_CTX,
  serial: 3,
  issued: "2026-10-20T06:00:00Z",
  min_release: "1.0.0",
  fields_sha256: FIELDS_SHA256,
  rules: [P001],
  changes: [{ id: "P-001", change: "added", words: "Finds instances.", why: "Tokens matter.", techniques: [] }],
};
const BYTES = rulePackBytes(PACK);
const SHA = rulePackSha256(BYTES);
const KERNEL = "b".repeat(64);

interface World {
  estate: Estate;
  config: LoadedConfig;
  paths: ReturnType<typeof makeEstate>;
  L: Ledger;
  a: Key;
  bucket: Bucket;
  sha: string;
  /** The stocked packs cannot be read (no mirror, or a release that does not verify). */
  unreadable?: boolean;
}

// The pack the vendor shipped next, which a later release carries in place of serial 3's body.
const PACK4: RulePack = { ...PACK, serial: 4, issued: "2026-10-22T06:00:00Z" };
const BYTES4 = rulePackBytes(PACK4);

// Each release names a real params.json, which setup stocks with the release's other files.
const withParams = (files: Record<string, unknown>) => {
  files["params.json"] = {
    ...(files["params.json"] as object),
    sha256: FIXTURE_PARAMS_SHA,
    bytes: FIXTURE_PARAMS.length,
  };
};

function world(o: { signed: boolean; upgraded?: boolean }): World {
  const bucket = new Bucket();
  bucket.content(FIXTURE_PARAMS);
  let r = release({ pack: BYTES, edit: withParams });
  if (o.upgraded === true) {
    // R1 carried serial 3 and the gate derived it; the install now runs R2, which ships only serial 4 (the newest).
    const r1 = r;
    r = release({ seq: 16, name: "v1.5.0", pack: BYTES4, edit: withParams });
    bucket.content(r1.text);
    bucket.content(r1.pack as Uint8Array);
    bucket.objects.set(`gate/derived/${r1.sha}.json`, derivedBytes(r1.sha));
    const lines = [rulePackLine(PACK, BYTES), rulePackLine(PACK4, BYTES4)];
    stock(bucket, r, [indexText({ serial: 1, releases: [r1, r], rulepacks: lines })]);
  } else {
    stock(bucket, r, [indexText({ serial: 1, releases: [r], rulepacks: o.signed ? [rulePackLine(PACK, BYTES)] : [] })]);
  }
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const L = new Ledger(HUB, config.config.instance_id);
  L.t = estate.clock.now() - HOUR;
  const a = newKey(keeperId(1));
  L.genesis([a], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - day, expires: L.t + 300 * day, features: ["watch", "defend"] }),
    install: {
      signing_rp_id: RP_ID,
      signing_origin: ORIGIN,
      console_origin: "https://console.wd.example.test",
      authority_bucket: L.bucket,
      release: { version: "1.4.2", release_sha256: r.sha, kernel_sha256: KERNEL, seq: 15 },
      params: [],
      accepted_gaps: [],
    },
  });
  return { estate, config, paths, L, a, bucket, sha: r.sha };
}

function runOnce(w: World, index: number): Promise<RunResult> {
  installAwsMocks(w.estate.clock, w.estate.scenario);
  return runLifecycle({
    config: w.config,
    log,
    env: { ...ENV, WARDEN_RELEASE_SHA256: w.sha, WARDEN_KERNEL_SHA256: KERNEL },
    paths: w.paths,
    clock: w.estate.clock,
    random: deterministicRandom(`vendor-pack-${index}`),
    ...buildStages({
      ...w.estate.deps(index),
      authority: () => ledgerSources(w.L, () => ({})),
      authorityClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
      gateAuthority: () => ledgerSources(w.L, () => ({})),
      gateClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
      // The release bucket the run's trust facts read, and the stocked objects its pack reader verifies: the
      // production readers over the fixture's bucket.
      releaseObjects: () => ({
        get: (key: string) => w.bucket.get(key),
        list: async (prefix: string) => (await w.bucket.list(prefix)).map((key) => ({ key, lm: 1 })),
      }),
      vendorPacks: (_ctx, _hub, release_sha256) =>
        w.unreadable
          ? null
          : readStockedPacks({
              release_sha256,
              builtInRoot: BUILT_IN,
              get: (key) => w.bucket.get(key),
              allowTestRoots: true,
            }),
    }),
  });
}

function adopt(w: World): void {
  w.L.t = w.estate.clock.now();
  signPolicy(
    w.L,
    w.a,
    { key: "rules.vendor_pack", op: "set", value: { serial: PACK.serial, sha256: SHA } },
    { bodies: (sha) => (sha === SHA ? BYTES : null) },
  );
}

/** Every finding the run stored on its board (findings/<run_id>.json.gz). */
function storedBoard(w: World, r: RunResult): Finding[] {
  for (const [key, bytes] of w.estate.bucket.objects) {
    if (!key.includes("/findings/") || !key.includes(r.run_id)) continue;
    const board = JSON.parse(gunzipSync(bytes).toString("utf8")) as { findings: unknown[] };
    return board.findings.map((f) => Finding.parse(f));
  }
  return [];
}

const packRefused = (r: RunResult) =>
  r.artifacts.findings.filter(
    (f) => f.rule_id === "V-025" && f.facts.code === "CUSTOM_RULE_INVALID" && f.facts.subject === "rules.vendor_pack",
  );

describe("a vendor pack delivered in the adopted release", () => {
  const w = world({ signed: true });
  let before: RunResult;
  let first: RunResult;
  beforeAll(async () => {
    before = await runOnce(w, 1);
    adopt(w);
    w.estate.clock.advance(2 * day);
    first = await runOnce(w, 2);
  }, TIMEOUT * 2);

  it("runs nothing of a pack nobody adopted", () => {
    expect(before.state).not.toBe("FAILED");
    expect(before.artifacts.findings.some((f) => f.rule_id.startsWith("P-"))).toBe(false);
    expect(packRefused(before)).toEqual([]);
  });

  it("loads the adopted, signed pack and stores its P- finding on the board, the rule in shadow", () => {
    expect(first.steps.filter((s) => s.outcome !== "ok").map((s) => `${s.name} ${s.error_code ?? ""}`)).toEqual([]);
    const hits = first.artifacts.findings.filter((f) => f.rule_id === "P-001");
    expect(hits.length).toBeGreaterThan(0);
    const f = hits[0] as Finding;
    expect(storedBoard(w, first).some((b) => b.rule_id === "P-001" && b.fingerprint === f.fingerprint)).toBe(true);
    expect(first.artifacts.findings.some((x) => x.rule_id.startsWith("V-"))).toBe(true);
    expect(packRefused(first)).toEqual([]);
    expect(first.artifacts.manifest?.rules_status?.["P-001"]).toMatchObject({ status: "shadow" });
  });
});

describe("a vendor pack the index does not sign", () => {
  const w = world({ signed: false });
  let r: RunResult;
  beforeAll(async () => {
    adopt(w);
    w.estate.clock.advance(2 * day);
    r = await runOnce(w, 1);
  }, TIMEOUT);

  it("is never evaluated, and the run says the pack was refused", () => {
    expect(r.state).not.toBe("FAILED");
    expect(r.artifacts.findings.some((f) => f.rule_id.startsWith("P-"))).toBe(false);
    expect(packRefused(r).map((f) => f.facts.refusal)).toEqual(["PACK_UNSIGNED"]);
  });
});

describe("a vendor pack whose stocked release cannot be read", () => {
  const w = { ...world({ signed: true }), unreadable: true };
  let r: RunResult;
  beforeAll(async () => {
    adopt(w);
    w.estate.clock.advance(2 * day);
    r = await runOnce(w, 1);
  }, TIMEOUT);

  it("is never evaluated, and the run says it was not read, never that it is unsigned", () => {
    expect(r.state).not.toBe("FAILED");
    expect(r.artifacts.findings.some((f) => f.rule_id.startsWith("P-"))).toBe(false);
    expect(packRefused(r).map((f) => f.facts.refusal)).toEqual(["PACK_UNREAD"]);
  });
});

// Keepers adopted serial 3, which came with R1; R2 ships only serial 4. After the upgrade the adopted
// pack still runs, its body read from the trust facts (R1's, stocked into trust.manifests by its sha256) under the
// verified index's line, as the console reads it. (The install record stands in for the adoption of R2.)
describe("a vendor pack adopted from an earlier release, after an upgrade to one carrying a newer pack", () => {
  const w = world({ signed: true, upgraded: true });
  let r: RunResult;
  beforeAll(async () => {
    adopt(w);
    w.estate.clock.advance(2 * day);
    r = await runOnce(w, 1);
  }, TIMEOUT);

  it("keeps running the adopted pack, never refusing it as not stocked", () => {
    expect(r.state).not.toBe("FAILED");
    expect(packRefused(r).map((f) => f.facts.refusal)).toEqual([]);
    expect(r.artifacts.findings.some((f) => f.rule_id === "P-001")).toBe(true);
  });
});
