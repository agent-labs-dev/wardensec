import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES } from "../../model/event.js";
import type { Finding } from "../../model/index.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import {
  ACCOUNT,
  baseInput,
  healthyReceipts,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  receipt,
  resetCounters,
} from "../__fixtures__/estate.js";
import { objectDataRead } from "../__fixtures__/V-027.js";
import {
  ANY_SOURCE,
  bucketRecord,
  cdnStatement,
  cloudfrontCall,
  DEPLOYER_H,
  gapEstate,
  minutesAgo,
  objectCall,
  quietDay,
  quietEstate,
  SOURCE_ARN,
  streamReceipts,
  V037_FIXTURES,
  v037Input,
  vacuousEstate,
  WILD_SOURCE,
  writeStatement,
  writtenAndChanged,
} from "../__fixtures__/V-037.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V037 } from "./V-037.js";

// V-037 Frontend asset integrity: the bucket a CDN serves from, the writes to it, and the changes to the distribution
// in front of it, judged against the deployer identity.

function run(input: ReturnType<typeof v037Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V037], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();
const streamed = (evidence: ReturnType<typeof gapEstate>, events: ReturnType<typeof writtenAndChanged>) =>
  v037Input(evidence, { events });
const site = () => bucketRecord("site-good", { statements: [cdnStatement([SOURCE_ARN])] });

describe("V-037 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V037)).toEqual([]);
    expect(RULES).toContain(V037);
    expect(RULES_INTRODUCED_HERE).toContain("V-037");
    expect(catalogMismatches(V037, catalogEntry(loadCatalog(), "V-037"))).toEqual([]);
    expect(EVENT_FAMILIES.frontend).toContain("UpdateDistribution");
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V037_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V037, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("origin bucket policy", () => {
  it("files each gap once on the bucket: unscoped, public, writable by everyone, writable from another account", () => {
    resetCounters();
    const { findings } = run(v037Input(gapEstate()));
    expect(checks(findings)).toEqual([
      "origin_no_source_scope",
      "origin_no_source_scope",
      "origin_public",
      "origin_writable",
      "origin_writable",
    ]);
    const writable = findings.filter((f) => f.facts.check === "origin_writable");
    // A grant to everyone starts critical; one to another account starts high, and calibration (an external principal)
    // raises it to critical in the pipeline.
    expect(writable.map((f) => f.severity.assigned).sort()).toEqual(["critical", "high"]);
    expect(findings.find((f) => f.facts.check === "origin_public")?.severity.assigned).toBe("high");
    expect(findings.every((f) => f.mode === "state" && f.pack === "edge")).toBe(true);
    expect(new Set(findings.map((f) => f.title))).toEqual(
      new Set([TITLES.ORIGIN_NO_SOURCE_SCOPE, TITLES.ORIGIN_PUBLIC, TITLES.ORIGIN_WRITABLE]),
    );
  });

  it.each([
    ["Allow", []],
    ["overlapping Deny", ["s3:*"]],
    ["partial Deny", ["s3:DeleteObject"]],
  ] as const)("describes the policy evidence for %s", (name, actions) => {
    const allow = writeStatement("any");
    const deny = actions.length ? [{ ...allow, Effect: "Deny", Action: [...actions] }] : [];
    const row = run(
      v037Input([bucketRecord("site", { statements: [cdnStatement([SOURCE_ARN]), allow, ...deny] })]),
    ).findings.find((f) => f.facts.check === "origin_writable");
    expect(row).toBeDefined();
    const copy = CHECK_COPY[`V-037::${row?.title}`];
    if (name === "overlapping Deny") {
      expect(row?.title).toContain("Allow and an explicit Deny");
      expect(copy?.what).toMatch(/Deny takes precedence/);
      expect(row?.exposure.internet).toBe(false);
    } else {
      expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
      expect(copy?.what).toMatch(/policy statement/);
      expect(row?.exposure.internet).toBe(true);
    }
  });

  it("treats a source ARN of * as no scope, and a scoped grant as scoped", () => {
    const at = (cond: typeof ANY_SOURCE | null) => {
      resetCounters();
      return run(v037Input([bucketRecord("b", { statements: [cdnStatement(cond === null ? [] : [cond])] })])).findings;
    };
    expect(checks(at(null))).toEqual(["origin_no_source_scope"]);
    expect(checks(at(ANY_SOURCE))).toEqual(["origin_no_source_scope"]);
    expect(at(SOURCE_ARN)).toEqual([]);
  });

  it("a write grant counts only without a narrowing condition, and only for an account outside the estate", () => {
    resetCounters();
    const { findings } = run(v037Input(quietEstate()));
    expect(findings).toEqual([]);
    resetCounters();
    const known = run(
      v037Input(
        [bucketRecord("b", { statements: [cdnStatement([SOURCE_ARN]), writeStatement({ account: OTHER_ACCOUNT })] })],
        {
          policy: {
            allowlists: {
              known_external_accounts: [{ id: OTHER_ACCOUNT, expires: "2027-01-01T00:00:00Z", reason: "partner" }],
            },
          } as never,
        },
      ),
    );
    expect(known.findings.filter((f) => f.facts.check === "origin_writable")).toEqual([]);
  });

  it("counts only a positive condition with fixed values as narrowing, and a NotPrincipal Allow as everyone", () => {
    resetCounters();
    const { findings } = run(v037Input(vacuousEstate()));
    expect(checks(findings)).toEqual(["origin_no_source_scope", "origin_writable", "origin_writable"]);
    const at = (cond: typeof ANY_SOURCE) => {
      resetCounters();
      return run(v037Input([bucketRecord("b", { statements: [cdnStatement([cond])] })])).findings;
    };
    expect(checks(at({ ...SOURCE_ARN, op: "StringNotEquals" }))).toEqual(["origin_no_source_scope"]);
    expect(checks(at({ ...SOURCE_ARN, op: "StringEqualsIfExists" }))).toEqual(["origin_no_source_scope"]);
    expect(checks(at(WILD_SOURCE))).toEqual(["origin_no_source_scope"]);
  });

  it("is quiet for a bucket whose policy does not name the CloudFront service, however public it is", () => {
    resetCounters();
    expect(
      run(v037Input([bucketRecord("plain", { statements: [writeStatement("any")], isPublic: true })])).findings,
    ).toEqual([]);
  });
});

describe("writes and changes in the window", () => {
  it("files an operator's and an outsider's origin writes apart, and the distribution changes as one", () => {
    resetCounters();
    const { findings } = run(streamed([site()], writtenAndChanged()));
    expect(checks(findings)).toEqual(["frontend_change", "origin_write", "origin_write"]);
    const writes = findings.filter((f) => f.facts.check === "origin_write");
    expect(writes.map((f) => f.severity.assigned).sort()).toEqual(["critical", "high"]);
    const change = findings.find((f) => f.facts.check === "frontend_change") as Finding;
    expect(change.facts).toMatchObject({
      calls: 3,
      distribution_changed: true,
      function_changed: true,
      access_control_changed: true,
    });
    expect(change.severity.assigned).toBe("high");
    expect(change.mode).toBe("log");
  });

  // In a change check the origin record is the held full scan's, whose handle is that run's number: the bucket is named
  // by the write's own handle for it, which this run's table holds.
  it("names the origin bucket by the write's own handle for it, never the origin record's", () => {
    resetCounters();
    const origin = site();
    const { findings } = run(streamed([origin], writtenAndChanged()));
    const write = findings.find((f) => f.facts.check === "origin_write") as Finding;
    const bucket = write.resources.filter((r) => r.type === "AWS::S3::Bucket");
    expect(bucket.map((r) => r.handle)).toEqual(["res-50"]);
    expect(bucket.map((r) => r.handle)).not.toContain(origin.resource.handle);
  });

  it("leaves the deployer, refused calls, services, reads, other buckets and a quiet day alone", () => {
    resetCounters();
    expect(run(streamed(quietEstate(), quietDay())).findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
  });

  it("is critical for the root user and for a principal outside the organization", () => {
    resetCounters();
    const root = cloudfrontCall("UpdateDistribution", minutesAgo(5), { type: "Root" });
    const { findings } = run(streamed([site()], [root]));
    expect(findings.map((f) => f.severity.assigned)).toEqual(["critical"]);
  });

  it("judges the deployer by the flag the normaliser sets, never by name", () => {
    resetCounters();
    const mine = objectCall("PutObject", minutesAgo(3), "site-good", { principal_h: DEPLOYER_H, is_deployer: false });
    expect(checks(run(streamed([site()], [mine])).findings)).toEqual(["origin_write"]);
  });
});

describe("coverage", () => {
  it.each(["missing", "failed"] as const)(
    "reports a %s stream in a Region even when another Region read it",
    (status) => {
      resetCounters();
      const reads = objectDataRead();
      const [east] = reads;
      if (east === undefined) throw Error("Missing object data coverage fixture");
      const { findings } = run(
        v037Input([site()], {
          regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
          event_families: [...reads, { ...east, region: REGION2 }],
          receipts: [
            ...streamReceipts(),
            receipt("cloudtrail-events", { region: REGION2 }),
            ...(status === "missing" ? [] : [receipt("trail-stream", { region: REGION2, status: "FAILED" })]),
          ],
        }),
      );
      const gaps = findings.filter((f) => f.facts.check === "origin_write_unread");
      expect(gaps).toHaveLength(1);
      expect(gaps[0]).toMatchObject({
        state: "UNOBSERVED",
        facts: { unread_region_1: REGION2 },
        coverage_note: `Unread Regions (1): ${REGION2}`,
      });
      expect(gaps[0]?.facts.unread_region_2).toBeUndefined();
    },
  );

  it("holds the object-write check UNOBSERVED where the data events were not read; the other checks still run", () => {
    resetCounters();
    const { findings } = run(
      v037Input([site()], { events: writtenAndChanged(), receipts: healthyReceipts(), event_families: undefined }),
    );
    expect(checks(findings.filter((f) => f.state !== "UNOBSERVED"))).toEqual(["frontend_change"]);
    const held = findings.filter((f) => f.state === "UNOBSERVED");
    expect(held.map((f) => f.title)).toEqual([TITLES.ORIGIN_WRITE_UNREAD]);
    expect(held[0]?.facts).toMatchObject({ origins: 1 });
    // A reader that answered but did not vouch for the object_data family proves nothing for the account.
    resetCounters();
    const noView = run(
      v037Input([site()], { events: writtenAndChanged(), receipts: streamReceipts(), event_families: undefined }),
    );
    expect(checks(noView.findings.filter((f) => f.state !== "UNOBSERVED"))).toEqual(["frontend_change"]);
  });

  it("reports the bucket's Region when the scan plan omitted it", () => {
    resetCounters();
    const east = site();
    const west = { ...east, material: { ...east.material, Location: REGION2 } };
    const { findings } = run(v037Input([west]));
    expect(findings.find((f) => f.facts.check === "origin_write_unread")).toMatchObject({
      state: "UNOBSERVED",
      facts: { unread_region_1: REGION2 },
    });
  });

  it("says nothing about unread data events where the estate has no CDN origin", () => {
    resetCounters();
    const { findings } = run(
      v037Input([bucketRecord("plain", { statements: null })], {
        receipts: healthyReceipts(),
        event_families: undefined,
      }),
    );
    expect(findings).toEqual([]);
  });

  it("is UNOBSERVED, never clean, when the bucket read failed", () => {
    resetCounters();
    const { findings } = run(
      baseInput({
        evidence: gapEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "s3"),
          receipt("s3", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
    );
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
  });

  it("keeps fingerprints stable across runs and distinct per check and bucket", () => {
    resetCounters();
    const one = run(v037Input(gapEstate()));
    resetCounters();
    const two = run(v037Input(gapEstate()));
    expect(one.findings.map((f) => f.fingerprint)).toEqual(two.findings.map((f) => f.fingerprint));
    expect(new Set(one.findings.map((f) => f.fingerprint)).size).toBe(5);
  });
});

it("joins origin writes in the bucket region when the inventory comes from another region", () => {
  resetCounters();
  const bucket = site();
  const west = { ...bucket, material: { ...bucket.material, Location: REGION2 } };
  const write = objectCall("PutObject", minutesAgo(3), "site-good");
  const reads = objectDataRead();
  const inRegion = (region: string) =>
    checks(
      run(
        v037Input([west], {
          events: [{ ...write, region }],
          regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
          event_families: [...reads, ...reads.map((r) => ({ ...r, region: REGION2 }))],
          receipts: [
            ...streamReceipts(),
            receipt("cloudtrail-events", { region: REGION2 }),
            receipt("trail-stream", { region: REGION2 }),
          ],
        }),
      ).findings,
    );
  expect(inRegion(REGION2)).toContain("origin_write");
  expect(inRegion(REGION)).not.toContain("origin_write");
});
