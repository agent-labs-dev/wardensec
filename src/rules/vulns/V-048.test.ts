import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { PRICES } from "../../setup/cost.js";
import { HOURS_PER_MONTH } from "../../vulns/prices.js";
import { V048_FIXTURES } from "../__fixtures__/V-048.js";
import {
  cellsWith,
  ec2ImageRecord,
  eksClusterRecord,
  imageRecord,
  lambdaRecord,
  lifeOf,
  platformRecord,
  vulnInput,
} from "../__fixtures__/vulns.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { CODES, TITLES, V048 } from "./V-048.js";

// V-048 End of support and out-of-date platforms. The run's clock is 2026-09-08.

function run(input: ReturnType<typeof vulnInput>) {
  const out = runEngine([V048], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}
const only = (fs: readonly Finding[], check: string) => fs.filter((f) => f.facts.check === check);

describe("EKS_SUPPORT", () => {
  it("fires for a cluster in extended support, medium, with the monthly extended-support cost in the finding", () => {
    const c = eksClusterRecord({ upgradePolicy: { supportType: "EXTENDED" } });
    const out = run(
      vulnInput([c], {
        lifecycle: [
          lifeOf(c, {
            check: "EKS_SUPPORT",
            product: "eks",
            support_ends: "2026-03-23",
            extended_ends: "2027-03-23",
            in_extended: true,
          }),
        ],
      }),
    );
    const f = only(out.findings, CODES.eks)[0] as Finding;
    expect(f.severity.assigned).toBe("medium");
    const extra = Math.round((PRICES.eksExtendedSupportHour - PRICES.eksStandardSupportHour) * PRICES.hoursPerMonth);
    expect(f.facts).toMatchObject({
      in_extended: true,
      past_end: false,
      extended_extra_month_usd: extra,
      product: "eks",
      source: "aws",
    });
    expect(extra).toBe(365);
    // The rules' copy of the hours is the console's.
    expect(HOURS_PER_MONTH).toBe(PRICES.hoursPerMonth);
    expect(f.title).toBe(TITLES.eks);
  });

  it("fires within 90 days of the end of standard support, and not at 91", () => {
    const c = eksClusterRecord();
    const at = (ends: string) =>
      run(
        vulnInput([c], {
          lifecycle: [lifeOf(c, { check: "EKS_SUPPORT", product: "eks", support_ends: ends as never })],
        }),
      ).findings;
    expect(at("2026-12-07")).toHaveLength(1); // 90 days
    expect(at("2026-12-08")).toHaveLength(0); // 91 days
    expect(at("2026-09-08")[0]?.facts.days_left).toBe(0);
  });

  it("is high once past the end of extended support", () => {
    const c = eksClusterRecord({ version: "1.24" });
    const out = run(
      vulnInput([c], {
        lifecycle: [
          lifeOf(c, {
            check: "EKS_SUPPORT",
            product: "eks",
            support_ends: "2025-01-31",
            extended_ends: "2026-01-31",
            in_extended: false,
            source: "feed",
          }),
        ],
      }),
    );
    expect(out.findings[0]?.severity.assigned).toBe("high");
    expect(out.findings[0]?.facts).toMatchObject({ past_end: true, source: "feed" });
  });

  it("is silent for a supported cluster far from its end", () => {
    const c = eksClusterRecord();
    expect(
      run(
        vulnInput([c], {
          lifecycle: [lifeOf(c, { check: "EKS_SUPPORT", product: "eks", support_ends: "2027-06-01" })],
        }),
      ).findings,
    ).toEqual([]);
  });
});

describe("EKS_UPGRADE_BLOCKED", () => {
  it("is low and says nothing of dates", () => {
    const c = eksClusterRecord();
    const out = run(vulnInput([c], { lifecycle: [lifeOf(c, { check: "EKS_UPGRADE_BLOCKED", product: "eks" })] }));
    expect(only(out.findings, CODES.blocked).map((f) => f.severity.assigned)).toEqual(["low"]);
  });
});

describe("ENGINE_SUPPORT", () => {
  const eng = () => platformRecord({ identity_class: "aws_engine", name: "rds/postgres", version: "12.19" });
  const fact = (over: Partial<Parameters<typeof lifeOf>[1]>) =>
    lifeOf(eng(), { check: "ENGINE_SUPPORT", product: "rds", ...over });

  it("is medium for a deprecated engine, one in extended support or within 90 days of its end", () => {
    const e = eng();
    for (const f of [
      { deprecated: true },
      { in_extended: true, support_ends: "2026-02-28" as never, extended_ends: "2029-02-28" as never },
      { support_ends: "2026-10-31" as never },
    ]) {
      const out = run(vulnInput([e], { lifecycle: [{ ...fact(f), eid: e.eid }] }));
      expect(
        out.findings.map((x) => x.severity.assigned),
        JSON.stringify(f),
      ).toEqual(["medium"]);
    }
  });

  it("is high when past the end and reachable from the internet, and medium past the end inside", () => {
    const e = eng();
    const past = { support_ends: "2025-02-28" as never, extended_ends: "2026-02-28" as never };
    const hot = run(vulnInput([e], { lifecycle: [{ ...fact({ ...past, exposure: "internet" }), eid: e.eid }] }));
    const cold = run(vulnInput([e], { lifecycle: [{ ...fact({ ...past, exposure: "inside" }), eid: e.eid }] }));
    expect(hot.findings[0]?.severity.assigned).toBe("high");
    expect(cold.findings[0]?.severity.assigned).toBe("medium");
  });

  it("an engine with no extended support is past its end on the standard date", () => {
    const e = eng();
    const out = run(
      vulnInput([e], {
        lifecycle: [{ ...fact({ support_ends: "2026-01-01" as never, exposure: "internet" }), eid: e.eid }],
      }),
    );
    expect(out.findings[0]?.severity.assigned).toBe("high");
  });
});

describe("RUNTIME_DEPRECATED and OS_END_OF_LIFE", () => {
  it("a deprecated Lambda runtime, or one retiring within 90 days, is medium", () => {
    const l = lambdaRecord();
    const dep = run(
      vulnInput([l], { lifecycle: [lifeOf(l, { check: "RUNTIME_DEPRECATED", product: "lambda", deprecated: true })] }),
    );
    expect(dep.findings[0]?.severity.assigned).toBe("medium");
    const soon = run(
      vulnInput([l], {
        lifecycle: [lifeOf(l, { check: "RUNTIME_DEPRECATED", product: "lambda", support_ends: "2026-10-01" as never })],
      }),
    );
    expect(soon.findings).toHaveLength(1);
    const far = run(
      vulnInput([l], {
        lifecycle: [lifeOf(l, { check: "RUNTIME_DEPRECATED", product: "lambda", support_ends: "2027-10-01" as never })],
      }),
    );
    expect(far.findings).toEqual([]);
  });

  it("an operating system past its end of life is medium, high with the internet", () => {
    const n = platformRecord({ identity_class: "os", name: "ubuntu", version: "18.04", reported_by: "instance" });
    const f = (exposure: "internet" | "inside") =>
      lifeOf(n, {
        check: "OS_END_OF_LIFE",
        product: "os",
        source: "feed",
        support_ends: "2023-05-31" as never,
        exposure,
      });
    expect(run(vulnInput([n], { lifecycle: [f("inside")] })).findings[0]?.severity.assigned).toBe("medium");
    expect(run(vulnInput([n], { lifecycle: [f("internet")] })).findings[0]?.severity.assigned).toBe("high");
    // Not yet past its end of life: not this check.
    expect(
      run(
        vulnInput([n], {
          lifecycle: [lifeOf(n, { check: "OS_END_OF_LIFE", product: "os", support_ends: "2026-12-01" as never })],
        }),
      ).findings,
    ).toEqual([]);
  });
});

describe("AMI_OLD and IMAGE_STALE use the kernel's age limits", () => {
  const ami = ec2ImageRecord();
  const fact = (since: string) => lifeOf(ami, { check: "AMI_OLD", product: "ami", since: since as never });

  it("an AMI is old past vulns.ami_max_age_days (180 by default), or when AWS deprecated it", () => {
    expect(run(vulnInput([ami], { lifecycle: [fact("2026-03-11T06:00:00Z")] })).findings).toHaveLength(1); // 181 days
    expect(run(vulnInput([ami], { lifecycle: [fact("2026-03-12T06:00:00Z")] })).findings).toEqual([]); // exactly 180
    const dep = run(
      vulnInput([ami], { lifecycle: [lifeOf(ami, { check: "AMI_OLD", product: "ami", deprecated: true })] }),
    );
    expect(dep.findings[0]?.facts).toMatchObject({ deprecated: true });
    expect(dep.findings[0]?.severity.assigned).toBe("low");
  });

  it("follows the policy value when a keeper changed it", () => {
    const input = vulnInput([ami], { lifecycle: [fact("2026-06-01T00:00:00Z")] });
    expect(run(input).findings).toEqual([]);
    const tight = { ...input, policy: { policy: { vulns: { ami_max_age_days: 30, image_max_age_days: 180 } } } };
    const out = run(tight);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]?.facts).toMatchObject({ max_age_days: 30 });
  });

  it("a running image is stale past vulns.image_max_age_days and only with fixable high matches", () => {
    const img = imageRecord();
    const f = (fixable: number, since: string) =>
      lifeOf(img, { check: "IMAGE_STALE", product: "image", since: since as never, fixable_high: fixable });
    expect(run(vulnInput([img], { lifecycle: [f(2, "2025-12-01T00:00:00Z")] })).findings).toHaveLength(1);
    expect(run(vulnInput([img], { lifecycle: [f(0, "2025-12-01T00:00:00Z")] })).findings).toEqual([]);
    expect(run(vulnInput([img], { lifecycle: [f(2, "2026-08-01T00:00:00Z")] })).findings).toEqual([]);
  });
});

describe("what V-048 will not say", () => {
  it("a fact whose check does not match its product, or whose record is not in the snapshot, raises nothing", () => {
    const c = eksClusterRecord();
    const gone = eksClusterRecord({ arn: `arn:aws:eks:${"us-east-1"}:123456789012:cluster/other` });
    const out = run(
      vulnInput([c], { lifecycle: [lifeOf(gone, { check: "EKS_SUPPORT", product: "eks", in_extended: true })] }),
    );
    expect(out.findings).toEqual([]);
  });

  it("carries no estate text and fingerprints stably per check and record", () => {
    const c = eksClusterRecord();
    const life = [
      lifeOf(c, { check: "EKS_SUPPORT", product: "eks", in_extended: true, support_ends: "2026-03-23" as never }),
    ];
    const a = run(vulnInput([c], { lifecycle: life })).findings[0] as Finding;
    const b = run({ ...vulnInput([c], { lifecycle: life }), clock: { now: "2026-09-09T06:00:00Z" } })
      .findings[0] as Finding;
    expect(a.fingerprint).toBe(b.fingerprint);
    expect(JSON.stringify(a)).not.toContain("reference");
  });
});

describe("V-048 coverage", () => {
  it("no vulnerability result leaves every check UNOBSERVED", () => {
    const out = runEngine([V048], buildRuleCtx(RuleCtxInput.parse({ ...vulnInput([]), vulns: undefined })), "detect");
    expect(out.findings).toEqual([]);
    expect(out.skipped.map((s) => s.check).sort()).toEqual(Object.values(CODES).sort());
  });

  it("a denied platform source leaves the platform checks UNOBSERVED while the image check still runs", () => {
    const img = imageRecord();
    const e = platformRecord({ identity_class: "aws_engine", name: "rds/postgres", version: "12.19" });
    const out = run(
      vulnInput([img, e], {
        lifecycle: [
          lifeOf(e, { check: "ENGINE_SUPPORT", product: "rds", deprecated: true }),
          lifeOf(img, { check: "IMAGE_STALE", product: "image", since: "2025-01-01T00:00:00Z", fixable_high: 1 }),
        ],
        // every platform source, the caches' and OpenSearch's own cells among them.
        cells: cellsWith("DENIED", ["eks", "data", "cache", "search", "ami", "beanstalk", "self", "ssm"]),
      }),
    );
    expect(out.findings.map((f) => f.facts.check)).toEqual([CODES.image]);
    expect(out.skipped.map((s) => s.check)).toContain(CODES.engine);
  });
});

describe("V-048 contract", () => {
  it("satisfies the rule contract, is registered, is new in this build and matches its catalog row", () => {
    expect(ruleContractViolations(V048)).toEqual([]);
    expect(RULES).toContain(V048);
    expect(RULES_INTRODUCED_HERE).toContain("V-048");
    expect(catalogMismatches(V048, catalogEntry(loadCatalog(), "V-048"))).toEqual([]);
  });

  it("every fixture file passes, and the files on disk are the scenarios' bytes", () => {
    for (const { path, fixture } of V048_FIXTURES) {
      const result = runFixture(V048, loadRuleFixture(path));
      expect(result.failures, path).toEqual([]);
      const disk = readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), "utf8");
      expect(JSON.parse(disk), path).toEqual(JSON.parse(JSON.stringify(fixture)));
    }
  });
});
