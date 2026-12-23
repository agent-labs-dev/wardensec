import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { ACCOUNT, CLUSTER, healthyReceipts, OTHER_ACCOUNT, receipt, resetCounters } from "../__fixtures__/estate.js";
import {
  ALLOWED_HOST,
  ANYONE,
  account,
  imageEstate,
  ORG_ECR,
  OUTSIDE,
  podRecord,
  pullTo,
  registryH,
  repositoryRecord,
  V023_FIXTURES,
  v023Input,
} from "../__fixtures__/V-023.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V023 } from "./V-023.js";

// V-023 Registry exfiltration and provenance: repository policies and tag mutability from ecr.repository, and the
// registry and pin of each running image from k8s.pod.

function run(input: ReturnType<typeof v023Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V023], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();

describe("V-023 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V023)).toEqual([]);
    expect(RULES).toContain(V023);
    expect(RULES_INTRODUCED_HERE).toContain("V-023");
    expect(catalogMismatches(V023, catalogEntry(loadCatalog(), "V-023"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V023_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V023, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("the registry side", () => {
  it("reads NotAction as admitting every pull it does not name, and a wildcard action as naming them", () => {
    const notAction = { Effect: "Allow", NotAction: ["ecr:PutImage"], Principal: ANYONE };
    const star = { Effect: "Allow", Action: ["ECR:*"], Principal: ANYONE };
    const push = { Effect: "Allow", Action: ["ecr:PutImage"], Principal: ANYONE };
    const { findings } = run(
      v023Input([
        repositoryRecord("not-action", { statements: [notAction] }),
        repositoryRecord("star", { statements: [star] }),
        repositoryRecord("push-only", { statements: [push] }),
      ]),
    );
    expect(checks(findings)).toEqual(["repo_public", "repo_public"]);
  });

  it("never calls a known external account outside the organization, and flags an unread-membership account", () => {
    const allow = {
      known_external_accounts: [{ id: OUTSIDE, reason: "vendor", expires: "2027-01-01T00:00:00Z" }],
    };
    const known = run(
      v023Input([repositoryRecord("vendor", { statements: [pullTo(account(OUTSIDE))] })], {
        policy: { allowlists: allow } as never,
      }),
    );
    expect(checks(known.findings)).toEqual([]);
    // No orgs receipt at all: membership is unread, never treated as inside the organization.
    const unread = run(
      v023Input([repositoryRecord("other", { statements: [pullTo(account(OTHER_ACCOUNT))] })], {
        receipts: [...healthyReceipts().filter((r) => r.collector !== "orgs"), receipt("ecr")],
      }),
    );
    expect(checks(unread.findings)).toEqual(["repo_external"]);
    expect(unread.findings[0]?.facts).toMatchObject({
      external_accounts: 0,
      undecided_accounts: 1,
      org_membership_observed: false,
    });
    expect(unread.findings[0]?.coverage_note).toMatch(/could not confirm the account is in the organization/);
    expect(unread.findings[0]?.severity.floor).toBe("medium");
    // In scope is in the organisation.
    const own = run(v023Input([repositoryRecord("own", { statements: [pullTo(account(ACCOUNT))] })]));
    expect(checks(own.findings)).toEqual([]);
  });

  it("reports an outside account even when ListAccounts was refused, with unread membership and the same severity", () => {
    const outside = [repositoryRecord("other", { statements: [pullTo(account(OUTSIDE))] })];
    const withOrgs = (orgs: ReturnType<typeof receipt>) =>
      run(
        v023Input(outside, {
          receipts: [...healthyReceipts().filter((r) => r.collector !== "orgs"), orgs, receipt("ecr")],
        }),
      );
    const read = withOrgs(receipt("orgs")).findings;
    expect(checks(read)).toEqual(["repo_external"]);
    expect(read[0]?.facts).toMatchObject({ external_accounts: 1, undecided_accounts: 0 });
    expect(read[0]?.coverage_note).toBeUndefined();
    const partial = receipt("orgs");
    partial.errors = [{ api: "organizations:ListAccounts", code: "AccessDeniedException", count: 1 }];
    const unread = withOrgs(partial).findings;
    expect(checks(unread)).toEqual(["repo_external"]);
    expect(unread[0]?.facts).toMatchObject({
      external_accounts: 0,
      undecided_accounts: 1,
      org_membership_observed: false,
    });
    expect(unread[0]?.coverage_note).toMatch(/could not confirm the account is in the organization/);
    expect(unread[0]?.severity.floor).toBe(read[0]?.severity.floor);
    expect(read[0]?.exposure.external_principal).toBe(true);
    expect(unread[0]?.exposure.external_principal).toBe(false);
  });

  it("classifies a non-hub repository against its own account's organization read, not the hub's", () => {
    const base = repositoryRecord("member-repo", { statements: [pullTo(account(OUTSIDE))] });
    const memberRepo = { ...base, source: { ...base.source, account: OTHER_ACCOUNT } };
    const { findings } = run(
      v023Input([memberRepo], {
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "orgs"),
          receipt("orgs", { status: "FAILED", reason: "AccessDenied", account: ACCOUNT, region: "global" }),
          receipt("orgs", { status: "OK", account: OTHER_ACCOUNT, region: "global" }),
          receipt("ecr", { account: OTHER_ACCOUNT }),
        ],
      }),
    );
    expect(checks(findings)).toEqual(["repo_external"]);
    expect(findings[0]?.facts).toMatchObject({ external_accounts: 1, undecided_accounts: 0 });
    expect(findings[0]?.coverage_note).toBeUndefined();
  });

  it("judges a repository whose policy was not read on its mutability alone", () => {
    const { findings } = run(v023Input([repositoryRecord("unread", { mutability: "MUTABLE" })]));
    expect(checks(findings)).toEqual(["tag_mutable"]);
  });

  it("files the image checks when the ecr read failed, and only those", () => {
    const { findings } = run(
      v023Input([repositoryRecord("open", { statements: [pullTo(ANYONE)] }), ...imageEstate()], {
        receipts: [...healthyReceipts(), receipt("ecr", { status: "FAILED", reason: "AccessDenied" })],
      }),
    );
    expect(new Set(checks(findings))).toEqual(new Set(["image_off_allowlist", "image_unpinned"]));
  });
});

describe("the runtime side", () => {
  it("with a listed registry, judges each image's keyed host against the list and nothing else", () => {
    const { findings } = run(
      v023Input(
        [
          podRecord("listed", [{ host: ALLOWED_HOST, pinned: true }]),
          podRecord("org-ecr-not-listed", [{ host: ORG_ECR, pinned: true }]),
        ],
        { policy: { image_registries_h: [registryH(ALLOWED_HOST)] } as never },
      ),
    );
    expect(findings.map((f) => [f.facts.check, f.facts.allowlist])).toEqual([["image_off_allowlist", "listed"]]);
    expect(findings[0]?.title).toBe(TITLES.IMAGE_OFF_ALLOWLIST);
    expect(findings[0]?.cluster).toBe(CLUSTER);
    expect(findings[0]?.evidence[0]?.fields).toEqual(["material.spec.containers[0].image_registry_h"]);
  });

  it("with the list empty, an ECR image of an unread-membership account still emits a finding with the same severity", () => {
    const outsideEcr = `${OUTSIDE}.dkr.ecr.us-east-1.amazonaws.com`;
    const { findings } = run(
      v023Input([podRecord("foreign", [{ host: outsideEcr, pinned: true }])], {
        receipts: [...healthyReceipts().filter((r) => r.collector !== "orgs"), receipt("ecr")],
      }),
    );
    const read = run(v023Input([podRecord("foreign", [{ host: outsideEcr, pinned: true }])]));
    expect(read.findings.map((f) => [f.facts.check, f.facts.off_allowlist])).toEqual([["image_off_allowlist", 1]]);
    expect(findings.map((f) => f.facts.check)).toEqual(["image_off_allowlist"]);
    expect(findings[0]?.facts).toMatchObject({
      containers: 1,
      undecided_containers: 1,
      off_allowlist: 0,
      allowlist: "org_ecr",
      org_membership_observed: false,
    });
    expect(findings[0]?.coverage_note).toMatch(/could not confirm the account is in the organization/);
    expect(findings[0]?.severity.floor).toBe(read.findings[0]?.severity.floor);
    expect(findings[0]?.evidence[0]?.fields).toEqual(["material.spec.containers[0].image_registry_h"]);
  });

  it("is UNOBSERVED for the image checks when k8s failed, and still files the repository checks", () => {
    const { findings, skipped } = run(
      v023Input([repositoryRecord("open", { statements: [pullTo(ANYONE)] }), ...imageEstate()], {
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "k8s"),
          receipt("ecr"),
          receipt("k8s", { status: "FAILED", reason: "AccessDenied", cluster: CLUSTER }),
        ],
      }),
    );
    expect(checks(findings)).toEqual(["repo_public"]);
    expect(skipped).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ check: "image_off_allowlist" }),
        expect.objectContaining({ check: "image_unpinned" }),
      ]),
    );
  });
});
