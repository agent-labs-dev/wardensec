import { describe, expect, it } from "vitest";
import { instance } from "../../collectors/aws/__fixtures__/ec2.js";
import { nodegroupFixture } from "../../collectors/aws/__fixtures__/eks.js";
import { jsonReady } from "../../collectors/aws/json.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { type EvidenceRecord, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { Ec2Join } from "../../run/pages/ec2.js";
import { ACCOUNT, baseInput, NOW, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V013 } from "./V-013.js";

// The producer → consumer join V-013 depends on: DescribeInstances carries a template only as the reserved system tags
// `aws:ec2launchtemplate:id` / `:version`, which run/pages/ec2.ts lifts into LaunchTemplate.{LaunchTemplateId,Version};
// the normaliser keys the id and keeps the version as a token, and the rule groups instances by that keyed id and joins
// the nodegroup that launches from it — never by a name.

const LT_NODE = "lt-0123456789abcdef0";
const LT_APP = "lt-0fedcba9876543210";
const keyed = keyedHasher();

function page(api: string, body: unknown): RawPage {
  return {
    collector: "ec2",
    source: { api, account: ACCOUNT, region: REGION, page: 1, response_sha256: sha256Hex(api), request: {} },
    observed_at: NOW,
    items: 1,
    body: jsonReady(body),
  };
}

function ctx(handles: HandleTable, api: string): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: REGION,
    observed_at: NOW,
    source: { api, page: 1, response_sha256: sha256Hex(api) },
    keyed,
    handles,
  };
}

const fromTemplate = (
  id: string,
  lt: string,
  version: string,
  tokens: "optional" | "required",
  hop: number,
  at: string,
) =>
  instance({
    InstanceId: id,
    LaunchTime: new Date(at),
    MetadataOptions: { State: "applied", HttpTokens: tokens, HttpPutResponseHopLimit: hop },
    Tags: [
      { Key: "Name", Value: "example-app" },
      { Key: "aws:ec2launchtemplate:id", Value: lt },
      { Key: "aws:ec2launchtemplate:version", Value: version },
    ],
  });

describe("V-013 on ec2 pages", () => {
  it("Ec2Join → normaliseEvidence → V-013 groups by keyed template, picks the newest version and joins the nodegroup", () => {
    const join = new Ec2Join();
    const items = join.absorb(
      page("ec2:DescribeInstances", {
        Reservations: [
          {
            Instances: [
              fromTemplate("i-0123456789abcdef1", LT_NODE, "3", "required", 2, "2026-08-01T00:00:00.000Z"),
              fromTemplate("i-0123456789abcdef2", LT_NODE, "3", "required", 2, "2026-08-02T00:00:00.000Z"),
              fromTemplate("i-0123456789abcdef3", LT_APP, "1", "optional", 1, "2026-08-01T00:00:00.000Z"),
              fromTemplate("i-0123456789abcdef4", LT_APP, "2", "optional", 1, "2026-08-05T00:00:00.000Z"),
            ],
          },
        ],
      }),
    );
    const handles = new HandleTable({ rng: seededRng(13) });
    const evidence: EvidenceRecord[] = [];
    for (const item of items) {
      const r = normaliseEvidence(item.kind, item.raw, ctx(handles, item.source.api));
      expect(r.ok, r.ok ? "" : r.detail).toBe(true);
      if (r.ok) evidence.push(r.record);
    }
    const ng = normaliseEvidence(
      "eks.nodegroup",
      jsonReady(nodegroupFixture("example-cluster", "ng-a")),
      ctx(handles, "eks:DescribeNodegroup"),
    );
    expect(ng.ok).toBe(true);
    if (!ng.ok) return;
    evidence.push(ng.record);
    expect(ng.record.material).toMatchObject({ launchTemplate: { id_h: keyed(LT_NODE) } });
    for (const r of evidence.filter((e) => e.kind === "ec2.instance")) {
      expect(r.material).toMatchObject({ LaunchTemplate: { LaunchTemplateId_h: expect.any(String) } });
      expect(typeof (r.material as { LaunchTemplate: { Version: unknown } }).LaunchTemplate.Version).toBe("string");
    }

    const out = runEngine([V013], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence }))), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings.map((f) => f.title).sort()).toEqual([TITLES.imdsv1, TITLES.node_hop].sort());
    const node = out.findings.find((f) => f.title === TITLES.node_hop);
    expect(node?.facts).toMatchObject({ launch_template_h: keyed(LT_NODE), eks_node: true, cohort_instances: 2 });
    expect(node?.evidence.map((c) => c.ref)).toContain(ng.record.eid);
    const app = out.findings.find((f) => f.title === TITLES.imdsv1);
    expect(app?.facts).toMatchObject({ launch_template_h: keyed(LT_APP), cohort_instances: 1, weak_instances: 2 });
    // No raw identifier, name or tag reaches a finding.
    const serialised = JSON.stringify(out.findings);
    for (const raw of [LT_NODE, LT_APP, "i-0123456789abcdef", "example-app", "ng-a"]) {
      expect(serialised).not.toContain(raw);
    }
  });
});
