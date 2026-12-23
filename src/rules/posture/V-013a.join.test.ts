import { describe, expect, it } from "vitest";
import { imdsDefaults, instance, instanceWithoutMetadataOptions } from "../../collectors/aws/__fixtures__/ec2.js";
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
import { TITLES, V013A } from "./V-013a.js";

// The producer → consumer join V-013a depends on: the ec2 arm lifts instances and the AccountLevel defaults off their
// pages, the normaliser keeps MetadataOptions as trusted enums/ints and the launch template as a keyed hash, and the
// rule joins an instance to its nodegroup by that hash without reading a name. DescribeInstances carries no
// `LaunchTemplate` object (the SDK Instance type has none; the association is the reserved system tag
// `aws:ec2launchtemplate:id`), which run/pages/ec2.ts lifts into the field kinds.ts names: the node item below carries
// the tag, as the API returns it, and nothing else.

const INSTANCE_2 = "i-0123456789abcdef1";
const INSTANCE_3 = "i-0123456789abcdef2";
const LT_ID = "lt-0123456789abcdef0";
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

describe("V-013a on ec2 pages", () => {
  it("Ec2Join → normaliseEvidence → V-013a grades the defaults, joins the node by launch template and quarantines names", () => {
    const join = new Ec2Join();
    const items = [
      ...join.absorb(
        page("ec2:DescribeInstances", {
          Reservations: [
            {
              Instances: [
                instance({ MetadataOptions: { State: "applied", HttpTokens: "optional", HttpPutResponseHopLimit: 1 } }),
                instance({
                  InstanceId: INSTANCE_2,
                  MetadataOptions: { State: "applied", HttpTokens: "required", HttpPutResponseHopLimit: 2 },
                  Tags: [
                    { Key: "eks:nodegroup-name", Value: "ng-a" },
                    { Key: "aws:ec2launchtemplate:id", Value: LT_ID },
                    { Key: "aws:ec2launchtemplate:version", Value: "3" },
                  ],
                }),
                instanceWithoutMetadataOptions({ InstanceId: INSTANCE_3 }),
              ],
            },
          ],
        }),
      ),
      ...join.absorb(page("ec2:GetInstanceMetadataDefaults", imdsDefaults({ HttpTokens: "optional" }))),
    ];
    expect(items.map((i) => i.kind)).toEqual(["ec2.instance", "ec2.instance", "ec2.instance", "ec2.imds_defaults"]);

    const handles = new HandleTable({ rng: seededRng(11) });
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
    expect(ng.record.material).toMatchObject({ launchTemplate: { id_h: keyed(LT_ID), version: "3" } });
    const node = evidence.find((r) => r.kind === "ec2.instance" && r.resource.stable_id_h === keyed(INSTANCE_2));
    expect(node?.material).toMatchObject({
      MetadataOptions: { HttpTokens: "required", HttpPutResponseHopLimit: 2 },
      LaunchTemplate: { LaunchTemplateId_h: keyed(LT_ID), Version: "3" },
    });
    expect(Object.keys(node?.untrusted ?? {})).toEqual(
      expect.arrayContaining(["material.KeyName", "material.Tags[0].Key", "material.Tags[0].Value"]),
    );

    const out = runEngine([V013A], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence }))), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings.map((f) => f.title).sort()).toEqual(
      [
        TITLES.defaults,
        TITLES.instance_imdsv1,
        TITLES.node_hop,
        TITLES.instance_unobserved,
        TITLES.set,
        TITLES.set_grew,
      ].sort(),
    );
    const nodeFinding = out.findings.find((f) => f.title === TITLES.node_hop);
    expect(nodeFinding?.facts).toMatchObject({ eks_node: true, hop_limit: 2 });
    expect(nodeFinding?.evidence.map((c) => c.ref)).toEqual([node?.eid, ng.record.eid]);
    expect(out.findings.find((f) => f.facts.subject === "set")?.facts).toMatchObject({
      instances: 3,
      weak_instances: 2,
      eks_nodes: 1,
      undecided_instances: 1,
      launch_templates: 1,
    });
    // No raw identifier, name or tag reaches a finding.
    const serialised = JSON.stringify(out.findings);
    for (const raw of [LT_ID, INSTANCE_2, "example-node", "example-nodes", "ng-a", "example-key"]) {
      expect(serialised).not.toContain(raw);
    }
  });
});
