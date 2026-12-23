import { describe, expect, it } from "vitest";
import { securityGroup } from "../../collectors/aws/__fixtures__/ec2.js";
import { dbInstance } from "../../collectors/aws/__fixtures__/rds.js";
import { jsonReady } from "../../collectors/aws/json.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { type CollectorId, type EvidenceRecord, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { Ec2Join } from "../../run/pages/ec2.js";
import { RdsJoin } from "../../run/pages/rds.js";
import { ACCOUNT, baseInput, NOW, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V014 } from "./V-014.js";

// The producer → consumer join V-014 depends on: DescribeDBInstances names its groups as VpcSecurityGroups[]
// .VpcSecurityGroupId and DescribeSecurityGroups names each by GroupId; the normaliser keys both with the same keyring,
// so the rule joins `VpcSecurityGroupId_h` to `GroupId_h` and reads the endpoint port and the literal any-address
// range — never an identifier, an address or a name.

const OPEN_SG = "sg-0aaaaaaaaaaaaaaa1";
const OFFICE_SG = "sg-0aaaaaaaaaaaaaaa2";
const keyed = keyedHasher();

function page(collector: CollectorId, api: string, body: unknown): RawPage {
  return {
    collector,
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

describe("V-014 on rds and ec2 pages", () => {
  it("RdsJoin + Ec2Join → normaliseEvidence → V-014 joins a public database to its world-open group by keyed id", () => {
    const items = [
      ...new RdsJoin().absorb(
        page("rds", "rds:DescribeDBInstances", {
          DBInstances: [
            dbInstance({
              PubliclyAccessible: true,
              VpcSecurityGroups: [
                { VpcSecurityGroupId: OPEN_SG, Status: "active" },
                { VpcSecurityGroupId: OFFICE_SG, Status: "active" },
              ],
            }),
            dbInstance({
              DBInstanceIdentifier: "app-replica",
              DbiResourceId: "db-EXAMPLECCCCCCCCCCCCCCCCCC",
              DBInstanceArn: `arn:aws:rds:${REGION}:${ACCOUNT}:db:app-replica`,
              PubliclyAccessible: false,
              VpcSecurityGroups: [{ VpcSecurityGroupId: OPEN_SG, Status: "active" }],
            }),
          ],
        }),
      ),
      ...new Ec2Join().absorb(
        page("ec2", "ec2:DescribeSecurityGroups", {
          SecurityGroups: [
            securityGroup({
              GroupId: OPEN_SG,
              GroupName: "orders-db",
              IpPermissions: [{ IpProtocol: "tcp", FromPort: 5432, ToPort: 5432, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }],
            }),
            securityGroup({ GroupId: OFFICE_SG, GroupName: "office" }),
          ],
        }),
      ),
    ];
    const handles = new HandleTable({ rng: seededRng(14) });
    const evidence: EvidenceRecord[] = [];
    for (const item of items) {
      const r = normaliseEvidence(item.kind, item.raw, ctx(handles, item.source.api));
      expect(r.ok, r.ok ? "" : r.detail).toBe(true);
      if (r.ok) evidence.push(r.record);
    }
    const db = evidence.find((e) => e.kind === "rds.instance" && e.material.PubliclyAccessible === true);
    expect(db?.material).toMatchObject({
      VpcSecurityGroups: [{ VpcSecurityGroupId_h: keyed(OPEN_SG) }, { VpcSecurityGroupId_h: keyed(OFFICE_SG) }],
      Endpoint: { Port: 5432 },
    });
    const group = evidence.find((e) => e.kind === "ec2.security_group" && e.material.GroupId_h === keyed(OPEN_SG));
    expect(group?.material).toMatchObject({ IpPermissions: [{ IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] });

    const out = runEngine([V014], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence }))), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings.map((f) => f.title)).toEqual([TITLES.db_world_open]);
    expect(out.findings[0]?.facts).toMatchObject({
      endpoint_port: 5432,
      groups: 2,
      groups_open: 1,
      engine: "postgres",
      publicly_accessible: true,
    });
    expect(out.findings[0]?.evidence.map((c) => c.ref)).toEqual([db?.eid, group?.eid]);
    // No raw identifier, address or name reaches a finding.
    const serialised = JSON.stringify(out.findings);
    for (const raw of [OPEN_SG, OFFICE_SG, "app-primary", "orders-db", "rds.amazonaws.com", "198.51.100"]) {
      expect(serialised).not.toContain(raw);
    }
  });
});
