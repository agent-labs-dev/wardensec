import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { planWords } from "../../defend/plan-words.js";
import { perimeterHand } from "../hands/iam-perimeter.js";
import { frozenClass } from "../judge/class.js";
import { buildPlan } from "../judge/plan.js";
import type { DefendTarget } from "../parse.js";
import { readResponsePlan } from "../plan/records.js";
import { sessionPolicyFor } from "../session-policy.js";
import {
  normalizeEgress,
  outsideAddresses,
  perimeterCheck,
  perimeterDocument,
  perimeterPolicyArn,
} from "./perimeter.js";
import { actionOf, type DefendAction } from "./table.js";

// The perimeter act attaches only the account's fixed Wardensec-Defend-Perimeter, by that ARN, and refuses
// `perimeter_stale` when the inventory's egress set differs from the policy's; it is standard unless the role was used
// from outside the estate in the last 30 days, when it is critical.

type Obj = { [k: string]: Json };
const ACCT = "444455556666";
const ROLE = `arn:aws:iam::${ACCT}:role/app/orders-api`;
const PERIMETER = perimeterPolicyArn("aws", ACCT);
const EGRESS = ["198.51.100.7/32", "203.0.113.10/32"];
const A = actionOf("aws.iam.role.perimeter") as DefendAction;

describe("the perimeter row", () => {
  it("tags, then attaches the fixed perimeter; detaches and untags to undo; standard unless used outside", () => {
    expect(A.apply.steps).toEqual(["tag_role", "attach_perimeter"]);
    expect(A.apply.inverse).toEqual(["detach_perimeter", "untag_role"]);
    expect(A.hold).toEqual({ by: "reassert_tag", key: "wardensec-perimeter" });
    expect(A.boxes).toEqual({ default_s: 24 * 3600, max_s: 72 * 3600 });
    expect(A.class.raises).toContain("used_outside_estate");
    expect(A.class.raises).not.toContain("workload_consumer");
    const target = {
      cloud: "aws",
      account: ACCT,
      region: "global",
      type: "iam.role",
      arn: ROLE,
      unique_id: "AROAEXAMPLEEXAMPLE01",
    } as DefendTarget;
    const evidence = { kind: "finding", subjects: [{ arn: ROLE, unique_id: "AROAEXAMPLEEXAMPLE01" }] } as Obj;
    const cls = (used: boolean) =>
      frozenClass({
        action: A,
        target,
        evidence,
        signed: { crown_jewel_accounts: [], raise_class: [] },
        inventory: {
          cluster_node: false,
          node_may_be_reclaimed: false,
          console_signin: false,
          keys_used_24h: 0,
          workload_consumer: true,
          used_outside_estate: used,
        },
        live_after: 1,
        max_live: 20,
      });
    expect(cls(true).raises).toContain("used_outside_estate");
    expect(cls(true).cls).toBe("critical");
    expect(cls(false).raises).not.toContain("used_outside_estate");
  });

  it("binds the fixed perimeter ARN, and the session may attach nothing else", () => {
    const target = {
      cloud: "aws",
      account: ACCT,
      region: "global",
      type: "iam.role",
      arn: ROLE,
      unique_id: "AROAEXAMPLEEXAMPLE01",
    } as DefendTarget;
    const out = buildPlan({
      plan_id: "01JA2B3C4D5E6F7G8H9J0K1M2N",
      request_sha256: "a".repeat(64),
      at: "2026-10-19T12:00:00Z",
      verifier_build: "b".repeat(64),
      intent: "apply",
      evidence_check: "c".repeat(64),
      census: 2,
      second_path: "mail",
      items: [
        {
          action: A,
          target,
          time_box_s: A.boxes.default_s,
          observed: {
            identity: "AROAEXAMPLEEXAMPLE01",
            prior: { attached: [] },
            blast: {},
            caveats: [],
            partial: false,
          },
          cls: { cls: "standard", raises: [], raised_by_settings: false, class_inputs_sha256: "d".repeat(64) },
        },
      ],
    });
    expect(out.ok).toBe(true);
    const fwd = ((((out as { plan: Obj }).plan.items as Obj[])[0] as Obj).binding as Obj).forward as Obj[];
    expect(fwd.map((s) => s.op)).toEqual(["tag_role", "attach_perimeter"]);
    expect((fwd[1] as Obj).params).toEqual({ PolicyArn: PERIMETER });
    // The literal session policy pins iam:PolicyARN to the perimeter.
    const body = {
      plan: { items: [{ action: A.id, target, binding: { forward: fwd.map((s, i) => ({ ...s, i })) } }] },
    } as unknown as Obj;
    const p = sessionPolicyFor({ body, item: 0, step: { ...(fwd[1] as Obj), i: 1 }, mode: "act" });
    expect(p.ok).toBe(true);
    const text = JSON.stringify((p as { policy: unknown }).policy);
    expect(text).toContain('"iam:PolicyARN":"arn:aws:iam::444455556666:policy/wardensec/Wardensec-Defend-Perimeter"');
    expect(text).toContain("iam:AttachRolePolicy");
  });
});

describe("perimeterCheck", () => {
  it("passes the template's document for the inventory's egress set, in any order and key order", () => {
    const doc = perimeterDocument([...EGRESS].reverse());
    expect(perimeterCheck(doc as unknown as Json, EGRESS)).toBeNull();
    expect(perimeterCheck(JSON.stringify(doc), [...EGRESS].reverse())).toBeNull();
    const shuffled = JSON.stringify({ Statement: doc.Statement, Version: doc.Version });
    expect(perimeterCheck(shuffled, EGRESS)).toBeNull();
    expect(perimeterCheck(perimeterDocument([]) as unknown as Json, [])).toBeNull();
  });

  it("accepts only the exact earlier perimeter throughout a member rollout", () => {
    const clause = (Sid: string, key: string, variable: string) => ({
      Sid,
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: {
        Null: { [key]: "false" },
        StringNotEquals: { [key]: variable },
        BoolIfExists: { "aws:ViaAWSService": "false" },
      },
    });
    const guards = [
      clause("WardensecInstanceVpc", "aws:ec2InstanceSourceVPC", ["$", "{aws:SourceVpc}"].join("")),
      clause("WardensecInstanceAddress", "aws:ec2InstanceSourcePrivateIPv4", ["$", "{aws:VpcSourceIp}"].join("")),
    ];
    const legacy = (egress?: string | string[]) =>
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          ...guards,
          ...(egress
            ? [
                {
                  Sid: "WardensecEstateEgress",
                  Effect: "Deny",
                  Action: "*",
                  Resource: "*",
                  Condition: {
                    Null: { "aws:SourceVpc": "true" },
                    NotIpAddress: { "aws:SourceIp": egress },
                    BoolIfExists: { "aws:ViaAWSService": "false" },
                  },
                },
              ]
            : []),
        ],
      });
    expect(perimeterCheck(legacy(), [])).toBeNull();
    expect(perimeterCheck(legacy(EGRESS), EGRESS)).toBeNull();
    expect(perimeterCheck(legacy("198.51.100.7/32"), ["198.51.100.7/32"])).toBeNull();
    expect(perimeterCheck(legacy(EGRESS), [])).toBe("perimeter_stale");
    for (const altered of [
      legacy(EGRESS).replace("Deny", "Allow"),
      legacy(EGRESS).replace("StringNotEquals", "StringNotEqualsIfExists"),
      legacy(EGRESS).replace("NotIpAddress", "NotIpAddressIfExists"),
    ])
      expect(perimeterCheck(altered, EGRESS)).toBe("defend_policy_tampered");
  });

  it("refuses perimeter_stale when the egress set differs, and defend_policy_tampered for any other document", () => {
    expect(perimeterCheck(perimeterDocument(EGRESS) as unknown as Json, ["198.51.100.7/32"])).toBe("perimeter_stale");
    expect(perimeterCheck(perimeterDocument([]) as unknown as Json, EGRESS)).toBe("perimeter_stale");
    expect(perimeterCheck(perimeterDocument(EGRESS) as unknown as Json, [...EGRESS, "192.0.2.1/32"])).toBe(
      "perimeter_stale",
    );
    const doc = perimeterDocument(EGRESS);
    const tampered = [
      JSON.stringify(doc).replace('"Deny"', '"Allow"'),
      JSON.stringify(doc).replace("BoolIfExists", "Bool"),
      JSON.stringify(doc).replace("198.51.100.7/32", "0.0.0.0/0"),
      JSON.stringify({ ...doc, Statement: doc.Statement.slice(1) }),
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
      "not json",
    ];
    for (const t of tampered) expect(perimeterCheck(t, EGRESS), t).toBe("defend_policy_tampered");
  });

  it("names the addresses outside the estate that used the role", () => {
    expect(outsideAddresses(["198.51.100.7", "192.0.2.9", "192.0.2.9", "203.0.113.10"], EGRESS)).toEqual(["192.0.2.9"]);
    expect(() => normalizeEgress(["10.0.0.0/8"])).toThrow(RangeError);
  });
});

describe("the perimeter hand", () => {
  function world(doc: string) {
    const attached = new Set<string>();
    const calls: string[] = [];
    const hand = perimeterHand({
      reader: {
        listAttachedRolePolicies: () =>
          Promise.resolve({ items: [...attached].map((policyArn) => ({ policyArn })), next: null }),
        getPolicy: () => Promise.resolve({ defaultVersionId: "v3" }),
        getPolicyVersion: () => Promise.resolve({ document: doc }),
      },
      writer: () => ({
        attachRolePolicy: (_n, arn) => {
          calls.push(`attach ${arn}`);
          attached.add(arn);
          return Promise.resolve({});
        },
        detachRolePolicy: (_n, arn) => {
          calls.push(`detach ${arn}`);
          attached.delete(arn);
          return Promise.resolve({});
        },
      }),
      egress: () => Promise.resolve(EGRESS),
      now: () => 0,
      sleep: () => Promise.resolve(),
    });
    return { hand, attached, calls };
  }
  const call = (op: string, PolicyArn: string = PERIMETER): Obj => ({
    item: 0,
    step: 1,
    op,
    account: ACCT,
    region: "global",
    resource_arn: ROLE,
    params: { PolicyArn },
  });

  it("attaches the current perimeter, reads it back, and detaches only it", async () => {
    const w = world(JSON.stringify(perimeterDocument(EGRESS)));
    expect(await w.hand.call("h", call("attach_perimeter"))).toEqual({ outcome: "ok" });
    expect(await w.hand.call("h", call("attach_perimeter"))).toEqual({ outcome: "already" });
    expect(await w.hand.readBack("h", [call("attach_perimeter")])).toBe(true);
    const inv = w.hand.inverse("h", call("attach_perimeter"));
    expect(inv).toMatchObject({ op: "detach_perimeter", params: { PolicyArn: PERIMETER } });
    expect(await w.hand.call("h", inv as unknown as Obj)).toEqual({ outcome: "ok" });
    expect(await w.hand.call("h", inv as unknown as Obj)).toEqual({ outcome: "already" });
    expect(w.calls).toEqual([`attach ${PERIMETER}`, `detach ${PERIMETER}`]);
  });

  it("refuses a stale or altered perimeter, and any other policy, before attaching anything", async () => {
    const stale = world(JSON.stringify(perimeterDocument(["198.51.100.7/32"])));
    expect(await stale.hand.call("h", call("attach_perimeter"))).toEqual({ outcome: "PerimeterStale" });
    const altered = world(JSON.stringify(perimeterDocument(EGRESS)).replace('"Deny"', '"Allow"'));
    expect(await altered.hand.call("h", call("attach_perimeter"))).toEqual({ outcome: "DefendPolicyTampered" });
    const other = world(JSON.stringify(perimeterDocument(EGRESS)));
    for (const arn of [
      `arn:aws:iam::${ACCT}:policy/AdministratorAccess`,
      "arn:aws:iam::aws:policy/AdministratorAccess",
      `arn:aws:iam::111122223333:policy/wardensec/Wardensec-Defend-Perimeter`,
    ]) {
      expect(await other.hand.call("h", call("attach_perimeter", arn))).toEqual({ outcome: "BadParams" });
    }
    expect([...stale.calls, ...altered.calls, ...other.calls]).toEqual([]);
  });
});

describe("a plan's perimeter step used from outside the estate", () => {
  const vector = JSON.parse(
    readFileSync(join(import.meta.dirname, "..", "plan", "__vectors__", "plans", "20.json"), "utf8"),
  ) as { text: string };
  const base = JSON.parse(vector.text) as Obj;
  const withOutside = (cls: string, tranche: string): Obj => {
    const p = structuredClone(base) as Obj;
    const steps = p.steps as Obj[];
    const s = steps.find((x) => x.act === "aws.iam.role.perimeter") as Obj;
    s.facts = { ...(s.facts as Obj), outside_use: { addresses: 2, last_at: "2026-10-18T22:10:00Z" } };
    s.class = cls;
    s.tranche = tranche;
    return p;
  };

  it("is critical and held, and its words say who would lose access", () => {
    const p = withOutside("critical", "held");
    const { preview: _p, ...body } = p;
    const words = planWords(body as never).join("\n");
    expect(words).toContain(
      "This role was used from 2 addresses outside your network in the last 30 days, most recently at 2026-10-18T22:10:00Z; whoever calls from there, such as a CI runner or a partner, loses AWS access while the perimeter lasts.",
    );
  });

  it("is refused by the strict reader when such a step is standard, or the fact rides on another act", () => {
    expect(readResponsePlan(withOutside("standard", "now"))).toMatchObject({ ok: false, reason: "schema" });
    const other = structuredClone(base) as Obj;
    const fence = (other.steps as Obj[]).find((x) => x.act === "aws.iam.role.fence") as Obj;
    fence.facts = { ...(fence.facts as Obj), outside_use: { addresses: 1, last_at: "2026-10-18T22:10:00Z" } };
    expect(readResponsePlan(other)).toMatchObject({ ok: false, reason: "schema" });
  });
});
