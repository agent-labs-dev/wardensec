import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, parseTemplate } from "../../tools/cfn.js";
import { EVENT_FAMILIES } from "../model/event.js";
import { MANAGEMENT_ONLY, RECON_PATTERN, uncarriedCategory, WRITE_NAMES } from "../model/lane-forward.js";
import { HIGH_SIGNAL_NAMES } from "./event.js";
import {
  INTEGRITY_NAMES,
  INTEGRITY_RULE_NAMES,
  INTEGRITY_TRAIL_NAMES,
  LANE_UNCARRIED_NAMES,
  laneCarries,
  NOISE_NAMES,
  priorityNames,
  RECON_NAMES,
} from "./noise.js";
import { LR01_CUT_KEYS, LR01_NAMES } from "./rules/lr-01.js";

// (5.): the lists the forwarders and the hub rules carry are these lists, and the noise list drops nothing a lane rule
// reads.

const ROOT = join(import.meta.dirname, "..", "..");
const load = (name: string): CfnObject =>
  parseTemplate(readFileSync(join(ROOT, "infra", "cloudformation", name), "utf8"));
const resource = (t: CfnObject, id: string): CfnObject => (t.Resources as Record<string, CfnObject>)[id] as CfnObject;
const pattern = (t: CfnObject, id: string): CfnObject =>
  (resource(t, id).Properties as CfnObject).EventPattern as CfnObject;

// Names the lane rules key on (src/lane/rules). A name here is never noise.
const RULE_NAMES = [
  ...LR01_NAMES,
  ...LR01_CUT_KEYS.map((k) => k.slice(k.indexOf("|") + 1)),
  "CreateAccessKey",
  "CreateLoginProfile",
  "UpdateLoginProfile",
  "CreateUser",
  "CreateRole",
  "AttachUserPolicy",
  "AttachRolePolicy",
  "AttachGroupPolicy",
  "PutUserPolicy",
  "PutRolePolicy",
  "PutGroupPolicy",
  "CreatePolicy",
  "CreatePolicyVersion",
  "SetDefaultPolicyVersion",
  "UpdateAssumeRolePolicy",
  "ModifySnapshotAttribute",
  "ModifyImageAttribute",
  "ModifyDBSnapshotAttribute",
  "ModifyDBClusterSnapshotAttribute",
  "PutBucketPolicy",
  "PutBucketAcl",
  "CreateBucket",
  "PutBucketPublicAccessBlock",
  "DeleteBucketPublicAccessBlock",
  "PutAccountPublicAccessBlock",
  "DeleteAccountPublicAccessBlock",
  "RunInstances",
  "ConsoleLogin",
  "PutModelInvocationLoggingConfiguration",
  "DeleteModelInvocationLoggingConfiguration",
  "PutUseCaseForModelAccess",
  "DeleteRolePolicy",
  "TagRole",
  "UntagRole",
];

describe("the forwarders' lists", () => {
  it("never drop a high-signal name, an integrity verb or a name any lane rule reads", () => {
    for (const n of NOISE_NAMES) {
      expect(HIGH_SIGNAL_NAMES.has(n), n).toBe(false);
      expect(INTEGRITY_NAMES, n).not.toContain(n);
      expect(RULE_NAMES, n).not.toContain(n);
    }
    expect(new Set(NOISE_NAMES).size).toBe(NOISE_NAMES.length);
  });

  it("are rendered into the member template's forwarder, recon and integrity rules exactly", () => {
    const member = load("wardensec-member.yaml");
    const fwd = pattern(member, "TrailForwarder");
    expect(fwd).toEqual({
      source: [{ prefix: "aws." }],
      "detail-type": ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"],
      detail: { readOnly: [false, { exists: false }], eventName: [{ "anything-but": [...NOISE_NAMES] }] },
    });
    const recon = pattern(member, "TrailRecon");
    expect(recon).toEqual(RECON_PATTERN);
    expect((resource(member, "TrailRecon").Properties as CfnObject).State).toBe(
      "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS",
    );
    const integrity = pattern(member, "TrailIntegrity");
    const branches = integrity.$or as { detail: { eventSource: string[]; eventName: string[] } }[];
    const ofSource = (s: string) =>
      branches.filter((b) => b.detail.eventSource[0] === s).flatMap((b) => b.detail.eventName);
    expect(ofSource("events.amazonaws.com").sort()).toEqual([...INTEGRITY_RULE_NAMES].sort());
    expect(ofSource("cloudtrail.amazonaws.com").sort()).toEqual([...INTEGRITY_TRAIL_NAMES].sort());
    // The integrity rule watches every attempt: it carries no errorCode filter, and no readOnly filter either.
    expect(JSON.stringify(integrity)).not.toMatch(/errorCode|readOnly/);
  });

  it("route the high-signal names and the integrity verbs to the priority queue, sorted", () => {
    const hub = load("wardensec-hub.yaml");
    expect((pattern(hub, "LanePriorityInRule").detail as CfnObject).eventName).toEqual(priorityNames());
    for (const n of LR01_NAMES) expect(priorityNames()).toContain(n);
  });

  it("match only an AWS source at every hop", () => {
    const member = load("wardensec-member.yaml");
    const hub = load("wardensec-hub.yaml");
    const defend = load("wardensec-defend.yaml");
    for (const [t, id] of [
      [member, "TrailForwarder"],
      [member, "TrailIntegrity"],
      [member, "TrailRecon"],
      [hub, "LaneInRule"],
      [hub, "LanePriorityInRule"],
      [defend, "TrailRule"],
      [defend, "IntakeRule"],
    ] as const) {
      expect(pattern(t, id).source, id).toEqual([{ prefix: "aws." }]);
    }
  });
});

describe("the data-event filter at the hub bus", () => {
  it("is one filter, the drain's own test, on the lane, intake and wide order rules", () => {
    const hub = load("wardensec-hub.yaml");
    const defend = load("wardensec-defend.yaml");
    for (const [t, id] of [
      [hub, "LaneInRule"],
      [defend, "IntakeRule"],
      [defend, "OrderWideRule"],
    ] as const)
      expect((pattern(t, id).detail as CfnObject).eventCategory, id).toEqual(MANAGEMENT_ONLY);
    // An event the intake indexes and the drain drops would page as a suppressed lane, so both drop the same ones.
    const excluded = MANAGEMENT_ONLY[0]["anything-but"];
    for (const c of [...excluded, "Management", "Insight", undefined, null, 1])
      expect(uncarriedCategory(c), String(c)).toBe((excluded as readonly unknown[]).includes(c));
  });
});

describe("what the forwarders carry (review v1-14b)", () => {
  it("names only event-family names as uncarried, and carries none of the read and data families", () => {
    const all = new Set(Object.values(EVENT_FAMILIES).flat());
    for (const n of LANE_UNCARRIED_NAMES) expect(all.has(n as never), n).toBe(true);
    for (const family of ["ember_probe", "sign", "object_data", "session_mint"] as const) {
      expect(
        EVENT_FAMILIES[family].filter((n) => laneCarries(n, true)),
        family,
      ).toEqual([]);
    }
    for (const n of NOISE_NAMES) expect(laneCarries(n, true)).toBe(false);
    for (const n of RECON_NAMES) {
      expect(laneCarries(n, true)).toBe(true);
    }
    expect(laneCarries("ListUsers", false)).toBe(false);
    expect(laneCarries("StopLogging", false)).toBe(true);
  });
});

describe("the names recorded only as writes", () => {
  it("are family names, none of them on the read-only table, and none of the read and data families", () => {
    const all = new Set<string>(Object.values(EVENT_FAMILIES).flat());
    const readOnly = new Set(LANE_UNCARRIED_NAMES);
    expect(new Set(WRITE_NAMES).size).toBe(WRITE_NAMES.length);
    for (const n of WRITE_NAMES) {
      expect(all.has(n), n).toBe(true);
      expect(readOnly.has(n), n).toBe(false);
    }
    for (const family of ["ember_probe", "sign", "object_data", "session_mint", "iam_recon", "secret_recon"] as const)
      for (const n of EVENT_FAMILIES[family]) expect(WRITE_NAMES, `${family}/${n}`).not.toContain(n);
  });
});
