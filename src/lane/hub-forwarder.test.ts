import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, parseTemplate } from "../../tools/cfn.js";
import { envelope, matchesPattern, type Pattern } from "../../tools/forward-pattern.js";
import { expectedForwarders } from "../selfcheck/lane.js";

// the hub account's own CloudTrail writes reach the lane from the hub stack's forwarder, in every account shape.
// The organization hand-off deploys wardensec-member everywhere but the hub, and the install deploys no member stack, so
// a forwarder anywhere else would leave the hub account unread (a standalone account, a member of an organization, or
// its management account alike).

const ROOT = join(import.meta.dirname, "..", "..");
const load = (name: string): CfnObject =>
  parseTemplate(readFileSync(join(ROOT, "infra", "cloudformation", name), "utf8"));
const resources = (t: CfnObject): Record<string, CfnObject> => t.Resources as Record<string, CfnObject>;
const props = (t: CfnObject, id: string): CfnObject => resources(t)[id]?.Properties as CfnObject;

const hub = load("wardensec-hub.yaml");
const foundation = load("wardensec-boundaries.yaml");
const member = load("wardensec-member.yaml");
const org = load("wardensec-org.yaml");

// hub logical id -> the member template's rule it mirrors
const MIRRORS: Readonly<Record<string, string>> = {
  HubTrailForwarder: "TrailForwarder",
  HubTrailForwarderEcr: "TrailForwarderEcr",
  HubTrailIntegrity: "TrailIntegrity",
  HubTrailStackSetAdmin: "TrailStackSetAdmin",
};

describe("the hub account's own forwarder", () => {
  it("is made by the hub stack whatever the shape: no condition, the default bus, the trail bus as target", () => {
    for (const id of Object.keys(MIRRORS)) {
      const r = resources(hub)[id] as CfnObject;
      expect(r, id).toBeDefined();
      expect(r.Type).toBe("AWS::Events::Rule");
      expect(r.Condition, `${id} must not depend on the organization shape`).toBeUndefined();
      const p = props(hub, id);
      expect(p.EventBusName, `${id} sits on the default bus`).toBeUndefined();
      expect(p.Targets).toEqual([
        {
          Id: "hub",
          Arn: { "Fn::Sub": "arn:${AWS::Partition}:events:${AWS::Region}:${AWS::AccountId}:event-bus/wardensec-trail" },
          RoleArn: { "Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/Wardensec-Trail-Forward" },
        },
      ]);
    }
  });

  it("carries the member forwarder's names, states and patterns, so the lane reads the hub as it reads a member", () => {
    for (const [id, twin] of Object.entries(MIRRORS)) {
      const h = props(hub, id);
      const m = props(member, twin);
      expect(h.Name, id).toBe(m.Name);
      expect(h.State, id).toBe(m.State);
      expect(h.EventPattern, id).toEqual(m.EventPattern);
    }
  });

  it("is what the sweep's forwarder check expects in the hub account, recon off", () => {
    const want = expectedForwarders({
      partition: "aws",
      account: "111111111111",
      hubRegion: "us-east-1",
      hubAccount: "111111111111",
      recon: false,
    })
      .map((r) => r.name)
      .sort();
    const made = Object.keys(MIRRORS)
      .map((id) => props(hub, id).Name as string)
      .sort();
    expect(made).toEqual(want);
  });

  it("a member stack in the hub account makes these rules only outside the hub's region, so the names never collide", () => {
    const conditions = member.Conditions as CfnObject;
    expect(conditions.HubStackForwards).toEqual({
      "Fn::And": [
        { "Fn::Condition": "InHubAccount" },
        { "Fn::Equals": [{ Ref: "AWS::Region" }, { Ref: "HubRegion" }] },
      ],
    });
    expect(conditions.ForwarderHere).toEqual({ "Fn::Not": [{ "Fn::Condition": "HubStackForwards" }] });
    expect(conditions.StackSetAdminHere).toEqual({
      "Fn::And": [
        { "Fn::Condition": "InHubAccount" },
        { "Fn::Condition": "ForwarderHere" },
        { "Fn::Equals": [{ Ref: "RegionalAuditOnly" }, "no"] },
      ],
    });
    for (const [id, twin] of Object.entries(MIRRORS)) {
      const want = id === "HubTrailStackSetAdmin" ? "StackSetAdminHere" : "ForwarderHere";
      expect(resources(member)[twin]?.Condition, twin).toBe(want);
    }
  });

  it("the forward role's trust admits these rules, and the organization hand-off never targets the hub", () => {
    const trust = JSON.stringify(props(foundation, "TrailForwardRole").AssumeRolePolicyDocument);
    expect(trust).not.toContain("rule/wardensec-trail*");
    for (const id of Object.keys(MIRRORS)) expect(String(props(hub, id).Name)).toMatch(/^wardensec-trail/);
    expect(JSON.stringify(org)).toContain("except the hub");
  });

  it("a trail stop, delete, edit or selector change by an administrator reaches both lane queues from the home region", () => {
    const pattern = (t: CfnObject, id: string): Pattern => props(t, id).EventPattern as Pattern;
    for (const eventName of ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]) {
      const e = envelope({
        eventVersion: "1.09",
        userIdentity: {
          type: "AssumedRole",
          arn: "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_AdministratorAccess_0a1b2c3d/operator",
          accountId: "111111111111",
        },
        eventTime: "2026-11-08T14:31:20Z",
        eventSource: "cloudtrail.amazonaws.com",
        eventName,
        awsRegion: "us-east-1",
        requestParameters: { name: "arn:aws:cloudtrail:us-east-1:111111111111:trail/main" },
        responseElements: null,
        eventID: "5b0c1d2e-3f40-4a51-8b62-000000005001",
        readOnly: false,
        eventType: "AwsApiCall",
        managementEvent: true,
        recipientAccountId: "111111111111",
        eventCategory: "Management",
      });
      expect(e.source).toBe("aws.cloudtrail");
      // The default bus: the write forwarder and the integrity forwarder each send it on.
      expect(matchesPattern(pattern(hub, "HubTrailForwarder"), e), eventName).toBe(true);
      expect(matchesPattern(pattern(hub, "HubTrailIntegrity"), e), eventName).toBe(true);
      // The trail bus: the lane queue and the priority queue.
      expect(matchesPattern(pattern(hub, "LaneInRule"), e), eventName).toBe(true);
      expect(matchesPattern(pattern(hub, "LanePriorityInRule"), e), eventName).toBe(true);
      // A trail homed in another region is stopped there: only a member stack in that region forwards it.
      const away = { ...e, region: "eu-west-1", detail: { ...(e.detail as object), awsRegion: "eu-west-1" } };
      expect(matchesPattern(pattern(member, "TrailForwarder"), away), eventName).toBe(true);
      expect(resources(member).TrailForwarder?.Condition).toBe("ForwarderHere");
    }
  });
});
