import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { InstallParamValue } from "../../authority/kernel/fold.js";
import { carriedDerive, carriedDrift, clearForm, keeperRestores, sealDrift, signedState } from "./carry.js";

// after genesis the gate carries each parameter forward from the signed state in its own fold, never re-derives it; a
// carried value is only ever the clear form of its signed hash, and a live value that is not the signed one is drift.
// Time-boxed parameters are the sweep's.

const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
const p = (stack: string, name: string, value: string, shown: string | null = value): InstallParamValue =>
  ({ stack, name, value_sha256: sha(value), by: null, until_ms: null, shown }) as InstallParamValue;
const SIGNED = [
  p("hub", "EndpointSubnetIds", "subnet-a,subnet-b"),
  p("hub", "OwnerEmail", "owner@example.com", null),
  p("hub", "LogProfile", "standard", null),
  p("gate", "GateBootstrap", "no"),
];
const HUB = signedState(SIGNED, "hub");

describe("the signed state a post-genesis plan carries", () => {
  it("is the fold's values for one stack only", () => {
    expect([...HUB.keys()].sort()).toEqual(["EndpointSubnetIds", "LogProfile", "OwnerEmail"]);
    expect(signedState(SIGNED, "gate").get("GateBootstrap")).toEqual({ value_sha256: sha("no"), shown: "no" });
  });

  it("answers a derived value from the clear form that hashes to the signed one, never anything else", () => {
    const derive = carriedDerive(HUB, { EndpointSubnetIds: "subnet-x" }, new Map());
    expect(derive("EndpointSubnetIds")).toEqual({ ok: true, value: "subnet-a,subnet-b" });
    // No clear form carried: the live value or the default, only when it hashes to the signed one.
    expect(carriedDerive(HUB, { LogProfile: "standard" }, new Map())("LogProfile")).toEqual({
      ok: true,
      value: "standard",
    });
    expect(carriedDerive(HUB, { LogProfile: "verbose" }, new Map([["LogProfile", "standard"]]))("LogProfile")).toEqual({
      ok: true,
      value: "standard",
    });
    expect(carriedDerive(HUB, { LogProfile: "verbose" }, new Map())("LogProfile")).toMatchObject({ ok: false });
    expect(carriedDerive(HUB, {}, new Map())("VpcId")).toMatchObject({
      ok: false,
      notRead: expect.stringContaining("snapshot"),
    });
    expect(clearForm({ value_sha256: sha(""), shown: null }, "", null)).toBe("");
  });

  it("names drift by parameter, leaving the caller's own and the time-boxed ones out", () => {
    const live = { EndpointSubnetIds: "subnet-x", OwnerEmail: "owner@example.com", LogProfile: "verbose", Extra: "1" };
    expect(carriedDrift(HUB, live, "hub")).toEqual(["EndpointSubnetIds", "LogProfile"]);
    expect(carriedDrift(HUB, live, "hub", new Set(["LogProfile"]))).toEqual(["EndpointSubnetIds"]);
    expect(carriedDrift(signedState(SIGNED, "gate"), { GateBootstrap: "yes" }, "gate")).toEqual([]);
  });

  it("restores a drifted keeper value to its signed clear form, never one it cannot prove", () => {
    const live = { EndpointSubnetIds: "subnet-x", OwnerEmail: "intruder@example.com", LogProfile: "verbose" };
    const keeper = (n: string) => n !== "EndpointSubnetIds";
    expect(keeperRestores(HUB, live, "hub", keeper, {}, new Map([["LogProfile", "standard"]]))).toEqual({
      LogProfile: "standard",
    });
    // A requested value is the caller's: it is not restored over.
    expect(
      keeperRestores(HUB, live, "hub", keeper, { LogProfile: "terse" }, new Map([["LogProfile", "standard"]])),
    ).toEqual({});
    expect(keeperRestores(HUB, null, "hub", keeper, {}, new Map())).toEqual({});
  });

  it("never carries the administrator's switch: the administrator's value is neither drift nor restored", () => {
    const edge = signedState(
      [p("edge", "EdgeEnabled", "no"), p("edge", "FirstOperatorEmail", "a@example.com")],
      "edge",
    );
    expect([...edge.keys()]).toEqual(["FirstOperatorEmail"]);
    expect(carriedDrift(edge, { EdgeEnabled: "yes", FirstOperatorEmail: "a@example.com" }, "edge")).toEqual([]);
    expect(
      keeperRestores(edge, { EdgeEnabled: "yes" }, "edge", () => true, {}, new Map([["EdgeEnabled", "no"]])),
    ).toEqual({});
  });

  it("restores a signed empty value, whose only clear form is the empty string, whatever the live value and default", () => {
    const hub = signedState([p("hub", "InstanceTypes", "", null)], "hub");
    const signed = hub.get("InstanceTypes");
    if (signed === undefined) throw new Error("not carried");
    expect(clearForm(signed, undefined, "t3.medium")).toBe("");
    expect(clearForm(signed, "t3.large", null)).toBe("");
    const live = { InstanceTypes: "t3.large" };
    expect(keeperRestores(hub, live, "hub", () => true, {}, new Map([["InstanceTypes", "t3.medium"]]))).toEqual({
      InstanceTypes: "",
    });
  });

  it("never plans a genesis seal back: a drifted seal is sealDrift's, and GenesisCommitment is genesis's commitment", () => {
    const X = "934a72e7".padEnd(64, "0");
    const Y = "29559275".padEnd(64, "0");
    // The stale record: a snapshot sealing X under a genesis whose commitment is Y; the hub holds Y.
    const params = [p("hub", "GenesisCommitment", X), p("hub", "LogProfile", "standard", null)];
    const stale = signedState(params, "hub");
    const live = { GenesisCommitment: Y, LogProfile: "standard" };
    expect(carriedDrift(stale, live, "hub")).toEqual([]);
    expect(keeperRestores(stale, live, "hub", () => true, {}, new Map())).toEqual({});
    expect(sealDrift(stale, live, "hub")).toEqual(["GenesisCommitment"]);
    // From genesis's own commitment, the live Y is the signed value: no drift of any kind.
    const own = signedState(params, "hub", Y);
    expect(own.get("GenesisCommitment")).toEqual({ value_sha256: sha(Y), shown: Y });
    expect(sealDrift(own, live, "hub")).toEqual([]);
    expect(carriedDrift(own, live, "hub")).toEqual([]);
    // A seal moved after genesis is reported, never restored.
    expect(sealDrift(own, { GenesisCommitment: X }, "hub")).toEqual(["GenesisCommitment"]);
    expect(keeperRestores(own, { GenesisCommitment: X }, "hub", () => true, {}, new Map())).toEqual({});
  });
});
