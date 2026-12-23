import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { type ParamEntry, type ParamsManifest, TIME_BOXED_PARAMS } from "../authority/kernel/kinds/install-params.js";
import { NOT_READ } from "../model/estate-read.js";
import { plannedParams, preGenesisRead, type ReadStack, TIME_BOXED_CLOSED } from "./planned-params.js";

const entry = (cls: ParamEntry["class"], pub: boolean): ParamEntry => ({ class: cls, effect: "neutral", public: pub });
const H = (c: string) => c.repeat(64);

// This release's hub template: its parameter list without FeedBucket.
const manifest: ParamsManifest = {
  time_boxed: [],
  templates: new Map([
    [
      "wardensec-hub.yaml",
      new Map([
        ["AlertEmail", entry("keeper", true)],
        ["InstallId", entry("derived", true)],
        ["OwnerEmail", entry("keeper", false)],
      ]),
    ],
    ["wardensec-cluster.yaml", new Map([["ClusterName", entry("derived", true)]])],
  ]),
};

// The live shape: wardensec-hub is on the previous release's template, which still had FeedBucket (empty).
const liveHub: ReadStack = {
  stack: "hub",
  stackName: "wardensec-hub",
  file: "wardensec-hub.yaml",
  params: [
    { name: "AlertEmail", value_sha256: H("1"), value: "alarms@example.com" },
    { name: "FeedBucket", value_sha256: H("e"), value: "" },
    { name: "InstallId", value_sha256: H("3"), value: "abcdefgh" },
    { name: "OwnerEmail", value_sha256: H("2"), value: "owner@example.com" },
  ],
};
const cluster: ReadStack = {
  stack: "cluster",
  stackName: "wardensec-cluster",
  file: "wardensec-cluster.yaml",
  params: [{ name: "ClusterName", value_sha256: H("4"), value: "c1" }],
};

describe("the planned parameters, read against this release's params.json", () => {
  it("reads a hub still on the previous template: the extra FeedBucket is left out, not a refusal", () => {
    const r = plannedParams(manifest, [liveHub, cluster]);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.params.map((p) => `${p.stack}.${p.name}`)).toEqual([
      "hub.AlertEmail",
      "hub.InstallId",
      "hub.OwnerEmail",
      "cluster.ClusterName",
    ]);
    expect(r.dropped.get("wardensec-hub")).toEqual(["FeedBucket"]);
    expect(r.dropped.has("wardensec-cluster")).toBe(false);
  });

  it("classes each parameter and shows a clear value only where the release says public", () => {
    const r = plannedParams(manifest, [liveHub]);
    expect(r.ok && r.params).toEqual([
      { stack: "hub", name: "AlertEmail", class: "keeper", value_sha256: H("1"), shown: "alarms@example.com" },
      { stack: "hub", name: "InstallId", class: "derived", value_sha256: H("3"), shown: "abcdefgh" },
      { stack: "hub", name: "OwnerEmail", class: "keeper", value_sha256: H("2"), shown: null },
    ]);
  });

  it("reads a stack that holds fewer parameters than the template (a value the plan does not use is not required)", () => {
    const r = plannedParams(manifest, [{ ...liveHub, params: liveHub.params.slice(0, 1) }]);
    expect(r.ok && r.params.map((p) => p.name)).toEqual(["AlertEmail"]);
  });

  it("names the stack and file when the release lists no such template, as a closed not-read reason", () => {
    const r = plannedParams(manifest, [{ ...liveHub, stackName: "wardensec-edge", file: "wardensec-edge.yaml" }]);
    expect(r).toEqual({ ok: false, notRead: "parameters of wardensec-edge: params.json has no wardensec-edge.yaml" });
    expect(`not read: ${r.ok ? "" : r.notRead}`).toMatch(NOT_READ);
  });

  it("names what is missing when the release's params.json itself is unread", () => {
    const r = plannedParams(null, [liveHub]);
    expect(r).toEqual({ ok: false, notRead: "install parameters: this release has no readable params.json" });
    expect(`not read: ${r.ok ? "" : r.notRead}`).toMatch(NOT_READ);
  });
});

describe("the snapshot genesis signs, read before genesis", () => {
  const sha = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
  it("carries each time-boxed parameter at its closed form, whatever the stack runs while setup renders it", () => {
    // Setup renders the snapshot at A11, while the bootstrap window is still open; genesis signs no window.
    const role = "arn:aws:iam::111122223333:role/BreakA";
    const r = preGenesisRead("gate", "wardensec-gate", "wardensec-gate.yaml", {
      BreakglassPrincipals: role,
      GateBootstrap: "yes",
      InstallId: "abcdefgh",
    });
    expect(r.params).toEqual([
      { name: "BreakglassPrincipals", value_sha256: sha(""), value: "" },
      { name: "GateBootstrap", value_sha256: sha("no"), value: "no" },
      { name: "InstallId", value_sha256: sha("abcdefgh"), value: "abcdefgh" },
    ]);
    expect(JSON.stringify(r)).not.toContain(role);
  });

  it("the closed forms are the kernel's time-boxed parameters at the shipped gate template's defaults", () => {
    const t = parseTemplate(readFileSync("infra/cloudformation/wardensec-gate.yaml", "utf8")) as {
      Parameters: Record<string, { Default?: unknown }>;
    };
    expect(Object.keys(TIME_BOXED_CLOSED).sort()).toEqual([...TIME_BOXED_PARAMS].sort());
    for (const [name, closed] of Object.entries(TIME_BOXED_CLOSED)) expect(t.Parameters[name]?.Default).toBe(closed);
  });
});
