import { describe, expect, it, vi } from "vitest";
import { parseGateRequest, RUNTIME_GATE_PARAMS } from "../gate/api.js";
import { STACK_NAMES } from "../install/contract.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { type GateClient, type GatePlan, GateRequest, headGateClient } from "./gate-client.js";
import { refuseRuntimeReview, reviewRuntimeInputs } from "./runtime-review.js";

const release = verifiedWith({ "authority-kernel.js": { bytes: new TextEncoder().encode("kernel") } });
const TEMPLATE = "e".repeat(64);
const hex = (c: string) => c.repeat(64);
// A11e's planned settings as a fresh ECS install's journal names them, the install id among them.
const PARAMETERS = {
  FootprintSize: "standard",
  InstallId: "mggy3pir",
  OrgId: "",
  S3PrefixListId: "pl-63a5400a",
  SpokeRoleName: "Wardensec-Spoke-ReadOnly",
  Vpc: "vpc-0a1b2c3d4e5f60718",
  WitnessAccountId: "",
  Workload: "on",
  ZoneA: "us-east-1a",
  ZoneB: "us-east-1b",
};
// The shape the runtime proof builds: hashed sources, rendered values and documents.
const PUBLICATION = {
  "source.hub.AuthorityBucketName": hex("1"),
  "source.edge.ConsoleTargetGroupArn": hex("2"),
  "source.runtime.Vpc": hex("3"),
  "value.ImageDigest": hex("4"),
  "document.ConfigVersion": hex("5"),
};

const expected: Record<string, string> = {
  ReleaseSha256: release.release_sha256,
  ReleaseSeq: String(release.text.seq),
  ReleaseVersion: release.text.release.replace(/^v/, ""),
  KernelSha256: release.manifest.files["authority-kernel.js"]?.sha256 ?? "",
  ImageDigest: release.text.image.index,
};

function plan(over: Partial<GatePlan> = {}, values: Record<string, string> = {}): GatePlan {
  return {
    v: 1,
    executor: "gate",
    plan_sha256: hex("a"),
    stack: STACK_NAMES.runtime,
    change_set_arn: "",
    release_sha256: release.release_sha256,
    template: { file: "wardensec-ecs.yaml", raw_sha256: TEMPLATE, matched: "raw" },
    params: [
      ...RUNTIME_GATE_PARAMS.map((name) => ({
        name,
        class: "derived" as const,
        value_sha256: hex("0"),
        shown: values[name] ?? expected[name] ?? `${name.toLowerCase()}-value`,
        source: "read" as const,
      })),
      {
        name: "InstallId",
        class: "derived",
        value_sha256: hex("0"),
        shown: values.InstallId ?? "mggy3pir",
        source: "read",
      },
    ],
    changes_sha256: "",
    changes: [],
    refusals: [],
    ...over,
  };
}

const answering = (answer: Awaited<ReturnType<GateClient["send"]>>): GateClient =>
  clientShaped({ executor: "gate", send: vi.fn(() => Promise.resolve(answer)) });
const review = (gate: GateClient) => reviewRuntimeInputs(gate, release, TEMPLATE, PARAMETERS, PUBLICATION);

describe("A11e's runtime settings preview", () => {
  it("sends the preview through the setup client in a shape both sides take, facts left to the install service", async () => {
    const sent: unknown[] = [];
    const client = headGateClient((request) => {
      sent.push(request);
      return Promise.reject(new Error("no install service in this test"));
    });
    const out = await review(client);
    expect(sent).toHaveLength(1);
    expect(GateRequest.safeParse(sent[0]).success).toBe(true);
    expect(parseGateRequest(sent[0]).ok).toBe(true);
    expect(Object.keys((sent[0] as { keeper_params: object }).keeper_params)).not.toContain("InstallId");
    expect(out).toMatchObject({
      ok: false,
      reason: expect.stringContaining("the install service refused the preview"),
    });
  });

  it("returns the derived settings when every check holds", async () => {
    const out = await review(answering({ ok: true, op: "plan", plan: plan() }));
    expect(out).toMatchObject({ ok: true, derived: expect.objectContaining(expected) });
  });

  it.each([
    [
      "a refusal",
      { ok: false, code: "GATE_REQUEST_INVALID", detail: "no" } as const,
      "refused the preview: GATE_REQUEST_INVALID: no",
    ],
    [
      "another operation",
      { ok: true, op: "apply", change_set_arn: "x", stack: "y" } as never,
      "answered another operation",
    ],
    [
      "another stack",
      { ok: true, op: "plan", plan: plan({ stack: "wardensec-hub" }) } as const,
      "names stack wardensec-hub",
    ],
    [
      "a kept change set",
      { ok: true, op: "plan", plan: plan({ change_set_arn: "arn:x" }) } as const,
      "kept a change set",
    ],
    [
      "another release",
      { ok: true, op: "plan", plan: plan({ release_sha256: hex("9") }) } as const,
      "is for release 9999999999999999",
    ],
    [
      "another template",
      { ok: true, op: "plan", plan: plan({ template: { file: "x", raw_sha256: hex("8"), matched: "raw" } }) } as const,
      "template is not the approved",
    ],
    [
      "refusals",
      {
        ok: true,
        op: "plan",
        plan: plan({ refusals: [{ code: "GATE_PARAM_NOT_READ", detail: "the zone" }] }),
      } as const,
      "carries refusals: GATE_PARAM_NOT_READ: the zone",
    ],
    [
      "another install id",
      { ok: true, op: "plan", plan: plan({}, { InstallId: "aaaaaaaa" }) } as const,
      "install service's InstallId is not the approved plan's",
    ],
    [
      "a missing derived value",
      {
        ok: true,
        op: "plan",
        plan: { ...plan(), params: plan().params.filter((p) => p.name !== "ConfigSha256") },
      } as const,
      "does not show the derived ConfigSha256",
    ],
  ])("names %s", async (_name, answer, words) => {
    const out = await review(answering(answer));
    expect(out).toEqual({ ok: false, reason: expect.stringContaining(words) });
  });

  it.each(Object.keys(expected))("names a derived %s that is not the verified release's", async (key) => {
    const out = await review(answering({ ok: true, op: "plan", plan: plan({}, { [key]: "other" }) }));
    expect(out).toEqual({ ok: false, reason: `the preview's ${key} is not the verified release's` });
  });

  it("keeps a stale source as the approved plan's refusal", async () => {
    const stale = answering({
      ok: false,
      code: "GATE_PLAN_STALE",
      detail: "Runtime source hub.AuthorityBucketName differs from the approved plan.",
    });
    await expect(review(stale)).rejects.toThrow("differs from the approved plan");
  });

  it("journals the refusal with its cause before it says it", () => {
    const append = vi.fn();
    const stderr = vi.fn();
    refuseRuntimeReview({ append }, stderr, "the preview kept a change set", new Date(0));
    const line =
      "A11e could not read the runtime settings for this verified release: the preview kept a change set. Nothing was submitted.";
    expect(append).toHaveBeenCalledWith(
      { act_id: "A11e", event: "failed", status: "A11E_RUNTIME_UNREAD", reason: line },
      new Date(0),
    );
    expect(stderr).toHaveBeenCalledWith(`${line}\n`);
  });
});
