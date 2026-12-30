import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { BUILT_IN, Bucket, DAY, indexText, release, stock, T0 } from "../gate/__fixtures__/stocked.js";
import { loadForPlan } from "../gate/apply/rollback.js";
import { verifyStocked } from "../gate/release-load.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { type ApplierPorts, applySignedDeployment } from "./apply.js";
import type { DeploymentApproval } from "./approval.js";
import { applierRelease } from "./release.js";

// What the deployed applier does with a signed change on the release that already runs, when the vendor's release index
// has ended, or withdraws that release. On ECS the applier is the only writer of the stacks after the founding.
//
// An index names its own end date. Only an administrator's command on the setup machine puts
// a newer one in the release bucket. The install service asks no freshness for a change on the running release
// (src/gate/apply/rollback.ts, "Freshness"). The first test shows that. The applier must follow the same rule.

const digest = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");
const TEMPLATES = {
  "wardensec-gate": Buffer.from('Parameters: {PagerEmail: {Type: String, Default: ""}}\nResources: {}\n'),
  "wardensec-edge": Buffer.from('Parameters: {EdgeEnabled: {Type: String, Default: "yes"}}\nResources: {}\n'),
} as const;
type Stack = keyof typeof TEMPLATES;
const approval = "a".repeat(64);
/** The fixture's index is issued at T0 and ends 30 days later. */
const INDEX_ENDS = T0 + 30 * DAY;

function installed(newer: { minimum?: number; revokes?: string[] } | null) {
  const bucket = new Bucket();
  const running = release({
    edit: (files) => {
      for (const [stack, bytes] of Object.entries(TEMPLATES))
        files[`${stack}.yaml`] = {
          ...files[`${stack}.yaml`],
          sha256: digest(bytes),
          bytes: bytes.length,
          delivery: ["bucket"],
        };
    },
  });
  const first = indexText({ serial: 1, releases: [running] });
  stock(bucket, running, [first]);
  if (newer !== null) {
    const next = release({ seq: running.m.seq + 1, name: "v1.4.9" });
    stock(bucket, next, [first, indexText({ serial: 2, prev: digest(first), releases: [running, next], ...newer })]);
  }
  bucket.objects.set(`publication/${running.sha}`, Buffer.from("2027-04-04T00:00:00Z"));
  const store = {
    get: (key: string) => bucket.get(key),
    list: (prefix: string) => bucket.list(prefix),
    firstSeen: (key: string) => Promise.resolve(bucket.objects.has(key) ? T0 : null),
  };
  return { bucket, running, store };
}

/** One signed change on the running release, through the applier's own decision path and its own release check. */
async function signedChange(
  stack: Stack,
  parameters: Record<string, string>,
  decision: Pick<DeploymentApproval, "releaseDeployment" | "settings">,
  now: number,
  newer: Parameters<typeof installed>[0] = null,
) {
  const { running, store } = installed(newer);
  const template = TEMPLATES[stack];
  const intent: DeploymentIntent = {
    v: 2,
    install_id: "abcd2345",
    account: "123456789012",
    region: "us-east-1",
    target: { kind: "stack", name: stack },
    release_sha256: running.sha,
    template_sha256: digest(template),
    parameters,
    code: {},
    before_sha256: "4".repeat(64),
    nonce: "5".repeat(64),
  };
  const applied = vi.fn<ApplierPorts["apply"]>().mockResolvedValue("applied");
  const ports: ApplierPorts = {
    installId: intent.install_id,
    account: intent.account,
    approvedIntents: async () => ({
      ...decision,
      authorityGeneration: 1,
      releaseSha256: running.sha,
      intents: new Set([deploymentIntentSha256(intent)]),
    }),
    // The same steps as the port in handler.ts.
    verifiedRelease: async (sha, use) => {
      if (use === "close") {
        const held = await verifyStocked(store, sha, BUILT_IN, true);
        return held.ok ? held.release : null;
      }
      const clock = use === "change" ? null : now;
      const input = { release_sha256: sha, builtInRoot: BUILT_IN, allowTestRoots: true, allowCandidate: false };
      return applierRelease(store, { ...input, now: clock }, running.m.seq);
    },
    template: async () => ({ bytes: template, version: "template-version" }),
    verifiedCode: async () => intent.code,
    settingsMatch: async () => true,
    closeApproval: async (_intent, code) => ({ ok: false, code }),
    pagerRefusal: async () => null,
    claim: async (_intent, _hash, apply) => {
      await apply();
      return "applied";
    },
    apply: applied,
  };
  const result = await applySignedDeployment(ports, canon(intent), approval);
  return { result, writes: applied.mock.calls.length };
}

const setting = (stack: "gate" | "edge", name: string, before: string, after: string) => ({
  settings: [
    { stack, name, before_sha256: digest(before), after_sha256: digest(after), shown: after, effect: "neutral" },
  ] as unknown as NonNullable<DeploymentApproval["settings"]>,
});
const pager = (now: number, newer?: Parameters<typeof installed>[0]) =>
  signedChange("wardensec-gate", { PagerEmail: "" }, setting("gate", "PagerEmail", "x", ""), now, newer);
const consoleSwitch = (to: "yes" | "no", now: number, newer?: Parameters<typeof installed>[0]) =>
  signedChange(
    "wardensec-edge",
    { EdgeEnabled: to },
    setting("edge", "EdgeEnabled", to === "no" ? "yes" : "no", to),
    now,
    newer,
  );
const refused = { result: { ok: false, code: "APPLIER_RELEASE_UNVERIFIED" }, writes: 0 };
const done = { result: { ok: true }, writes: 1 };

describe("a signed change on the running release, after the release index has ended", () => {
  it("control: the install service itself accepts the running release for a settings plan", async () => {
    const { bucket, running } = installed(null);
    const plan = (change: "params" | "upgrade") =>
      loadForPlan(
        bucket,
        { getCallerIdentity: async () => ({ date: new Date(INDEX_ENDS + DAY) }) },
        {
          change,
          allowCandidateSigned: null,
          release_sha256: running.sha,
          index_chain: [],
          builtInRoot: BUILT_IN,
          allowTestRoots: true,
        },
      );
    expect(await plan("params")).toMatchObject({ ok: true });
    expect(await plan("upgrade")).toMatchObject({ ok: false, code: "GATE_INDEX_EXPIRED" });
  });

  it("control: both changes work one second before the index ends", async () => {
    expect(await pager(INDEX_ENDS - 1000)).toEqual(done);
    expect(await consoleSwitch("no", INDEX_ENDS - 1000)).toEqual(done);
  });

  it("a signed setting is applied one day after the index has ended", async () => {
    expect(await pager(INDEX_ENDS + DAY)).toEqual(done);
  });

  it("the console stop is applied one day after the index has ended", async () => {
    expect(await consoleSwitch("no", INDEX_ENDS + DAY)).toEqual(done);
  });

  it("protection: a release adoption still needs an index that has not ended", async () => {
    const adoption = { releaseDeployment: true as const };
    expect(await signedChange("wardensec-gate", { PagerEmail: "" }, adoption, INDEX_ENDS + DAY)).toEqual(refused);
  });
});

describe("the console stop, when a newer index closes the running release", () => {
  const cases: [string, { minimum?: number; revokes?: string[] }][] = [
    ["withdraws it", { revokes: ["v1.4.2"] }],
    ["puts it below the minimum", { minimum: 16 }],
  ];

  it.each(cases)("the index %s: the console stop is applied", async (_name, newer) => {
    expect(await consoleSwitch("no", T0 + DAY, newer)).toEqual(done);
  });

  it.each(cases)(
    "protection: the index %s, so opening the console and other settings stay refused",
    async (_n, newer) => {
      expect(await consoleSwitch("yes", T0 + DAY, newer)).toEqual(refused);
      expect(await pager(T0 + DAY, newer)).toEqual(refused);
    },
  );
});
