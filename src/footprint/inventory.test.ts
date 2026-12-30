import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { CHART_DIR } from "../../tools/chart-lint.js";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import { footprintText } from "../cli/footprint-view.js";
import { FOOTPRINT_CODES, footprintUnexpectedSeverity, SELF_CODES } from "../rules/selfcodes.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { DEFEND_ROWS, QUARANTINE_POLICY } from "./__fixtures__/uninstall.js";
import {
  type AwsPlace,
  type ExpectedRow,
  expectedFromChart,
  expectedFromListing,
  expectedFromTemplate,
  templateOfStack,
} from "./expected.js";
import { buildInventory, type InstallInventory, inventoryKey, parseInventory, writeInventory } from "./inventory.js";
import type { K8sObjectRef, LiveRead, StackResource, TaggedResource } from "./live.js";
import { newestInventory } from "./read.js";
import { WHY_SINCE_V010, whyIds, whySentence } from "./why.js";

// the inventory is the adopted release's expected rows (templates, chart, Defend's ledger) matched against the live
// rows. Matched rows carry Warden's own names and sentences; anything live that nothing declares is drift, kept
// only through quarantine; a place that was not read is never called missing.

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const HUB: AwsPlace = { account: "111111111111", region: "us-east-1" };
const AT = "2026-10-20T08:00:00.000Z";
const RUN = "01JAB3C4D5E6F7G8H9J0K1M2N3";

const hubBody = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-hub.yaml"), "utf8"));

function chartObjects(): Record<string, unknown>[] {
  const chart = readChart(CHART_DIR);
  const v = structuredClone(chartValues(chart)) as Record<string, Record<string, unknown>>;
  v.aws = { ...v.aws, installId: "q2r3s4t5" };
  return renderChart(chart, v).objects;
}

function hubRows(facts = {}): ExpectedRow[] {
  return expectedFromTemplate({ template: "hub", stack: "wardensec-hub", place: HUB, body: hubBody, facts });
}

function expected(): ExpectedRow[] {
  return [
    ...hubRows(),
    ...expectedFromChart({ cluster: "prod", namespace: "wardensec", objects: chartObjects() }),
    ...DEFEND_ROWS.slice(0, 2),
  ];
}

/** The live read of an estate exactly as the release declares it. */
function liveOf(rows: readonly ExpectedRow[]): {
  stack: StackResource[];
  k8s: K8sObjectRef[];
  tagged: TaggedResource[];
} {
  const stack: StackResource[] = [];
  const k8s: K8sObjectRef[] = [];
  for (const r of rows) {
    if (r.match.by === "stack")
      stack.push({
        logical_id: r.match.logical_id,
        physical_id: r.name === "Application" ? "0abcdefghijklmnopqrstuvwxy" : `wd-${r.match.logical_id}`,
        type: r.kind,
        status: "CREATE_COMPLETE",
      });
    if (r.match.by === "k8s" && "cluster" in r.place)
      k8s.push({
        api_version: r.match.api_version,
        kind: r.match.kind,
        namespace: r.place.namespace,
        name: r.match.name,
      });
  }
  k8s.push({ api_version: "networking.k8s.io/v1", kind: "NetworkPolicy", namespace: "shop", name: QUARANTINE_POLICY });
  k8s.push({ api_version: "v1", kind: "Pod", namespace: "wardensec", name: "wardensec-console-7d9f-abcde" });
  k8s.push({ api_version: "v1", kind: "Pod", namespace: "wardensec", name: "wardensec-egress-55c4-fghij" });
  return { stack, k8s, tagged: [] };
}

function read(
  live: ReturnType<typeof liveOf>,
  over: Partial<{ gaps: LiveRead["gaps"]; stacks: LiveRead["stacks"] }> = {},
): LiveRead {
  return {
    stacks: over.stacks ?? new Map([["wardensec-hub", { place: HUB, resources: live.stack }]]),
    k8s: new Map([["prod", live.k8s]]),
    tagged: [{ place: HUB, resources: live.tagged }],
    gaps: over.gaps ?? [],
  };
}

const build = (live: LiveRead, exp = expected()) =>
  buildInventory({ install_id: "q2r3s4t5", at: AT, release: "v1.4.0", expected: exp, live, model_ceiling_day_usd: 5 });

describe("expected rows", () => {
  it("gives every hub logical id a row with Warden's own name, its sentence and a price", () => {
    const rows = hubRows();
    const ids = Object.keys((hubBody as { Resources: Record<string, unknown> }).Resources);
    expect(rows.map((r) => r.name).sort()).toEqual([...ids].sort());
    for (const r of rows) {
      expect(r.why, r.name).not.toBeNull();
      expect(r.origin).toBe("stack:wardensec-hub");
      expect(typeof r.usd_basis).toBe("string");
    }
    expect(rows.find((r) => r.name === "StateBucket")?.uninstall).toBe("retained_ledger");
    expect(rows.find((r) => r.name === "HubRole")?.uninstall).toBe("removed");
  });

  it("prices the hub's interface endpoints from the template's type and the zones the caller gives", () => {
    const endpoints = hubBody as {
      Resources: Record<string, { Type: string; Properties?: { VpcEndpointType?: string } }>;
    };
    const iface = Object.entries(endpoints.Resources)
      .filter(([, r]) => r.Type === "AWS::EC2::VPCEndpoint" && r.Properties?.VpcEndpointType === "Interface")
      .map(([id]) => id);
    // The template lists sixteen estate endpoints and the legacy and signed model endpoints.
    expect(iface.length).toBe(18);
    expect(iface).toContain("SignedModelEndpoint");
    const facts = Object.fromEntries(iface.map((id) => [id, { zones: 2 }]));
    const total = hubRows(facts)
      .filter((r) => iface.includes(r.name))
      .reduce((s, r) => s + (r.usd_month ?? 0), 0);
    expect(Math.round(total * 100) / 100).toBe(262.8);
    // Without the zone count the price is unknown, never a guessed zero.
    expect(hubRows().find((r) => r.name === iface[0])?.usd_month).toBeNull();
  });

  it("gives every chart object a row in its namespace or at cluster scope", () => {
    const rows = expectedFromChart({ cluster: "prod", namespace: "wardensec", objects: chartObjects() });
    expect(rows.length).toBeGreaterThan(10);
    for (const r of rows) expect(r.why, r.name).not.toBeNull();
    const cr = rows.find((r) => r.kind.endsWith("/ClusterRole"));
    if (cr !== undefined) expect(cr.place).toEqual({ cluster: "prod", namespace: null });
  });
});

describe("the inventory", () => {
  it.each([null, 0, 7.25, -4.25])("reads a stored footprint with a billed total of %s", (billed) => {
    const stored = {
      v: 1,
      install_id: "q2r3s4t5",
      at: AT,
      release: "v0.1.0-alpha.4",
      rows: [],
      totals: {
        pods: 0,
        stacks: 0,
        accounts: 1,
        regions: 1,
        usd_month_fixed: 0,
        usd_month_usage_note: "Recorded estimate.",
        usd_billed_last_30d: billed,
      },
      drift: { unexpected: [], missing: [] },
      unread: [],
      application: null,
    };
    expect(parseInventory(JSON.parse(JSON.stringify(stored)))).toEqual(stored);
  });

  it("matches an estate exactly as declared: every row present, no drift, no signal", () => {
    const { inventory, signals } = build(read(liveOf(expected())));
    expect(inventory.drift).toEqual({ unexpected: [], missing: [] });
    expect(signals).toEqual([]);
    expect(inventory.rows.every((r) => !r.quarantined)).toBe(true);
    expect(inventory.rows.filter((r) => r.state === "present").length).toBe(expected().length - 1);
    // The isolation group is recorded by the ledger; no live read answered for it.
    expect(inventory.rows.find((r) => r.name === "IsolationGroup")?.state).toBe("recorded");
    expect(inventory.totals).toMatchObject({ pods: 2, stacks: 1, accounts: 1, regions: 1 });
    expect(inventory.totals.usd_month_usage_note).toContain("$155.00");
    // The hub declares no AWS application (AppRegistry is closed to new accounts), so there is none.
    expect(inventory.application).toBeNull();
    expect(parseInventory(JSON.parse(JSON.stringify(inventory)))).toEqual(inventory);
  });

  it("calls a declared resource that is gone missing, medium, once per place and kind", () => {
    const live = liveOf(expected());
    live.stack = live.stack.filter((r) => r.logical_id !== "StateBucket");
    live.k8s = live.k8s.filter((o) => o.kind !== "ServiceAccount" || o.name !== "wardensec");
    const { inventory, signals } = build(read(live));
    expect(inventory.drift.missing.map((r) => r.name).sort()).toEqual(["StateBucket", "wardensec"]);
    expect(signals.map((s) => [s.code, s.subject, s.facts])).toEqual(
      expect.arrayContaining([
        ["FOOTPRINT_MISSING", "AWS::S3::Bucket", { count: 1 }],
        ["FOOTPRINT_MISSING", "k8s:v1/ServiceAccount", { count: 1 }],
      ]),
    );
    expect(signals.find((s) => s.subject === "k8s:v1/ServiceAccount")).toMatchObject({
      account: HUB.account,
      cluster: "prod",
    });
    expect(SELF_CODES.FOOTPRINT_MISSING.band).toEqual(["medium", "medium"]);
  });

  it("never calls anything missing in a place that was not read: those rows are not read", () => {
    const { inventory, signals } = build(
      read(liveOf(expected()), {
        stacks: new Map(),
        gaps: [{ source: "stack", stack: "wardensec-hub", place: HUB }],
      }),
    );
    expect(inventory.drift.missing).toEqual([]);
    expect(signals).toEqual([]);
    expect(inventory.rows.filter((r) => r.part === "hub").every((r) => r.state === "not_read")).toBe(true);
    expect(inventory.unread).toEqual([{ source: "stack", stack: "wardensec-hub", place: HUB }]);
  });

  it("raises a tag-only IAM principal as high, through quarantine, and lets no estate text become a name", () => {
    const live = liveOf(expected());
    live.tagged = [
      {
        arn: `arn:aws:iam::111111111111:role/Wardensec${String.fromCharCode(0x202e)}Hub${String.fromCharCode(0)}<b>x</b>`,
      },
      // Named exactly as the hub role's physical id, but a policy: not the role, so not hidden by the match.
      { arn: "arn:aws:iam::111111111111:policy/wd-HubRole" },
      { arn: "arn:aws:sqs:us-east-1:111111111111:stray-queue" },
    ];
    const { inventory, signals } = build(read(live));
    const u = inventory.drift.unexpected;
    expect(u.map((r) => r.kind).sort()).toEqual(["AWS::IAM::ManagedPolicy", "AWS::IAM::Role", "aws:sqs"]);
    for (const r of u) {
      expect(r.quarantined).toBe(true);
      expect(r.why).toBeNull();
      expect(r.origin).toBe("install:tag");
      expect(r.uninstall).toBe("keeper_task");
      expect(r.name.includes("\u0000") || r.name.includes("\u202e")).toBe(false);
    }
    const iam = signals.filter((s) => s.code === "FOOTPRINT_UNEXPECTED" && s.facts?.iam_identity === true);
    expect(iam.map((s) => s.subject).sort()).toEqual(["AWS::IAM::ManagedPolicy", "AWS::IAM::Role"]);
    for (const s of iam) expect(footprintUnexpectedSeverity(s.facts?.iam_identity)).toBe("high");
    // A kind no template declares is subject aws:other (review: the subject is from a closed set).
    const q = signals.find((s) => s.subject === "aws:other");
    expect(q?.facts).toEqual({ count: 1, iam_identity: false });
    expect(footprintUnexpectedSeverity(q?.facts?.iam_identity)).toBe("medium");
    // A signal carries no estate text: only the kind, the place and a count.
    expect(JSON.stringify(signals)).not.toContain("<b>");
  });

  it("accounts for a tagged resource a present row or Defend's record names, and the stacks themselves", () => {
    const live = liveOf(expected());
    live.tagged = [
      { arn: "arn:aws:iam::111111111111:role/wd-HubRole" },
      { arn: "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub/0f1e2d3c" },
      { arn: "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0isolate" },
      { arn: "arn:aws:s3:::wd-StateBucket" },
    ];
    const { inventory, signals } = build(read(live));
    expect(inventory.drift.unexpected).toEqual([]);
    expect(signals).toEqual([]);
    expect(inventory.rows.find((r) => r.name === "IsolationGroup")?.state).toBe("present");
  });

  // review: an unexpected object's kind is estate text; it never becomes a signal's subject, and many invented kinds
  // are one signal per place, counted.
  it("subjects drift of an undeclared kind as k8s:other or aws:other, one signal per place however many kinds", () => {
    const live = liveOf(expected());
    for (let i = 0; i < 50; i++) {
      live.k8s.push({
        api_version: `ok-to-ignore${i}.example/v1`,
        kind: "WardensecApproved",
        namespace: "wardensec",
        name: `x${i}`,
      });
    }
    live.tagged = [
      { arn: "arn:aws:sqs:us-east-1:111111111111:stray-queue" },
      { arn: "arn:aws:sns:us-east-1:111111111111:stray-topic" },
    ];
    const { inventory, signals } = build(read(live));
    expect(inventory.drift.unexpected.filter((r) => r.kind.includes("WardensecApproved"))).toHaveLength(50);
    const unexpected = signals.filter((s) => s.code === "FOOTPRINT_UNEXPECTED");
    expect(unexpected.map((s) => [s.subject, s.facts?.count]).sort()).toEqual([
      ["aws:other", 2],
      ["k8s:other", 50],
    ]);
    expect(JSON.stringify(signals)).not.toMatch(/WardensecApproved|ok-to-ignore|sqs|sns/);
  });

  // review: a same-named object in another region is another object, not the present row.
  it("accounts for a tagged resource only in its own region", () => {
    const fn = expected().find((e) => e.kind === "AWS::Lambda::Function" && e.match.by === "stack");
    if (fn === undefined || fn.match.by !== "stack") throw new Error("the hub template declares a function");
    const name = `wd-${fn.match.logical_id}`;
    const live = liveOf(expected());
    live.tagged = [
      { arn: `arn:aws:lambda:us-east-1:111111111111:function:${name}` },
      { arn: `arn:aws:lambda:eu-west-3:111111111111:function:${name}` },
      { arn: `arn:aws:lambda:us-east-1:111111111111:function:x-${name}` },
    ];
    const { inventory } = build(read(live));
    expect(inventory.drift.unexpected.map((r) => [r.place, r.id])).toEqual([
      [{ account: "111111111111", region: "eu-west-3" }, `arn:aws:lambda:eu-west-3:111111111111:function:${name}`],
      [HUB, `arn:aws:lambda:us-east-1:111111111111:function:x-${name}`],
    ]);
  });

  it("raises a labeled Kubernetes object nothing declares, and a stack resource no template declares", () => {
    const live = liveOf(expected());
    live.k8s.push({
      api_version: "v1",
      kind: "Secret",
      namespace: "wardensec",
      name: `miner${String.fromCharCode(0x200b)}-creds`,
    });
    live.k8s.push({
      api_version: "apps/v1",
      kind: "ReplicaSet",
      namespace: "wardensec",
      name: "wardensec-console-7d9f",
    });
    live.stack.push({
      logical_id: "Backdoor",
      physical_id: "Backdoor-Role",
      type: "AWS::IAM::Role",
      status: "CREATE_COMPLETE",
    });
    const { inventory, signals } = build(read(live));
    const names = inventory.drift.unexpected.map((r) => [r.kind, r.name, r.origin]);
    expect(names).toEqual(
      expect.arrayContaining([
        ["k8s:v1/Secret", "miner-creds", "install:label"],
        ["AWS::IAM::Role", "Backdoor", "stack:wardensec-hub"],
      ]),
    );
    expect(names).toHaveLength(2);
    expect(signals.find((s) => s.subject === "AWS::IAM::Role")?.facts).toEqual({ count: 1, iam_identity: true });
  });
});

describe("a certificate a failed stack operation left", () => {
  it("is carried in the stored record and named in the footprint with its delete command", () => {
    const cert = "arn:aws:acm:us-east-1:123456789012:certificate/01234567-89ab-cdef-0123-456789abcdef";
    const live = liveOf(expected());
    live.stack.push({
      logical_id: "Certificate",
      physical_id: cert,
      type: "AWS::CertificateManager::Certificate",
      status: "DELETE_FAILED",
    });
    const { inventory } = build(read(live));
    expect(inventory.stranded_certificates).toEqual([cert]);
    expect(parseInventory(JSON.parse(JSON.stringify(inventory)))?.stranded_certificates).toEqual([cert]);
    expect(footprintText(inventory).join("\n")).toContain(
      `aws acm delete-certificate --certificate-arn ${cert} --region us-east-1`,
    );
    expect(build(read(liveOf(expected()))).inventory.stranded_certificates).toBeUndefined();
  });
});

describe("the self codes and the stored record", () => {
  it("bands FOOTPRINT_UNEXPECTED medium to high and grades a signal that does not say as high", () => {
    expect(FOOTPRINT_CODES.FOOTPRINT_UNEXPECTED.band).toEqual(["medium", "high"]);
    expect(footprintUnexpectedSeverity(undefined)).toBe("high");
    expect(footprintUnexpectedSeverity(false)).toBe("medium");
  });

  it("re-validates a stored inventory and refuses anything outside its shape", () => {
    const { inventory } = build(read(liveOf(expected())));
    const j = JSON.parse(JSON.stringify(inventory)) as Record<string, unknown>;
    expect(parseInventory({ ...j, extra: 1 })).toBeNull();
    expect(parseInventory({ ...j, rows: [{ ...(inventory.rows[0] as object), why: "made/Up" }] })).toBeNull();
    expect(parseInventory({ ...j, install_id: "../../x" })).toBeNull();
  });

  it("writes once per run at footprint/<run_id>.json and never overwrites", async () => {
    const { inventory } = build(read(liveOf(expected())));
    const stored = new Map<string, Uint8Array>();
    const store = {
      putIfAbsent: (key: string, body: Uint8Array) => {
        if (stored.has(key)) return Promise.resolve("exists" as const);
        stored.set(key, body);
        return Promise.resolve("written" as const);
      },
    };
    const historicalCredit = { ...inventory, totals: { ...inventory.totals, usd_billed_last_30d: -4.25 } };
    expect(parseInventory(historicalCredit)).toEqual(historicalCredit);
    await expect(writeInventory(store, RUN, historicalCredit)).rejects.toThrow(TypeError);
    expect(stored.size).toBe(0);
    expect(await writeInventory(store, RUN, inventory)).toBe("written");
    expect(await writeInventory(store, RUN, { ...inventory, release: "v9.9.9" })).toBe("exists");
    expect([...stored.keys()]).toEqual([`footprint/${RUN}.json`]);
    const back = parseInventory(JSON.parse(new TextDecoder().decode(stored.get(inventoryKey(RUN)))));
    expect((back as InstallInventory).release).toBe("v1.4.0");
    expect(() => inventoryKey("../x")).toThrow(TypeError);
    expect(whySentence("acts/IsolationGroup")).toMatch(/isolate/);
  });
});

describe("an inventory v0.1.0 can still read after a return to it", () => {
  const saveAndRead = async (inventory: InstallInventory) => {
    let text = "";
    const putIfAbsent = (_key: string, body: Uint8Array) => {
      text ||= new TextDecoder().decode(body);
      return Promise.resolve("written" as const);
    };
    await writeInventory({ putIfAbsent }, RUN, inventory);
    return JSON.parse(text) as { rows: { why: string | null }[]; drift: { missing: { why: string | null }[] } };
  };
  const newer = [
    "hub-global/IamServiceRoleWatcherRule",
    "hub-global/IamBoundaryWatcherRule",
    "hub/EndpointDeletionWatcherRule",
  ];
  const v010 = whyIds().filter((id) => !newer.includes(id));

  it("knows exactly which reason ids v0.1.0 has", () => {
    // sha256 of v0.1.0's sorted ids. If an id was added, v0.1.0 refuses it: add it to WHY_SINCE_V010 and to `newer`.
    // Never change this digest for a new id.
    const digest = createHash("sha256")
      .update([...v010].sort().join("\n"))
      .digest("hex");
    expect(digest).toBe("c5f257826b0baea3d1860c284ff778170f1229f00ab3d614be9e9ccc582eb3ac");
    expect(WHY_SINCE_V010).toEqual(newer);
  });

  it("saves the newer reason ids as null, keeps them in memory and gives them back on reading", async () => {
    const rows = expectedFromListing({
      template: "hub-global",
      stack: "wardensec-hub-global",
      place: HUB,
      resources: ["IamRoleWatcherRule", "IamServiceRoleWatcherRule", "IamBoundaryWatcherRule"].map((logical_id) => ({
        logical_id,
        type: "AWS::Events::Rule",
      })),
    });
    const live = (of: typeof rows) => {
      const found = liveOf(of);
      return read(found, { stacks: new Map([["wardensec-hub-global", { place: HUB, resources: found.stack }]]) });
    };
    const { inventory } = build(live(rows), rows);
    const present = inventory.rows[0] as InstallInventory["rows"][number];
    const listed = newer.filter((id) => id.startsWith("hub-global/"));
    // One of the two is absent live, so a missing row carries its id too.
    const lost = build(live(rows.slice(0, 2)), rows).inventory;
    for (const inv of [inventory, lost]) {
      const before = JSON.stringify(inv);
      const saved = await saveAndRead(inv);
      const all = (i: typeof saved) => [...i.rows, ...i.drift.missing].map((r) => r.why);
      expect(JSON.stringify(inv)).toBe(before);
      expect(all(inv as never).sort()).toEqual(["hub-global/IamRoleWatcherRule", ...listed].sort());
      // v0.1.0's own check of `why`: null, or an id it knows.
      expect(all(saved).filter((why) => why !== null)).toEqual(["hub-global/IamRoleWatcherRule"]);
      expect(all(saved).every((why) => why === null || v010.includes(why as never))).toBe(true);
      expect(parseInventory(saved)).toEqual(JSON.parse(before));
    }
    // A row that has no reason of its own keeps none.
    const plain = { ...inventory, rows: [{ ...present, name: "Other", why: null }] };
    expect(parseInventory(await saveAndRead(plain))?.rows[0]?.why).toBeNull();
  });
});

describe("expected rows from what a stack lists, and the newest stored inventory", () => {
  it("names the template a stack is launched from by the one name it is launched under, and no other stack", () => {
    expect(templateOfStack("wardensec-hub")).toBe("hub");
    expect(templateOfStack("wardensec-hub-global")).toBe("hub-global");
    expect(templateOfStack("wardensec-member-defend")).toBe("member-defend");
    expect(templateOfStack("StackSet-wardensec-member-2f1c5a80-0000-4000-8000-000000000001")).toBe("member");
    expect(templateOfStack("StackSet-wardensec-member-defend-2f1c5a80-0000-4000-8000-000000000001")).toBe(
      "member-defend",
    );
    for (const other of ["prod-hub", "wardensec-unknown", "StackSet-wardensec-member-not-a-uuid", "wardensec-", ""]) {
      expect(templateOfStack(other), other).toBeNull();
    }
  });

  it("gives a row to each listed resource the catalog declares, in the stack's place, and none to the rest", () => {
    const rows = expectedFromListing({
      template: "hub",
      stack: "wardensec-hub",
      place: HUB,
      resources: [
        { logical_id: "StateBucket", type: "AWS::S3::Bucket" },
        { logical_id: "HubRole", type: "AWS::IAM::Role" },
        { logical_id: "NotOurs", type: "AWS::IAM::Role" },
        { logical_id: "Odd id", type: "AWS::S3::Bucket" },
        { logical_id: "HubRole2", type: "not a type" },
      ],
    });
    expect(rows.map((r) => [r.name, r.kind, r.uninstall, r.origin])).toEqual([
      ["StateBucket", "AWS::S3::Bucket", "retained_ledger", "stack:wardensec-hub"],
      ["HubRole", "AWS::IAM::Role", "removed", "stack:wardensec-hub"],
    ]);
    for (const r of rows) {
      expect(r.why).not.toBeNull();
      expect(r.match).toMatchObject({ by: "stack", stack: "wardensec-hub" });
    }
  });

  it("treats a truncated listing and a disappearing inventory as failed reads", async () => {
    const prefix = "wardensec/q2r3s4t5";
    const key = `${prefix}/${inventoryKey("01JAB3C4D5E6F7G8H9J0K1M2N3")}`;
    const read = (keys: string[], complete: boolean) =>
      newestInventory({ prefix, listKeys: async () => ({ keys, complete }), getBytes: async () => null })();
    await expect(read([], false)).rejects.toThrow("s3:ListBucket returned an incomplete inventory listing");
    await expect(read([key], true)).rejects.toThrow("s3:GetObject did not return the listed inventory");
  });

  it("reads the greatest run id under footprint/ as the newest, and reads nothing it cannot vouch for as the newest", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const newest = newestInventory(store);
    expect(await newest()).toBeNull();
    const older = { ...build(read(liveOf(expected()))).inventory, at: "2026-10-19T08:00:00.000Z" };
    const newer = build(read(liveOf(expected()))).inventory;
    bucket.putJson(`${store.prefix}/${inventoryKey("01JAB3C4D5E6F7G8H9J0K1M2N3")}`, older);
    bucket.putJson(`${store.prefix}/${inventoryKey("01JAB3C4D5E6F7G8H9J0K1M2N4")}`, newer);
    bucket.putJson(`${store.prefix}/footprint/not-a-run.json`, { v: 1 });
    expect(await newest()).toEqual(newer);
    bucket.putJson(`${store.prefix}/${inventoryKey("01JAB3C4D5E6F7G8H9J0K1M2N5")}`, { v: 1, nonsense: true });
    // The newest object is what a sweep wrote last; if it is not the shape the readers refuse it, not fall back to an older.
    expect(parseInventory(await newest())).toBeNull();
  });
});
