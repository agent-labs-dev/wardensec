import { describe, expect, it } from "vitest";
import { CollectorReceipt, type EvidenceRecord } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { newGlobRegistries } from "../../normalise/globs.js";
import { HandleTable } from "../../normalise/handles.js";
import { ScopeJoin } from "../../run/pages.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx } from "./__fixtures__/context.js";
import { CONFIG_APIS, type ConfigReads, collectConfig, configReadsFrom } from "./config.js";
import type { RawPage } from "./types.js";

// The config collector: three Describe reads per region, a closed projection on every page, one receipt, and the pages
// carried through the real join and normaliser into config.recorder and config.delivery records.

const R = HOME_REGION;
const KEYED = keyedHasher();
const SECRET_TEXT = "planted-error-text-must-not-leave";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig`;

type Answer = unknown | Error;
interface Fake {
  recorders: Answer;
  status: Answer;
  delivery: Answer;
  calls: string[];
}

function reads(f: Fake): ConfigReads {
  const answer = (name: string, a: Answer) => {
    f.calls.push(name);
    return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
  };
  return {
    recorders: () => answer("recorders", f.recorders),
    status: () => answer("status", f.status),
    delivery: () => answer("delivery", f.delivery),
  };
}

function estate(over: Partial<Fake> = {}): Fake {
  return {
    recorders: {
      ConfigurationRecorders: [
        {
          name: "default",
          roleARN: ROLE,
          recordingGroup: {
            allSupported: true,
            includeGlobalResourceTypes: true,
            resourceTypes: ["AWS::EC2::Instance", "AWS::S3::Bucket"],
            recordingStrategy: { useOnly: "ALL_SUPPORTED_RESOURCE_TYPES" },
          },
          recordingMode: { recordingFrequency: "CONTINUOUS", recordingModeOverrides: [{ description: SECRET_TEXT }] },
        },
      ],
    },
    status: {
      ConfigurationRecordersStatus: [
        {
          name: "default",
          recording: false,
          lastStatus: "FAILURE",
          lastErrorCode: "InsufficientDeliveryPolicy",
          lastErrorMessage: SECRET_TEXT,
          lastStartTime: new Date("2026-10-01T00:00:00.000Z"),
          lastStopTime: new Date("2026-10-20T10:00:00.000Z"),
          lastStatusChangeTime: new Date("2026-10-20T10:00:00.000Z"),
        },
      ],
    },
    delivery: {
      DeliveryChannels: [
        {
          name: "default",
          s3BucketName: "config-bucket-123456789012",
          s3KeyPrefix: SECRET_TEXT,
          snsTopicARN: `arn:aws:sns:${R}:${ACCOUNT}:config-topic`,
          configSnapshotDeliveryProperties: { deliveryFrequency: "TwentyFour_Hours" },
        },
      ],
    },
    calls: [],
    ...over,
  };
}

async function run(f: Fake) {
  const t = makeCtx({ region: R });
  const r = await collectConfig(t.ctx, { clients: { config: () => reads(f) } }, t.sink);
  return { ...t, r };
}

function evidenceOf(pages: readonly RawPage[]): EvidenceRecord[] {
  const globs = newGlobRegistries();
  const handles = new HandleTable({ rng: seededRng(7) });
  const join = new ScopeJoin("config");
  const items = pages.flatMap((p) => join.absorb(p));
  items.push(...join.finish());
  expect(join.unmapped).toEqual({});
  return items.map((it) => {
    const r = normaliseEvidence(it.kind, it.raw, {
      run_id: "01J00000000000000000000000" as never,
      account: ACCOUNT,
      region: R,
      observed_at: it.observed_at,
      source: it.source,
      keyed: KEYED,
      handles,
      globs,
    });
    if (!r.ok) throw new Error(`${it.kind}: ${r.reason} ${r.detail}`);
    return r.record;
  });
}

describe("config collector", () => {
  it("refuses the global scope and a scope with no client", async () => {
    const g = makeCtx();
    await expect(collectConfig(g.ctx, { clients: { config: () => reads(estate()) } }, g.sink)).rejects.toThrow(
      /per region/,
    );
    const t = makeCtx({ region: R });
    await expect(collectConfig(t.ctx, { clients: { config: () => null } }, t.sink)).rejects.toThrow(RangeError);
  });

  it("reads the three APIs once each into one OK receipt", async () => {
    const f = estate();
    const { r, pages } = await run(f);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "config",
      account: ACCOUNT,
      region: R,
      status: "OK",
      pages: 3,
      items: 3,
      api_calls: 3,
      errors: [],
      expected_actions_denied: [],
    });
    expect(r.counts).toEqual({ recorders: 1, statuses: 1, channels: 1 });
    expect(f.calls).toEqual(["recorders", "status", "delivery"]);
    expect(pages.map((p) => p.source.api)).toEqual([CONFIG_APIS.recorders, CONFIG_APIS.status, CONFIG_APIS.delivery]);
    for (const p of pages) expect(p.collector).toBe("config");
  });

  it("puts a closed projection on every page: no error text, no key prefix, no type names", async () => {
    const { pages } = await run(estate());
    const all = JSON.stringify(pages);
    expect(all).not.toContain(SECRET_TEXT);
    expect(all).not.toContain("AWS::EC2::Instance");
    const [rec, status, delivery] = pages.map((p) => p.body as Record<string, unknown>);
    expect(rec).toEqual({
      ConfigurationRecorders: [
        {
          name: "default",
          roleARN: ROLE,
          recordingGroup: {
            allSupported: true,
            includeGlobalResourceTypes: true,
            resourceTypesCount: 2,
            exclusionsCount: 0,
            exclusionsOtherCount: 0,
            strategy: "ALL_SUPPORTED_RESOURCE_TYPES",
          },
          recordingFrequency: "CONTINUOUS",
        },
      ],
    });
    expect(status).toEqual({
      ConfigurationRecordersStatus: [
        {
          name: "default",
          recording: false,
          lastStatus: "FAILURE",
          lastErrorCode: "InsufficientDeliveryPolicy",
          lastStartTime: "2026-10-01T00:00:00.000Z",
          lastStopTime: "2026-10-20T10:00:00.000Z",
          lastStatusChangeTime: "2026-10-20T10:00:00.000Z",
        },
      ],
    });
    expect(delivery).toEqual({
      DeliveryChannels: [
        {
          name: "default",
          s3BucketName: "config-bucket-123456789012",
          snsTopicARN: `arn:aws:sns:${R}:${ACCOUNT}:config-topic`,
          deliveryFrequency: "TwentyFour_Hours",
        },
      ],
    });
  });

  it("counts the exclusions apart from the four global IAM types, and names none of them", async () => {
    const IAM = ["AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::Role", "AWS::IAM::Policy"];
    const { pages } = await run(
      estate({
        recorders: {
          ConfigurationRecorders: [
            {
              name: "default",
              roleARN: ROLE,
              recordingGroup: {
                allSupported: false,
                includeGlobalResourceTypes: false,
                exclusionByResourceTypes: { resourceTypes: [...IAM, "AWS::EC2::Instance"] },
                recordingStrategy: { useOnly: "EXCLUSION_BY_RESOURCE_TYPES" },
              },
            },
          ],
        },
      }),
    );
    expect(JSON.stringify(pages)).not.toContain("AWS::IAM::");
    const [rec] = evidenceOf(pages).filter((e) => e.kind === "config.recorder");
    expect(rec?.material).toMatchObject({
      recordingGroup: { strategy: "EXCLUSION_BY_RESOURCE_TYPES", exclusionsCount: 5, exclusionsOtherCount: 1 },
    });
  });

  it("fails the scope when the recorders cannot be read, and reads nothing more", async () => {
    const f = estate({ recorders: accessDenied() });
    const { r, pages } = await run(f);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: [CONFIG_APIS.recorders],
    });
    expect(pages).toEqual([]);
    expect(f.calls).toEqual(["recorders"]);
  });

  it("keeps the recorders and names the action when the status read is refused", async () => {
    const f = estate({ status: accessDenied() });
    const { r, pages, r: result } = await run(f);
    expect(result.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: [CONFIG_APIS.status],
    });
    expect(r.counts).toEqual({ recorders: 1, statuses: 0, channels: 1 });
    expect(f.calls).toEqual(["recorders", "status", "delivery"]);
    expect(pages.map((p) => p.source.api)).toEqual([CONFIG_APIS.recorders, CONFIG_APIS.delivery]);
  });

  it("an empty region is an OK receipt with a page that says so, not a failure", async () => {
    const { r, pages } = await run(
      estate({
        recorders: { ConfigurationRecorders: [] },
        status: { ConfigurationRecordersStatus: [] },
        delivery: { DeliveryChannels: [] },
      }),
    );
    expect(r.receipt.status).toBe("OK");
    expect(pages.map((p) => p.body)).toEqual([
      { ConfigurationRecorders: [] },
      { ConfigurationRecordersStatus: [] },
      { DeliveryChannels: [] },
    ]);
    expect(evidenceOf(pages)).toMatchObject([
      { kind: "config.region", material: { recording_state: "absent", recorders: 0 } },
    ]);
  });

  it("adapts the SDK client's three commands", () => {
    const sent: string[] = [];
    const client = {
      send: (c: { constructor: { name: string } }) => {
        sent.push(c.constructor.name);
        return Promise.resolve({});
      },
    };
    const adapted = configReadsFrom(client as never);
    return Promise.all([adapted.recorders(), adapted.status(), adapted.delivery()]).then(() =>
      expect(sent).toEqual([
        "DescribeConfigurationRecordersCommand",
        "DescribeConfigurationRecorderStatusCommand",
        "DescribeDeliveryChannelsCommand",
      ]),
    );
  });
});

describe("config pages into evidence", () => {
  it("joins a recorder with its status into one config.recorder record, and the channel into config.delivery", async () => {
    const { pages } = await run(estate());
    const records = evidenceOf(pages);
    expect(records.map((r) => r.kind).sort()).toEqual(["config.delivery", "config.recorder", "config.region"]);
    expect(records.find((r) => r.kind === "config.region")?.material).toEqual({
      recording_state: "stopped",
      recorders: 1,
    });
    const rec = records.find((r) => r.kind === "config.recorder") as EvidenceRecord;
    expect(rec.resource.type).toBe("AWS::Config::ConfigurationRecorder");
    expect(rec.material).toMatchObject({
      StatusRead: "present",
      recording: false,
      lastStatus: "FAILURE",
      lastErrorCode: "InsufficientDeliveryPolicy",
      recordingGroup: { allSupported: true, resourceTypesCount: 2 },
    });
    const del = records.find((r) => r.kind === "config.delivery") as EvidenceRecord;
    expect(del.material).toMatchObject({ deliveryFrequency: "TwentyFour_Hours" });
    expect(JSON.stringify(records)).not.toContain(SECRET_TEXT);
  });

  it("leaves a recorder whose status was not read without StatusRead, never as not recording", async () => {
    const { pages } = await run(estate({ status: accessDenied() }));
    const rec = evidenceOf(pages).find((r) => r.kind === "config.recorder") as EvidenceRecord;
    expect(rec.material.StatusRead).toBeUndefined();
    expect(rec.material.recording).toBeUndefined();
    expect(evidenceOf(pages).find((r) => r.kind === "config.region")?.material.recording_state).toBe("unread");
  });
});
