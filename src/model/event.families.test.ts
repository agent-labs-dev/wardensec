import { describe, expect, it } from "vitest";
import { eventFamilyOf } from "../normalise/events.js";
import { familiesOf } from "../run/steps/common.js";
import {
  EVENT_FAMILIES,
  EVENT_FAMILY_KEYS,
  type EventFamily,
  EventFamilyCoverage,
  EventFamily as EventFamilyEnum,
  EventFamilySummary,
  eventKey,
  eventNeedVouched,
  familiesWatched,
  familyOf,
  LOOKUP_FAMILY_ORDER,
  summariseFamilies,
} from "./event.js";
import { Coverage } from "./manifest.js";

const SOURCE = /^[a-z0-9.-]+\.amazonaws\.com$/;
const keysOf = (f: EventFamily): readonly string[] => EVENT_FAMILY_KEYS[f];
const ALL_FAMILIES = [...EventFamilyEnum.options];

describe("event families keyed by source", () => {
  it("exports EventFamily with the alert-cut, alarm-path, exposure and ember-probe families", () => {
    for (const f of ["alert_cut", "alarm_path", "exposure", "ember_probe"]) expect(ALL_FAMILIES).toContain(f);
    expect(Object.keys(EVENT_FAMILY_KEYS).sort()).toEqual([...ALL_FAMILIES].sort());
  });

  it("keys every member as <service>.amazonaws.com|<eventName>", () => {
    for (const f of ALL_FAMILIES) {
      for (const k of keysOf(f)) {
        const [source, name, ...rest] = k.split("|");
        expect(rest).toEqual([]);
        expect(source).toMatch(SOURCE);
        expect(name).toMatch(/^[A-Za-z0-9._-]{1,128}$/);
      }
    }
  });

  it("holds no key in two families and no key twice in one", () => {
    const seen = new Map<string, EventFamily>();
    for (const f of ALL_FAMILIES) {
      for (const k of keysOf(f)) {
        expect(seen.get(k), `${k} in ${seen.get(k)} and ${f}`).toBeUndefined();
        seen.set(k, f);
      }
    }
  });

  it("derives each family's lookup names from its keys, once each, in key order", () => {
    for (const f of ALL_FAMILIES) {
      const names = keysOf(f).map((k) => k.slice(k.indexOf("|") + 1));
      expect(EVENT_FAMILIES[f]).toEqual([...new Set(names)]);
    }
  });

  it("keeps the names that collide across services apart by source", () => {
    expect(EVENT_FAMILY_KEYS.exposure).toContain("lambda.amazonaws.com|AddPermission");
    expect(EVENT_FAMILY_KEYS.exposure).toContain("sns.amazonaws.com|AddPermission");
    expect(EVENT_FAMILIES.exposure.filter((n) => n === "AddPermission")).toHaveLength(1);
    expect(familyOf("lambda.amazonaws.com", "AddPermission")).toBe("exposure");
    expect(familyOf("sns.amazonaws.com", "AddPermission")).toBe("exposure");
    // GuardDuty's filter and IP-set writes stay in tamper, where V-002 owns them; Inspector's are alert-cut.
    expect(familyOf("guardduty.amazonaws.com", "CreateFilter")).toBe("tamper");
    expect(familyOf("inspector2.amazonaws.com", "CreateFilter")).toBe("alert_cut");
    expect(familyOf("inspector2.amazonaws.com", "UpdateFilter")).toBe("alert_cut");
    for (const n of ["CreateFilter", "UpdateFilter", "ArchiveFindings", "CreateIPSet", "UpdateIPSet"]) {
      expect(EVENT_FAMILY_KEYS.alert_cut).not.toContain(eventKey("guardduty.amazonaws.com", n));
    }
    expect(familyOf("kms.amazonaws.com", "CreateKey")).toBe("snapshot");
    expect(familyOf("iam.amazonaws.com", "CreateFilter")).toBeUndefined();
    expect(familyOf("s3.amazonaws.com", "NotAnEvent")).toBeUndefined();
    // The normaliser files a record by its key, not by the query that returned it.
    expect(eventFamilyOf({ event_source: "inspector2.amazonaws.com", event_name: "CreateFilter" })).toBe("alert_cut");
    expect(eventFamilyOf({ event_source: "guardduty.amazonaws.com", event_name: "CreateFilter" })).toBe("tamper");
    // RunInstances joined the compute family with V-026; a read of the same service stays in none.
    expect(eventFamilyOf({ event_source: "ec2.amazonaws.com", event_name: "RunInstances" })).toBe("compute");
    expect(eventFamilyOf({ event_source: "ec2.amazonaws.com", event_name: "DescribeInstances" })).toBeUndefined();
  });

  it("carries the design's members of the new families", () => {
    expect(EVENT_FAMILY_KEYS.alert_cut).toEqual(
      expect.arrayContaining([
        "config.amazonaws.com|StopConfigurationRecorder",
        "config.amazonaws.com|DeleteConfigRule",
        "securityhub.amazonaws.com|BatchUpdateFindings",
        "inspector2.amazonaws.com|Disable",
        "access-analyzer.amazonaws.com|DeleteAnalyzer",
        "ec2.amazonaws.com|DeleteFlowLogs",
        "guardduty.amazonaws.com|DeleteDetector",
        "guardduty.amazonaws.com|StopMonitoringMembers",
      ]),
    );
    expect(EVENT_FAMILY_KEYS.alert_cut).toHaveLength(31);
    expect(EVENT_FAMILY_KEYS.alarm_path).toEqual(
      expect.arrayContaining([
        "monitoring.amazonaws.com|DisableAlarmActions",
        "sns.amazonaws.com|Unsubscribe",
        "events.amazonaws.com|RemoveTargets",
        "logs.amazonaws.com|DeleteSubscriptionFilter",
      ]),
    );
    expect(EVENT_FAMILY_KEYS.alarm_path).toHaveLength(14);
    expect(EVENT_FAMILY_KEYS.exposure).toHaveLength(22);
    expect(EVENT_FAMILY_KEYS.ember_probe).toEqual([
      "secretsmanager.amazonaws.com|GetSecretValue",
      "secretsmanager.amazonaws.com|BatchGetSecretValue",
      "ssm.amazonaws.com|GetParameter",
      "ssm.amazonaws.com|GetParameters",
      "ssm.amazonaws.com|GetParametersByPath",
      "sts.amazonaws.com|AssumeRole",
    ]);
    expect(EVENT_FAMILY_KEYS.write_sample).toEqual([]);
  });

  it("reads tamper first, alert-cut right after, the write sample last, never the cwlogs-only families, never defend", () => {
    expect(LOOKUP_FAMILY_ORDER.slice(0, 2)).toEqual(["tamper", "alert_cut"]);
    expect(LOOKUP_FAMILY_ORDER.at(-1)).toBe("write_sample");
    // `sign` and the S3 data events (V-027) never come back from LookupEvents; `defend` is selected by session issuer
    // in the log profile, never by LookupEvents.
    const notLookedUp = ["sign", "object_data", "defend"];
    for (const f of notLookedUp) expect(LOOKUP_FAMILY_ORDER).not.toContain(f);
    expect([...LOOKUP_FAMILY_ORDER].sort()).toEqual(ALL_FAMILIES.filter((f) => !notLookedUp.includes(f)).sort());
  });

  it("carries the role history writes in the identity family", () => {
    for (const name of ["AddRoleToInstanceProfile", "TagRole"]) {
      expect(familyOf("iam.amazonaws.com", name), name).toBe("identity");
      expect(EVENT_FAMILIES.identity, name).toContain(name);
    }
  });

  it("carries V-027's bucket-impact writes and the S3 object data events", () => {
    expect(EVENT_FAMILY_KEYS.bucket_impact).toEqual([
      "s3.amazonaws.com|PutBucketVersioning",
      "s3.amazonaws.com|DeleteBucketEncryption",
      "s3.amazonaws.com|PutBucketReplication",
    ]);
    expect(EVENT_FAMILY_KEYS.object_data).toEqual(
      expect.arrayContaining([
        "s3.amazonaws.com|GetObject",
        "s3.amazonaws.com|DeleteObjects",
        "s3.amazonaws.com|PutObject",
        "s3.amazonaws.com|InitiateMultipartUpload",
        "s3.amazonaws.com|UploadPart",
        "s3.amazonaws.com|UploadPartCopy",
      ]),
    );
  });

  it("selects a family by an unshared watched name; a shared name selects only the family read first", () => {
    expect(familiesWatched(["StopLogging"])).toEqual(["tamper"]);
    expect(familiesWatched(["CreateFilter", "UpdateFilter"])).toEqual(["tamper"]);
    expect(familiesWatched(["CreateFilter", "DeleteConfigRule"])).toEqual(["tamper", "alert_cut"]);
    expect(familiesWatched(["AddPermission"])).toEqual(["exposure"]);
    expect(familiesWatched(["Sign"])).toEqual([]);
    expect(familiesWatched([])).toEqual([]);
  });
});

const outcome = (name: string, exhausted: boolean) =>
  exhausted
    ? { name, pages: 1, rows: 0, exhausted: true }
    : { name, pages: 5, rows: 250, exhausted: false, stop: "PageBudget" as const };

function cov(family: EventFamily, undrained: readonly string[] = []): EventFamilyCoverage {
  const names = EVENT_FAMILIES[family].map((n) => outcome(n, !undrained.includes(n)));
  return undrained.length === 0
    ? { family, status: "OK", names }
    : { family, status: "PARTIAL", reason: "BudgetExhausted", names };
}

describe("summariseFamilies: the manifest's families[]", () => {
  it("reads the previous object data receipt without vouching for the new multipart operations", () => {
    const old = EventFamilyCoverage.parse({
      family: "object_data",
      status: "OK",
      names: ["GetObject", "PutObject", "CopyObject", "CreateMultipartUpload", "DeleteObject", "DeleteObjects"].map(
        (name) => outcome(name, true),
      ),
    });
    expect(eventNeedVouched("ev:object_data", [old])).toBe(false);
    expect(eventNeedVouched("ev:object_data/PutObject", [old])).toBe(true);
    expect(summariseFamilies(["object_data"], 1, [[old]])).toEqual([
      { family: "object_data", outcome: "partial", names_not_drained: 3 },
    ]);
    for (const names of [old.names.slice(1), old.names.slice().reverse(), cov("object_data").names.slice(0, 7)]) {
      expect(EventFamilyCoverage.safeParse({ ...old, names }).success).toBe(false);
    }
    expect(eventNeedVouched("ev:object_data", [cov("object_data")])).toBe(true);
  });

  it("is empty when no scope was planned to read events", () => {
    expect(summariseFamilies(["tamper", "write_sample"], 0, [])).toEqual([]);
  });

  it("is ok when every planned scope drained every name", () => {
    const read = [
      [cov("tamper"), cov("key")],
      [cov("tamper"), cov("key")],
    ];
    expect(summariseFamilies(["tamper", "key"], 2, read)).toEqual([
      { family: "tamper", outcome: "ok", names_not_drained: 0 },
      { family: "key", outcome: "ok", names_not_drained: 0 },
    ]);
  });

  it("counts distinct names undrained in any scope, and is partial while something still vouches", () => {
    const read = [[cov("tamper", ["UpdateTrail"])], [cov("tamper", ["UpdateTrail", "StopLogging"])]];
    expect(summariseFamilies(["tamper"], 2, read)).toEqual([
      { family: "tamper", outcome: "partial", names_not_drained: 2 },
    ]);
  });

  it("treats a planned scope that returned nothing as every name undrained", () => {
    expect(summariseFamilies(["key"], 2, [[cov("key")]])).toEqual([
      { family: "key", outcome: "partial", names_not_drained: EVENT_FAMILIES.key.length },
    ]);
    expect(summariseFamilies(["key"], 1, [])).toEqual([
      { family: "key", outcome: "unobserved", names_not_drained: EVENT_FAMILIES.key.length },
    ]);
  });

  it("is unobserved when no name drained anywhere", () => {
    const all = [...EVENT_FAMILIES.key];
    expect(summariseFamilies(["key"], 1, [[cov("key", all)]])).toEqual([
      { family: "key", outcome: "unobserved", names_not_drained: all.length },
    ]);
  });

  it("judges the nameless write sample by its own status", () => {
    const ok: EventFamilyCoverage = { family: "write_sample", status: "OK", names: [] };
    const partial: EventFamilyCoverage = { family: "write_sample", status: "PARTIAL", reason: "Timeout", names: [] };
    expect(summariseFamilies(["write_sample"], 2, [[ok], [ok]])[0]).toEqual({
      family: "write_sample",
      outcome: "ok",
      names_not_drained: 0,
    });
    expect(summariseFamilies(["write_sample"], 2, [[ok], [partial]])[0]?.outcome).toBe("partial");
    expect(summariseFamilies(["write_sample"], 1, [[partial]])[0]?.outcome).toBe("unobserved");
  });

  it("lists planned families once, in the order given, ignoring coverage for a family not planned", () => {
    const out = summariseFamilies(["key", "tamper", "key"], 1, [[cov("tamper"), cov("key"), cov("eks")]]);
    expect(out.map((f) => f.family)).toEqual(["key", "tamper"]);
  });

  it("is a closed schema", () => {
    expect(EventFamilySummary.safeParse({ family: "tamper", outcome: "ok", names_not_drained: 0 }).success).toBe(true);
    expect(EventFamilySummary.safeParse({ family: "tamper", outcome: "fine", names_not_drained: 0 }).success).toBe(
      false,
    );
    expect(
      EventFamilySummary.safeParse({ family: "tamper", outcome: "ok", names_not_drained: 0, name: "x" }).success,
    ).toBe(false);
    expect(EventFamilySummary.safeParse({ family: "tamper", outcome: "ok", names_not_drained: 1 }).success).toBe(false);
    expect(EventFamilySummary.safeParse({ family: "tamper", outcome: "partial", names_not_drained: 0 }).success).toBe(
      true,
    );
  });
});

describe("manifest coverage carries families[]", () => {
  const base = {
    accounts: ["111111111111"],
    regions_by_account: { "111111111111": ["us-east-1"] },
    clusters: [],
    receipts: [],
    controls: { pass: 0, fail: 0, na: 0 },
    org_mode: "none",
  };

  it("parses a manifest written before families[]", () => {
    const parsed = Coverage.safeParse(base);
    expect(parsed.success).toBe(true);
    expect(parsed.data?.families ?? []).toEqual([]);
  });

  it("carries one row per family with outcome and names_not_drained, at most 64, never a family twice", () => {
    const row = { family: "tamper", outcome: "partial", names_not_drained: 3 };
    expect(Coverage.safeParse({ ...base, families: [row] }).success).toBe(true);
    expect(Coverage.safeParse({ ...base, families: [row, row] }).success).toBe(false);
    const many = Array.from({ length: 65 }, () => row);
    expect(Coverage.safeParse({ ...base, families: many }).success).toBe(false);
  });
});

describe("familiesOf: the run's planned event scopes into the manifest", () => {
  const cell = (collector: string) => ({ collector, account: "111111111111", region: "us-east-1", session: "hub" });

  it("counts only cloudtrail-events cells as planned scopes and reads each scope's family receipts", () => {
    const plan = { cells: [cell("cloudtrail-events"), cell("cloudtrail-events"), cell("iam")] } as Parameters<
      typeof familiesOf
    >[0];
    const scope = {
      account: "111111111111",
      region: "us-east-1",
      from: "2026-10-01T00:00:00Z",
      to: "2026-10-01T01:00:00Z",
    };
    expect(familiesOf(plan, [{ ...scope, families: [cov("tamper")] }], ["tamper"])).toEqual([
      { family: "tamper", outcome: "partial", names_not_drained: EVENT_FAMILIES.tamper.length },
    ]);
    expect(
      familiesOf(
        plan,
        [
          { ...scope, families: [cov("tamper")] },
          { ...scope, families: [cov("tamper")] },
        ],
        ["tamper"],
      ),
    ).toEqual([{ family: "tamper", outcome: "ok", names_not_drained: 0 }]);
    expect(familiesOf({ cells: [] }, [], ["tamper"])).toEqual([]);
  });
});
