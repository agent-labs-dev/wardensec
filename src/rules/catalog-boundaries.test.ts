import { describe, expect, it } from "vitest";
import { calibrateAll } from "../calibrate/severity.js";
import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { sevRank } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import { SUPPORT_WINDOW_DAYS } from "../vulns/view.js";
import { ACCOUNT, baseInput, event, KEY_H, KEY_H2, NOW, nextTid, OTHER_ACCOUNT } from "./__fixtures__/estate.js";
import { flowEgressRecord } from "./__fixtures__/flow.js";
import { trailRecord, twoRegionInput } from "./__fixtures__/V-002.js";
import { daysAgo, keyRecord, mintEvent, runner, secondsAgo, userRecord } from "./__fixtures__/V-004.js";
import { FUNDS_KEY_H, kms, node, PLAIN_KEY_H, SIGNER_H, warmSigners } from "./__fixtures__/V-005.js";
import { accountRoot, EXTERNAL_ACCOUNT, orgRecords, roleRecord } from "./__fixtures__/V-009.js";
import { gdFinding } from "./__fixtures__/V-019.js";
import { poolRecord, v020Input } from "./__fixtures__/V-020.js";
import { groupRecord, lbRecord, NAT_IP, natRecord } from "./__fixtures__/V-021.js";
import { ALICE_ARN_H, consoleLogin, targetedEvent } from "./__fixtures__/V-022.js";
import {
  dataTrail,
  deleteObjects,
  getObjects,
  minutesAgo,
  objectDataRead,
  SENSITIVE_H,
  sseCWrite,
  streamReceipts,
} from "./__fixtures__/V-027.js";
import { ADMIN_POLICY, permissionSet, v028Input } from "./__fixtures__/V-028.js";
import { ownedKey, ownerUser, v035Input } from "./__fixtures__/V-035.js";
import { parameterRecord, secretRecord, v040Input } from "./__fixtures__/V-040.js";
import { accessKey, reportRow, user, v041Input } from "./__fixtures__/V-041.js";
import { stolenKeyEstate } from "./__fixtures__/V-043.js";
import { database } from "./__fixtures__/V-100.js";
import { itemOf, okCells, packageRecord, vulnInput } from "./__fixtures__/vulns.js";
import { catalogEntry, loadCatalog } from "./catalog.js";
import { CHAIN_WINDOW_S } from "./clauses/V-003.js";
import { MIN_PASSWORD } from "./cognito/V-020.js";
import { FRESH_MINUTES } from "./core/V-002.js";
import { USE_DAYS } from "./core/V-006.js";
import { REVERT_WINDOW_MS } from "./core/V-008.js";
import { SWEEP_REGIONS } from "./core/V-017.js";
import { BURST_SECRETS, HARVEST_CALLS_PER_HOUR, NEW_PAIRS_PER_HOUR, REFUSED_PER_HOUR } from "./core/V-018.js";
import { NEW_USER_CHAIN_MS } from "./core/V-022.js";
import { HIGH_OVERRUN_STREAK } from "./core/V-025.js";
import { SHARED_APART_DAYS } from "./core/V-035.js";
import { STALE_DAYS } from "./core/V-040.js";
import { CREDENTIAL_IDLE_DAYS, USER_IDLE_DAYS } from "./core/V-041.js";
import { BUCKET_MS } from "./core/V-043.js";
import {
  ENUM_KEYS,
  REFUSED_PER_HOUR as SIGN_REFUSALS,
  SPLIT_EVENNESS,
  SPLIT_MIN_EACH,
  VOLUME_FLOOR,
} from "./crypto/V-005.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { runEngine } from "./engine.js";
import { loadRuleFixture, runFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import { ROTATE_DAYS } from "./posture/V-051.js";
import { REFUSED_SIGN_IN_MANY, REFUSED_SIGN_IN_REPEATED } from "./shared/request-titles.js";
import { isMetaRule, type Rule } from "./types.js";
import { DAY_MS } from "./vulns/V-046.js";
import { STALE_DAYS as SCAN_AGE } from "./vulns/V-050.js";

const catalog = loadCatalog();
function entry(id: string) {
  const row = catalogEntry(catalog, id);
  if (!row) throw new Error(id);
  return row;
}
function limit(id: string, name: string) {
  const threshold = entry(id).thresholds[name];
  if (!threshold) throw new Error(name);
  return threshold.value;
}
function run(id: string, input: RuleCtxInput) {
  const rule = RULES.find((r) => r.id === id);
  if (!rule) throw new Error(id);
  const data = RuleCtxInput.parse(input);
  const result = withFindingHasher(keyedHasher(), () =>
    runEngine([rule], buildRuleCtx(data), isMetaRule(rule) ? "meta" : "detect"),
  );
  expect(result.errors).toEqual([]);
  expect(result.rejected).toEqual([]);
  return calibrateAll(result.findings, new Map(), data.run.packs).findings;
}

describe("public catalog bands", () => {
  it.each(RULES.map((rule) => [rule.id, rule] as const))(
    "%s covers the grades of its observed fixtures",
    (id, rule: Rule) => {
      const [low, high] = entry(id).band;
      expect([low, high]).toEqual(rule.band);
      const findings = rule.fixtures.positive.flatMap((path) => runFixture(rule, loadRuleFixture(path)).findings);
      expect(findings.length).toBeGreaterThan(0);
      for (const f of findings) {
        expect(sevRank(f.severity.assigned)).toBeGreaterThanOrEqual(sevRank(low));
        expect(sevRank(f.severity.assigned)).toBeLessThanOrEqual(sevRank(high));
      }
    },
  );
});

describe("published thresholds", () => {
  it("counts possible owners across a chain containing three consecutive mints in the window", () => {
    const n = limit("V-004", "burst_keys");
    const window = limit("V-004", "burst_window_seconds");
    const burst = (seconds: number[]) =>
      run(
        "V-004",
        baseInput({
          events: seconds.map((s, i) => mintEvent({ ...runner(secondsAgo(180 - s)), key: `gone-${i}` })),
        }),
      ).find((f) => f.facts.code === "burst");
    const times = Array.from({ length: n }, (_, i) => (i * window) / (n - 1));
    expect(burst(times.slice(1))).toBeUndefined();
    expect(burst([0, window - 1, window + 1])).toBeUndefined();
    expect(burst(times)).toMatchObject({ facts: { keys_unresolved: n, users: 0 }, severity: { assigned: "critical" } });
    const finding = burst([...times, window * 2]);
    expect(finding?.facts).toMatchObject({ users: 0, keys_unresolved: n + 1 });
    expect(finding?.severity.assigned).toBe("critical");
    expect(entry("V-004").thresholds.burst_users?.says).toContain("each unresolved key as a possible different owner");
    expect(entry("V-004").thresholds.burst_window_seconds?.says).toContain("later mints in the same burst");
  });

  it.each(["aged_days", "idle_days"])("V-004 %s includes the first qualifying day", (name) => {
    const boundary = limit("V-004", name);
    const grade = (days: number) =>
      run(
        "V-004",
        baseInput({
          evidence: [
            userRecord("erin"),
            keyRecord("old", {
              user: "erin",
              created: daysAgo(days),
              last_used: daysAgo(name === "aged_days" ? 1 : days),
            }),
            keyRecord("new", { user: "erin", created: NOW }),
          ],
          events: [mintEvent({ by: "erin", time: NOW, key: "new" })],
        }),
      ).find((f) => f.facts.code === "mint")?.severity.floor;
    expect(grade(boundary - 1)).toBeUndefined();
    expect(grade(boundary)).toBe("high");
  });

  it("counts successful user lists per principal across an account's pools", () => {
    const lists = (count: number) =>
      Array.from({ length: count }, (_, i) =>
        event({
          name: "ListUsers",
          source: "cognito-idp.amazonaws.com",
          ip_class: "org_egress",
          request: { userPoolId: i % 2 ? KEY_H : KEY_H2 },
        }),
      );
    const grade = (events: RuleCtxInput["events"]) =>
      run("V-020a", baseInput({ events })).find((f) => f.facts.code === "POOL_LISTED");
    const min = limit("V-020a", "list_min");
    const high = limit("V-020a", "list_high");
    expect(grade(lists(min - 1))).toBeUndefined();
    expect(grade(lists(min))).toMatchObject({ facts: { pools: 2, calls: min }, severity: { floor: "medium" } });
    expect(grade(lists(high - 1))?.severity.floor).toBe("medium");
    expect(grade(lists(high))?.severity.floor).toBe("high");
    expect(entry("V-020a").thresholds.list_min?.says).toContain("per known principal across an account's pools");
  });

  const signupMin = limit("V-020a", "signup_min");
  const signupEvents = (pool: string, n: number) =>
    Array.from({ length: n }, () =>
      event({
        name: "SignUp",
        source: "cognito-idp.amazonaws.com",
        ip_class: "aws_cloud",
        net_h: KEY_H,
        request: { userPoolId: pool },
      }),
    );
  const bursts = (a: number, b: number) =>
    run("V-020a", baseInput({ events: [...signupEvents(KEY_H, a), ...signupEvents(KEY_H2, b)] })).filter(
      (f) => f.facts.code === "SIGNUP_BURST",
    );
  it("combines successful sign-ups across pools in the same account and network at the published boundary", () => {
    expect(bursts(signupMin / 2, signupMin / 2 - 1)).toEqual([]);
    expect(bursts(signupMin / 2, signupMin / 2)).toMatchObject([
      { facts: { net_h: KEY_H, signups: signupMin }, severity: { floor: "low" } },
    ]);
    expect(bursts(signupMin, signupMin + 1)).toMatchObject([{ facts: { net_h: KEY_H, signups: signupMin * 2 + 1 } }]);
    expect(entry("V-020a").thresholds.signup_min?.says).toContain("per account and source network");
  });

  it("keeps sign-up bursts separate by network and account", () => {
    const found = run(
      "V-020a",
      baseInput({
        events: [
          ...signupEvents(KEY_H, signupMin),
          ...signupEvents(KEY_H, signupMin).map((event) => ({ ...event, src: { ...event.src, net_h: KEY_H2 } })),
          ...signupEvents(KEY_H, signupMin).map((event) => ({ ...event, account: OTHER_ACCOUNT })),
        ],
      }),
    ).filter((f) => f.facts.code === "SIGNUP_BURST");
    expect(new Set(found.map((f) => f.fingerprint)).size).toBe(3);
    expect(found.every((f) => f.facts.signups === signupMin)).toBe(true);
  });

  it("grades sign-ups by count or failure share and by-hand creations by count", () => {
    const grade = (
      name: string,
      count: number,
      failures = 0,
      network: "aws_cloud" | "org_egress" | "aws_service" = "aws_cloud",
    ) =>
      run(
        "V-020a",
        baseInput({
          events: Array.from({ length: count }, (_, i) =>
            event({
              name,
              source: "cognito-idp.amazonaws.com",
              ip_class: network,
              request: { userPoolId: KEY_H },
              net_h: KEY_H,
              ...(i < failures ? { error_code: "Denied" } : {}),
            }),
          ),
        }),
      )[0]?.severity.floor;
    const min = limit("V-020a", "signup_min"),
      medium = limit("V-020a", "signup_medium"),
      high = limit("V-020a", "admin_high_users");
    expect(grade("SignUp", min, 0, "org_egress")).toBeUndefined();
    expect(grade("SignUp", min, 0, "aws_service")).toBeUndefined();
    expect(grade("SignUp", min - 1)).toBeUndefined();
    expect(grade("SignUp", min, min / 2 - 1)).toBe("low");
    expect(grade("SignUp", min, min / 2)).toBe("medium");
    expect(grade("SignUp", medium - 1)).toBe("low");
    expect(grade("SignUp", medium)).toBe("medium");
    expect(grade("AdminCreateUser", high - 1)).toBe("medium");
    expect(grade("AdminCreateUser", high)).toBe("high");
  });

  it("V-020a high conditions use verified call context, volume, password changes and deletion", () => {
    const call = (name: string, ip_class: "aws_cloud" | "unknown" = "aws_cloud") =>
      event({ name, source: "cognito-idp.amazonaws.com", ip_class });
    const grades = (events: RuleCtxInput["events"], code: string) =>
      run("V-020a", baseInput({ events })).find((row) => row.facts.code === code)?.severity.floor;
    const create = call("AdminCreateUser");
    expect(grades([create], "ADMIN_CREATED")).toBe("medium");
    expect(grades([create, call("AdminSetUserPassword")], "ADMIN_CREATED")).toBe("high");
    expect(grades([call("AdminCreateUser", "unknown")], "ADMIN_CREATED")).toBe("high");
    expect(grades([call("UpdateUserPool")], "POOL_CONFIG_CHANGED")).toBe("medium");
    expect(grades([call("DeleteUserPool")], "POOL_CONFIG_CHANGED")).toBe("high");
    expect(grades([call("UpdateUserPool", "unknown")], "POOL_CONFIG_CHANGED")).toBe("high");
    const min = limit("V-020a", "list_min");
    expect(
      grades(
        Array.from({ length: min }, () => call("ListUsers", "unknown")),
        "POOL_LISTED",
      ),
    ).toBe("high");

    const said = entry("V-020a").severity.high;
    for (const condition of [
      "password changes after creation",
      "high creation or listing volume",
      "pool deletion",
      "unknown or hostile network",
    ]) {
      expect(said).toContain(condition);
    }
  });

  it.each([
    ["delete_burst", "DELETE_BURST", undefined, "high", (n: number) => [deleteObjects(NOW, n)]],
    ["delete_burst_sensitive", "DELETE_BURST", undefined, "high", (n: number) => [deleteObjects(NOW, n, SENSITIVE_H)]],
    ["read_burst", "READ_BURST", undefined, "high", (n: number) => getObjects(180, n)],
    ["read_burst_critical", "READ_BURST", "high", "critical", (n: number) => getObjects(180, n)],
    [
      "sse_c_objects_critical",
      "SSE_C_WRITE",
      "high",
      "critical",
      (n: number) => Array.from({ length: n }, () => sseCWrite(minutesAgo(1))),
    ],
  ] as const)("V-027 %s grades one principal's object calls", (name, code, below, at, events) => {
    const boundary = limit("V-027", name);
    const grade = (n: number) =>
      run(
        "V-027",
        baseInput({
          events: events(n),
          evidence: [dataTrail()],
          policy: { sensitive_buckets_h: [SENSITIVE_H] },
          receipts: streamReceipts(),
          event_families: objectDataRead(),
        }),
      ).find((f) => f.facts.code === code)?.severity.floor;
    expect(grade(boundary - 1)).toBe(below);
    expect(grade(boundary)).toBe(at);
  });

  it("grades egress per interface at both byte thresholds", () => {
    const grade = (bytes: number) =>
      run(
        "V-027",
        baseInput({ evidence: [flowEgressRecord("batch", "unknown", { bytes })], receipts: streamReceipts() }),
      ).find((f) => f.facts.code === "EGRESS_VOLUME")?.severity.floor;
    const min = limit("V-027", "egress_bytes"),
      critical = limit("V-027", "egress_bytes_critical");
    expect(grade(min - 1)).toBeUndefined();
    expect(grade(min)).toBe("high");
    expect(grade(critical - 1)).toBe("high");
    expect(grade(critical)).toBe("critical");
    expect(entry("V-027").thresholds.egress_bytes?.says).toContain("network interface");
  });

  it("grades an administrator session only past the published duration", () => {
    const boundary = limit("V-028", "long_session_seconds");
    const grade = (seconds: number) =>
      run("V-028", v028Input(permissionSet("admin", { managed: [ADMIN_POLICY], seconds }))).find(
        (f) => f.facts.check === "long_admin_session",
      )?.severity.assigned;
    expect(grade(boundary)).toBeUndefined();
    expect(grade(boundary + 1)).toBe("medium");
  });
});

function recorded(id: string, name: string) {
  return loadRuleFixture(`fixtures/rules/${id}/pos/${name}.json`).input;
}
function finding(id: string, input: RuleCtxInput, check: string) {
  return run(id, input).find((f) => (f.facts.check === check || f.facts.code === check) && f.state !== "UNOBSERVED");
}

describe("thresholds in rule and check summaries", () => {
  it("V-002 grades delivery at the home Region's sixty-minute boundary", () => {
    const grade = (minutes: number) =>
      finding(
        "V-002",
        twoRegionInput({ evidence: [trailRecord("home", { delivered_minutes_ago: minutes })] }),
        "trail_delivery",
      )?.severity.floor;
    expect(grade(FRESH_MINUTES - 1)).toBeUndefined();
    expect(grade(FRESH_MINUTES)).toBe("high");
    expect(entry("V-002").checks.trail_delivery).toContain(`at least ${FRESH_MINUTES} minutes`);
  });

  it.each([
    ["V-003", "user-chain-admin-and-key", "USER_CHAIN", CHAIN_WINDOW_S, "critical"],
    ["V-008", "exposed-then-reverted", "exposed_then_reverted", REVERT_WINDOW_MS / 1000, "high"],
  ] as const)("%s includes events at the end of the stated interval", (id, name, code, window, grade) => {
    const input = recorded(id, name);
    const check = (gap: number) =>
      finding(
        id,
        { ...input, events: input.events.slice(0, 2).map((e, i) => ({ ...e, time: i === 0 ? secondsAgo(gap) : NOW })) },
        code,
      )?.severity.assigned;
    expect(check(window)).toBe(grade);
    expect(check(window + 1)).toBeUndefined();
  });

  it.each([
    ["V-005", "refusals-and-key-enumeration", "SIGN_REFUSED_BURST", 0, SIGN_REFUSALS + 1, "critical"],
    ["V-005", "refusals-and-key-enumeration", "KEY_ENUMERATION", SIGN_REFUSALS + 1, ENUM_KEYS + 1, "high"],
    ["V-017", "region-sweep-from-outside", "REGION_SWEEP", 0, SWEEP_REGIONS, "high"],
    ["V-018", "refused-reads-and-secret-sweep", "SECRET_READS_REFUSED", 0, REFUSED_PER_HOUR, "high"],
    ["V-018", "refused-reads-and-secret-sweep", "SECRET_SWEEP_NEW", 12, NEW_PAIRS_PER_HOUR, "critical"],
    ["V-018", "day-zero-secret-burst", "SECRET_BURST", 0, BURST_SECRETS, "high"],
    ["V-018", "listing-path-and-harvest", "INSTANCE_SECRET_HARVEST", 7, HARVEST_CALLS_PER_HOUR, "high"],
  ] as const)("%s %s reaches %s at its public count", (id, name, code, start, count, grade) => {
    const input = recorded(id, name);
    const at = (n: number) =>
      finding(id, { ...input, events: input.events.slice(start, start + n) }, code)?.severity.assigned;
    expect(at(count - 1)).toBeUndefined();
    expect(at(count)).toBe(grade);
    if (id === "V-017") {
      expect(entry(id).checks.REGION_SWEEP).toContain("five or more regions");
      expect(
        finding(
          id,
          { ...input, events: input.events.map((e) => ({ ...e, src: { ...e.src, ip_class: "org_egress" } })) },
          code,
        ),
      ).toBeUndefined();
    }
    if (code === "SECRET_BURST") {
      expect(entry(id).checks.SECRET_BURST).toContain("distinct secret reads");
      expect(
        finding(
          id,
          {
            ...input,
            events: input.events.filter((e) => e.principal.session_issuer_h === input.run.self_secret_reader_h),
          },
          code,
        ),
      ).toBeUndefined();
    }
  });

  it("V-006 keeps use in retained history and grades unknown use with fewer than seven observed days", () => {
    const input = recorded("V-006", "disabled-in-use-and-key-edits");
    const at = (days: number) =>
      finding(
        "V-006",
        {
          ...input,
          events: input.events.filter((e) => e.event_name === "ScheduleKeyDeletion"),
          aggregates: warmSigners(days),
        },
        "KEY_DISABLED_IN_USE",
      );
    expect(at(USE_DAYS - 1)?.severity.assigned).toBe("high");
    expect(at(USE_DAYS)).toBeUndefined();
    expect(entry("V-006").checks.KEY_DISABLED_IN_USE).toContain("retained history");
  });

  it("V-019 maps the native high and critical cutoffs", () => {
    const at = (severity: number) =>
      finding("V-019", baseInput({ evidence: [gdFinding("sample", { severity })] }), "GD_SEVERE")?.severity.floor;
    expect(at(6.9)).toBeUndefined();
    expect(at(7)).toBe("high");
    expect(at(8.9)).toBe("high");
    expect(at(9)).toBe("critical");
  });

  it("V-020 grades a user pool below eight password characters", () => {
    const at = (minLength: number) =>
      finding("V-020", v020Input([poolRecord("test", { minLength })]), "password_weak")?.severity.assigned;
    expect(at(MIN_PASSWORD - 1)).toBe("low");
    expect(at(MIN_PASSWORD)).toBeUndefined();
  });

  it("V-022 grades root activity throughout the event read", () => {
    const input = recorded("V-022", "root-activity-and-console-events");
    const root = input.events.find((e) => e.principal.type === "Root" && !e.invoked_by);
    if (!root) throw new Error("missing root event");
    const at = (hours: number) =>
      finding("V-022", { ...input, events: [{ ...root, time: secondsAgo(hours * 3600) }] }, "ROOT_ACTIVITY")?.severity
        .assigned;
    expect(at(24)).toBe("critical");
    expect(at(25)).toBe("critical");
    expect(entry("V-022").checks.ROOT_ACTIVITY).toContain("events read for the run");
  });

  it("V-035 grades two active keys when their creation dates are two weeks apart", () => {
    const at = (apart: number) =>
      finding(
        "V-035",
        v035Input([
          ownerUser("pipeline"),
          ownedKey("first", { user: "pipeline", createdDaysAgo: 30 + apart, usedDaysAgo: 2 }),
          ownedKey("second", { user: "pipeline", createdDaysAgo: 30, usedDaysAgo: 1 }),
        ]),
        "key_shared",
      )?.severity.floor;
    expect(at(SHARED_APART_DAYS - 1)).toBeUndefined();
    expect(at(SHARED_APART_DAYS)).toBe("high");
    expect(entry("V-035").checks.key_shared).toContain("weeks apart");
  });

  it("V-041 grades a user with no credentials after ninety days", () => {
    const at = (age: number) =>
      finding(
        "V-041",
        v041Input({
          evidence: [user("idle", { created: daysAgo(age) }), reportRow("idle", { created: daysAgo(age) })],
        }),
        "user_no_credentials_idle",
      )?.severity.floor;
    expect(at(USER_IDLE_DAYS - 1)).toBeUndefined();
    expect(at(USER_IDLE_DAYS)).toBe("low");
    expect(entry("V-041").what).toContain(`used for ${USER_IDLE_DAYS} days`);
  });

  it("V-043 reports separate composites at the fixed two-hour UTC boundary", () => {
    const input = stolenKeyEstate();
    const events = (input.events ?? []).flatMap((e) => [
      e,
      { ...e, tid: nextTid(), time: secondsAgo(BUCKET_MS / 1000 + 1) },
    ]);
    const composites = run("V-043", { ...input, events }).filter((f) => f.facts.check === "COMPOSITE");
    expect(composites.map((f) => [f.facts.value, f.severity.floor]).sort()).toEqual([
      ["s13", "high"],
      ["s14", "high"],
    ]);
    expect(entry("V-043").checks.COMPOSITE).toContain("within two hours");
  });

  it("V-046 grades an advisory group through its first day in the feed", () => {
    const rec = packageRecord();
    const grade = (age: number) =>
      finding(
        "V-046",
        vulnInput([rec], {
          items: [
            itemOf(rec, {
              first_in_feed: secondsAgo(age),
              facts: { exploited: "wild", strength: "kev", exposure: "internet" },
            }),
          ],
        }),
        "NEW_TODAY",
      )?.severity.assigned;
    expect(grade(DAY_MS / 1000)).toBe("high");
    expect(grade(DAY_MS / 1000 + 1)).toBeUndefined();
    expect(entry("V-046").checks.NEW_TODAY).toContain("in the last day");
  });

  it.each([
    ["eks-extended-and-engine-past-end", "EKS_SUPPORT"],
    ["eks-extended-and-engine-past-end", "ENGINE_SUPPORT"],
    ["runtime-os-ami-and-image", "RUNTIME_DEPRECATED"],
  ])("V-048 %s grades %s inside the ninety-day support window", (name, code) => {
    const input = recorded("V-048", name);
    const view = input.vulns;
    if (!view?.lifecycle) throw new Error("missing lifecycle observations");
    const facts = view.lifecycle.filter((f) => f.check === code);
    const at = (left: number) =>
      finding(
        "V-048",
        {
          ...input,
          vulns: {
            ...view,
            lifecycle: facts.map((f) => ({
              ...f,
              deprecated: false,
              in_extended: false,
              extended_ends: undefined,
              support_ends: daysAgo(-left).slice(0, 10),
            })),
          },
        },
        code,
      )?.severity.floor;
    expect(at(SUPPORT_WINDOW_DAYS + 1)).toBeUndefined();
    expect(at(SUPPORT_WINDOW_DAYS)).toBe("medium");
  });

  it("V-050 grades an observed scan only after seven days", () => {
    const at = (seconds: number) =>
      finding(
        "V-050",
        vulnInput([packageRecord()], {
          blind: [],
          cells: okCells().map((c) => (c.cell === "vuln.ssm" ? { ...c, oldest_scan: secondsAgo(seconds) } : c)),
        }),
        "INVENTORY_STALE",
      )?.severity.assigned;
    expect(at(SCAN_AGE * 86400)).toBeUndefined();
    expect(at(SCAN_AGE * 86400 + 1)).toBe("low");
  });

  it("V-051 grades an active key on day ninety", () => {
    const input = recorded("V-051", "keys-databases-and-recorders");
    const at = (days: number) =>
      finding(
        "V-051",
        {
          ...input,
          evidence: input.evidence
            .filter((r) => r.kind === "iam.access_key")
            .map((r) => ({ ...r, material: { ...r.material, CreateDate: daysAgo(days) } })),
        },
        "key_unrotated",
      )?.severity.floor;
    expect(at(ROTATE_DAYS - 1)).toBeUndefined();
    expect(at(ROTATE_DAYS)).toBe("medium");
    expect(entry("V-051").checks.key_unrotated).toContain(`within ${ROTATE_DAYS} days`);
  });
});

describe("severity and exemptions at the stated boundaries", () => {
  it("V-005 applies both volume floors and counts strong signers on the same key", () => {
    const input = recorded("V-005", "new-signer-split-and-spike");
    const at = (n: number) =>
      finding(
        "V-005",
        { ...input, events: Array.from({ length: n }, () => kms("Sign", FUNDS_KEY_H, { principal_h: SIGNER_H })) },
        "SIGN_VOLUME_SPIKE",
      );
    expect(at(VOLUME_FLOOR)).toBeUndefined();
    expect(at(VOLUME_FLOOR + 1)?.severity.assigned).toBe("critical");
    const split = (counts: number[]) =>
      finding(
        "V-005",
        {
          ...input,
          events: counts.flatMap((n, i) =>
            Array.from({ length: n }, () => kms("Sign", PLAIN_KEY_H, { principal_h: node(i) })),
          ),
        },
        "SIGN_SPLIT",
      );
    expect(split([SPLIT_MIN_EACH, SPLIT_MIN_EACH, SPLIT_MIN_EACH - 1])).toBeUndefined();
    expect(split([SPLIT_MIN_EACH, SPLIT_MIN_EACH, SPLIT_MIN_EACH * SPLIT_EVENNESS])?.severity.assigned).toBe("high");
    expect(split([SPLIT_MIN_EACH, SPLIT_MIN_EACH, SPLIT_MIN_EACH * SPLIT_EVENNESS + 1])).toBeUndefined();
    expect(entry("V-005").checks.SIGN_SPLIT).toContain("three or more principals");
    expect(entry("V-005").checks.SIGN_VOLUME_SPIKE).toContain("three standard deviations");
  });

  it("V-025 raises the third consecutive sweep overrun and floods of the protected event families", () => {
    const grade = (code: "SWEEP_OVERRUN" | "EVENT_READ_FLOODED", subject: string, streak: number) =>
      finding("V-025", baseInput({ self: { signals: [{ code, account: ACCOUNT, subject, facts: { streak } }] } }), code)
        ?.severity.assigned;
    expect(grade("SWEEP_OVERRUN", "sweep", HIGH_OVERRUN_STREAK - 1)).toBe("medium");
    expect(grade("SWEEP_OVERRUN", "sweep", HIGH_OVERRUN_STREAK)).toBe("high");
    expect(grade("EVENT_READ_FLOODED", "identity", 1)).toBe("medium");
    for (const name of ["tamper", "alert_cut", "ember_probe", "org_trail"])
      expect(grade("EVENT_READ_FLOODED", name, 1)).toBe("high");
    expect(entry("V-025").severity.medium).toContain("first two overruns");
  });

  it("V-032 grades a single command by its caller", () => {
    const input = recorded("V-032", "user-data-and-serial-console");
    const e = event({ name: "SendCommand", source: "ssm.amazonaws.com" });
    const at = (change: Partial<typeof e.principal>) =>
      finding("V-032", { ...input, events: [{ ...e, principal: { ...e.principal, ...change } }] }, "RUN_COMMAND")
        ?.severity.floor;
    expect(at({})).toBe("high");
    expect(at({ type: "Root" })).toBe("critical");
    expect(at({ in_org: false })).toBe("critical");
    expect(at({ slr: true })).toBeUndefined();
  });

  it("V-040 grades unrotated token secrets and nonexpiring token parameters after a year", () => {
    const at = (days: number) =>
      run(
        "V-040",
        v040Input([
          parameterRecord("deploy-token", { tokenNamed: true, changedDaysAgo: days }),
          secretRecord("api-token", { tokenNamed: true, changedDaysAgo: days }),
          secretRecord("replica", { tokenNamed: true, replica: true, changedDaysAgo: days }),
          secretRecord("managed", { tokenNamed: true, serviceManaged: true, changedDaysAgo: days }),
        ]),
      )
        .map((f) => [f.facts.check, f.severity.assigned])
        .sort();
    expect(at(STALE_DAYS - 1)).toEqual([]);
    expect(at(STALE_DAYS)).toEqual([
      ["secret_token_unrotated", "high"],
      ["token_no_expiry", "high"],
    ]);
    expect(entry("V-040").checks.secret_token_unrotated).toContain("rotated or have changed");
  });

  it("V-041 grades an active key idle for forty-five days", () => {
    const at = (days: number) =>
      finding(
        "V-041",
        v041Input({
          evidence: [
            user("idle"),
            accessKey("old", "idle", { status: "Active", created: daysAgo(100), lastUsed: daysAgo(days) }),
            reportRow("idle", { keys: [{ active: true, lastUsed: daysAgo(days) }] }),
          ],
        }),
        "user_access_key_idle",
      )?.severity.floor;
    expect(at(CREDENTIAL_IDLE_DAYS - 1)).toBeUndefined();
    expect(at(CREDENTIAL_IDLE_DAYS)).toBe("high");
  });

  it("V-100 grades one zone on a standalone database", () => {
    const at = (multiAz: boolean, cluster: boolean) =>
      finding("V-100", baseInput({ evidence: [database("db", { multiAz, cluster })] }), "DB_SINGLE_ZONE")?.severity
        .assigned;
    expect(at(false, false)).toBe("low");
    expect(at(true, false)).toBeUndefined();
    expect(at(false, true)).toBeUndefined();
  });
});

it("V-009 exempts an observed member from the external ID requirement", () => {
  const at = (account: string) =>
    finding(
      "V-009",
      baseInput({ evidence: [...orgRecords(), roleRecord("work", [{ aws: [accountRoot(account)] }])] }),
      "third_party_no_external_id",
    )?.severity.floor;
  expect(at(OTHER_ACCOUNT)).toBeUndefined();
  expect(at(EXTERNAL_ACCOUNT)).toBe("critical");
  expect(entry("V-009").checks.third_party_no_external_id).toContain("known to belong to your organization");
});

it("V-037 leaves successful service-linked role calls out of both write checks", () => {
  const input = recorded("V-037", "origin-written-and-distribution-changed");
  for (const code of ["origin_write", "frontend_change"]) {
    expect(finding("V-037", input, code)).toBeDefined();
    expect(
      finding(
        "V-037",
        { ...input, events: input.events.map((e) => ({ ...e, principal: { ...e.principal, slr: true } })) },
        code,
      ),
    ).toBeUndefined();
    expect(entry("V-037").checks[code]).toContain("service-linked roles");
  }
});

it("V-052 grades one marked event low", () => {
  const input = recorded("V-052", "marked");
  expect(run("V-052", { ...input, events: input.events.slice(0, 1) }).map((f) => f.severity.assigned)).toEqual(["low"]);
});

it("V-022 grades an unknown login profile target outside the same caller's creation window", () => {
  const grade = (seconds: number) =>
    finding(
      "V-022",
      baseInput({
        events: [
          targetedEvent({ name: "CreateUser", actor_h: KEY_H, time: secondsAgo(seconds) }),
          targetedEvent({ name: "CreateLoginProfile", actor_h: KEY_H, time: NOW }),
        ],
      }),
      "LOGIN_PROFILE_EXISTING_USER",
    )?.severity.floor;
  expect(grade(NEW_USER_CHAIN_MS / 1000)).toBeUndefined();
  expect(grade(NEW_USER_CHAIN_MS / 1000 + 1)).toBe("high");
  expect(entry("V-022").checks.LOGIN_PROFILE_EXISTING_USER).toContain(`within ${NEW_USER_CHAIN_MS / 60_000} minutes`);
});

it("V-021 lowers load balancers inside declared egress to medium while keeping security groups high", () => {
  const policy = { policy: { network: { org_egress_cidrs: [`${NAT_IP}/32`] } } };
  const lb = finding(
    "V-021",
    baseInput({ evidence: [natRecord([NAT_IP]), lbRecord("declared", [`${NAT_IP}/32`])], policy }),
    "OWN_EGRESS_TRUSTED",
  );
  const sg = finding(
    "V-021",
    baseInput({ evidence: [natRecord([NAT_IP]), groupRecord("declared", [`${NAT_IP}/32`])], policy }),
    "OWN_EGRESS_TRUSTED",
  );
  expect(lb?.severity.assigned).toBe("medium");
  expect(sg?.severity.assigned).toBe("high");
  expect(entry("V-021").severity.medium).toContain("load balancer or ingress");
});

it("V-022 grades refused IAM user console sign-ins without MFA by count (1 low, 2-4 medium, 5+ high)", () => {
  const refusedGrade = (count: number) =>
    finding(
      "V-022",
      baseInput({
        events: Array.from({ length: count }, (_, i) =>
          consoleLogin({ principal_h: ALICE_ARN_H, mfa: false, result: "Failure", time: secondsAgo(60 + i) }),
        ),
      }),
      "CONSOLE_LOGIN_NO_MFA",
    )?.severity.assigned;
  const successGrade = finding(
    "V-022",
    baseInput({ events: [consoleLogin({ principal_h: ALICE_ARN_H, mfa: false, result: "Success" })] }),
    "CONSOLE_LOGIN_NO_MFA",
  )?.severity.assigned;
  expect(refusedGrade(1)).toBe("low");
  expect(refusedGrade(REFUSED_SIGN_IN_REPEATED)).toBe("medium");
  expect(refusedGrade(REFUSED_SIGN_IN_MANY - 1)).toBe("medium");
  expect(refusedGrade(REFUSED_SIGN_IN_MANY)).toBe("high");
  expect(successGrade).toBe("high");
  expect(entry("V-022").severity.low).toContain("one refused");
  expect(entry("V-022").severity.medium).toContain("two to four refused");
  expect(entry("V-022").severity.high).toContain("five or more refused");
});
