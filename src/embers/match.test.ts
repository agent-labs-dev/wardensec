import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import type { EvidenceRecord } from "../model/evidence.js";
import {
  buildMatchSet,
  EMBER_FIELDS,
  type EmberHit,
  type EmberMatchSet,
  emberStates,
  emberWatch,
  matchEvent,
} from "./match.js";
import { emberHash, reconcileEmbers, type SecretEmber } from "./registry.js";

// "Watching without naming": every event is matched locally, by salted hash, on the caller key, resources[].ARN and the
// typed target fields; the answer carries no identifier.

const SALT = "a1".repeat(32);
const ACCOUNT = "123456789012";
const REGION = "eu-west-1";

const KEY = "AKIAEMBERKEY00000001";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/ops/backup-restore`;
const PARAM = `arn:aws:ssm:${REGION}:${ACCOUNT}:parameter/prod/db/password`;
const SECRET = `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:prod/payments/api-Ab12Cd`;
const KMS = `arn:aws:kms:${REGION}:${ACCOUNT}:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`;

const SECRET_SET: readonly SecretEmber[] = [
  { kind: "access_key", id: KEY },
  { kind: "role", id: ROLE },
  { kind: "parameter", id: PARAM },
  { kind: "secret", id: SECRET },
  { kind: "kms_key", id: KMS },
];
const IDS = SECRET_SET.map((e) => e.id);

function signed(set: readonly SecretEmber[]) {
  return {
    salt: SALT,
    embers: set.map((e) => ({ kind: e.kind, h: emberHash(SALT, e.kind, e.id), type_label: "x" })),
    count: set.length,
  };
}

const watch = (set: readonly SecretEmber[]) => signed(set).embers.map((e) => ({ kind: e.kind, h: e.h }));
const SET = buildMatchSet(SALT, watch(SECRET_SET), SECRET_SET);
const h = (e: SecretEmber): string => emberHash(SALT, e.kind, e.id);

function ev(source: string, name: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    eventID: "00000000-0000-4000-8000-000000000001",
    eventTime: "2026-09-08T05:00:00Z",
    eventSource: source,
    eventName: name,
    awsRegion: REGION,
    recipientAccountId: ACCOUNT,
    userIdentity: { type: "IAMUser", accessKeyId: "AKIAREALKEY000000001" },
    ...extra,
  };
}

const kinds = (hits: readonly EmberHit[]) => hits.map((x) => `${x.kind}/${x.field}/${x.via}`).sort();

describe("matchEvent", () => {
  it("recognizes a role session with an omitted path, scoped to the issuer account", () => {
    const call = (arn: string) =>
      kinds(
        matchEvent(
          SET,
          ev("sts.amazonaws.com", "GetCallerIdentity", {
            userIdentity: { type: "AssumedRole", sessionContext: { sessionIssuer: { arn } } },
          }),
        ),
      );
    expect(call(ROLE)).toEqual(["role/role_arn/caller"]);
    expect(call(ROLE.replace("ops/", ""))).toEqual(["role/role_arn/caller"]);
    expect(call(ROLE.replace(ACCOUNT, OTHER_ACCOUNT))).toEqual([]);
    expect(call(ROLE.replace("role/", "user/"))).toEqual([]);
    const sts = ev("sts.amazonaws.com", "GetCallerIdentity", {
      userIdentity: { type: "AssumedRole", arn: `arn:aws:sts::${ACCOUNT}:assumed-role/backup-restore/example` },
    });
    expect(kinds(matchEvent(SET, sts))).toEqual(["role/role_arn/caller"]);
  });

  it("checks late resources and typed targets within the candidate limit", () => {
    const resources = Array.from({ length: 240 }, (_, i) => ({
      ARN: `arn:aws:ssm:${REGION}:${ACCOUNT}:parameter/other-${i}`,
    }));
    const read = (resources: { ARN: string }[]) =>
      kinds(
        matchEvent(
          SET,
          ev("ssm.amazonaws.com", "GetParameter", {
            resources,
            requestParameters: { name: "/prod/db/password" },
          }),
        ),
      );
    expect(read([...resources, { ARN: SECRET }])).toEqual([
      "parameter/parameter_name/target",
      "secret/resource_arn/target",
    ]);
    expect(read(Array.from({ length: 256 }, () => ({ ARN: "arn:aws:s3:::unrelated" })))).toEqual([
      "parameter/parameter_name/target",
    ]);
  });

  it("a request signed with an ember key is a caller hit, success or denied; another key is nothing", () => {
    for (const errorCode of [undefined, "AccessDenied"]) {
      const hits = matchEvent(
        SET,
        ev("sts.amazonaws.com", "GetCallerIdentity", {
          userIdentity: { type: "IAMUser", accessKeyId: KEY },
          ...(errorCode ? { errorCode } : {}),
        }),
      );
      expect(hits).toEqual([
        { kind: "access_key", h: h(SECRET_SET[0] as SecretEmber), field: "caller_key", via: "caller" },
      ]);
    }
    expect(matchEvent(SET, ev("sts.amazonaws.com", "GetCallerIdentity"))).toEqual([]);
  });

  it("AssumeRole of an ember role matches on roleArn", () => {
    const hits = matchEvent(SET, ev("sts.amazonaws.com", "AssumeRole", { requestParameters: { roleArn: ROLE } }));
    expect(kinds(hits)).toEqual(["role/role_arn/target"]);
    expect(hits[0]?.h).toBe(h(SECRET_SET[1] as SecretEmber));
  });

  it("a parameter read by name, by name with a selector, without the leading slash form, and by ARN", () => {
    for (const name of ["/prod/db/password", "/prod/db/password:3", "/prod/db/password:live", PARAM, `${PARAM}:2`]) {
      const hits = matchEvent(SET, ev("ssm.amazonaws.com", "GetParameter", { requestParameters: { name } }));
      expect(kinds(hits), name).toEqual(["parameter/parameter_name/target"]);
    }
    const names = matchEvent(
      SET,
      ev("ssm.amazonaws.com", "GetParameters", { requestParameters: { names: ["/other", "/prod/db/password"] } }),
    );
    expect(kinds(names)).toEqual(["parameter/parameter_names/target"]);
  });

  it("the same parameter name in another region or account is not the ember", () => {
    const params = { requestParameters: { name: "/prod/db/password" } };
    expect(matchEvent(SET, ev("ssm.amazonaws.com", "GetParameter", { ...params, awsRegion: "us-east-1" }))).toEqual([]);
    expect(
      matchEvent(SET, ev("ssm.amazonaws.com", "GetParameter", { ...params, recipientAccountId: "210987654321" })),
    ).toEqual([]);
  });

  it("GetParametersByPath matches the direct parent, and an ancestor or the root only when recursive", () => {
    const byPath = (path: string, recursive?: boolean) =>
      kinds(
        matchEvent(
          SET,
          ev("ssm.amazonaws.com", "GetParametersByPath", {
            requestParameters: { path, ...(recursive === undefined ? {} : { recursive }) },
          }),
        ),
      );
    expect(byPath("/prod/db")).toEqual(["parameter/parameter_path/target"]);
    expect(byPath("/prod/db/")).toEqual(["parameter/parameter_path/target"]);
    expect(byPath("/prod")).toEqual([]);
    expect(byPath("/prod", true)).toEqual(["parameter/parameter_path/target"]);
    expect(byPath("/", true)).toEqual(["parameter/parameter_path/target"]);
    expect(byPath("/prod/dbx", true)).toEqual([]);
  });

  it("a secret read by full ARN, partial ARN or name, singly or in a batch", () => {
    const partial = SECRET.replace(/-Ab12Cd$/, "");
    for (const secretId of [SECRET, partial, "prod/payments/api"]) {
      const hits = matchEvent(
        SET,
        ev("secretsmanager.amazonaws.com", "GetSecretValue", { requestParameters: { secretId } }),
      );
      expect(kinds(hits), secretId).toEqual(["secret/secret_id/target"]);
      expect(hits[0]?.h).toBe(h(SECRET_SET[3] as SecretEmber));
    }
    const batch = matchEvent(
      SET,
      ev("secretsmanager.amazonaws.com", "BatchGetSecretValue", {
        requestParameters: { secretIdList: ["prod/other", "prod/payments/api"] },
      }),
    );
    expect(kinds(batch)).toEqual(["secret/secret_id_list/target"]);
    // A name sharing the ember's prefix is another secret.
    expect(
      matchEvent(
        SET,
        ev("secretsmanager.amazonaws.com", "GetSecretValue", { requestParameters: { secretId: "prod/payments" } }),
      ),
    ).toEqual([]);
  });

  it("calls made on an ember are target hits: key, role by name, parameter, secret, KMS key", () => {
    const cases: [string, string, Record<string, unknown>, string][] = [
      [
        "iam.amazonaws.com",
        "UpdateAccessKey",
        { accessKeyId: KEY, status: "Inactive" },
        "access_key/access_key_id/target",
      ],
      ["iam.amazonaws.com", "DeleteRole", { roleName: "backup-restore" }, "role/role_name/target"],
      ["iam.amazonaws.com", "UpdateAssumeRolePolicy", { roleName: "backup-restore" }, "role/role_name/target"],
      ["ssm.amazonaws.com", "DeleteParameter", { name: "/prod/db/password" }, "parameter/parameter_name/target"],
      ["secretsmanager.amazonaws.com", "DeleteSecret", { secretId: "prod/payments/api" }, "secret/secret_id/target"],
      ["kms.amazonaws.com", "Decrypt", { keyId: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" }, "kms_key/kms_key_id/target"],
      ["kms.amazonaws.com", "ScheduleKeyDeletion", { keyId: KMS }, "kms_key/kms_key_id/target"],
    ];
    for (const [source, name, requestParameters, want] of cases) {
      expect(kinds(matchEvent(SET, ev(source, name, { requestParameters }))), name).toEqual([want]);
    }
    // A role name in another account is another role.
    expect(
      matchEvent(
        SET,
        ev("iam.amazonaws.com", "DeleteRole", {
          requestParameters: { roleName: "backup-restore" },
          recipientAccountId: "210987654321",
        }),
      ),
    ).toEqual([]);
  });

  it("resources[].ARN matches every ARN-form kind", () => {
    const hits = matchEvent(
      SET,
      ev("kms.amazonaws.com", "GenerateDataKey", { resources: [{ ARN: KMS, type: "AWS::KMS::Key" }, { ARN: ROLE }] }),
    );
    expect(kinds(hits)).toEqual(["kms_key/resource_arn/target", "role/resource_arn/target"]);
  });

  it("answers hashes, kinds and closed field names only: no identifier leaves", () => {
    const all = [
      matchEvent(
        SET,
        ev("sts.amazonaws.com", "AssumeRole", {
          userIdentity: { accessKeyId: KEY },
          requestParameters: { roleArn: ROLE },
        }),
      ),
      matchEvent(
        SET,
        ev("secretsmanager.amazonaws.com", "GetSecretValue", { requestParameters: { secretId: SECRET } }),
      ),
    ].flat();
    expect(all.length).toBe(3);
    const text = JSON.stringify(all);
    for (const id of IDS) expect(text).not.toContain(id);
    for (const hit of all) {
      expect(Object.keys(hit).sort()).toEqual(["field", "h", "kind", "via"]);
      expect(EMBER_FIELDS).toContain(hit.field);
      expect(hit.h).toMatch(/^[0-9a-f]{64}$/);
    }
    // The match set itself holds no identifier either.
    const held = JSON.stringify({ c: [...SET.canonical], a: [...SET.aliases.entries()] });
    for (const id of IDS) expect(held).not.toContain(id);
    for (const part of ["backup-restore", "prod/payments/api", "/prod/db"]) expect(held).not.toContain(part);
  });

  it("without the Secret the canonical forms still match; the short forms do not", () => {
    const bare = buildMatchSet(SALT, watch(SECRET_SET), null);
    expect(
      kinds(matchEvent(bare, ev("sts.amazonaws.com", "AssumeRole", { requestParameters: { roleArn: ROLE } }))),
    ).toEqual(["role/role_arn/target"]);
    expect(
      matchEvent(
        bare,
        ev("secretsmanager.amazonaws.com", "GetSecretValue", { requestParameters: { secretId: "prod/payments/api" } }),
      ),
    ).toEqual([]);
  });

  it("watches the union on a set mismatch: an extra in the Secret matches; a Secret entry not watched adds nothing", () => {
    const extra: SecretEmber = { kind: "role", id: `arn:aws:iam::${ACCOUNT}:role/extra-one` };
    const r = reconcileEmbers(signed(SECRET_SET.slice(0, 2)), [...SECRET_SET.slice(0, 2), extra]);
    expect(r.mismatch).not.toBeNull();
    const set = buildMatchSet(SALT, r.watch, [...SECRET_SET.slice(0, 2), extra, SECRET_SET[3] as SecretEmber]);
    expect(
      kinds(matchEvent(set, ev("iam.amazonaws.com", "DeleteRole", { requestParameters: { roleName: "extra-one" } }))),
    ).toEqual(["role/role_name/target"]);
    // The secret is in the Secret's text handed in but not watched: no alias is derived for it.
    expect(
      matchEvent(
        set,
        ev("secretsmanager.amazonaws.com", "GetSecretValue", { requestParameters: { secretId: "prod/payments/api" } }),
      ),
    ).toEqual([]);
  });

  it("an empty set matches nothing; reports each ember, field and direction once", () => {
    expect(
      matchEvent(
        buildMatchSet(SALT, [], null),
        ev("sts.amazonaws.com", "AssumeRole", { requestParameters: { roleArn: ROLE } }),
      ),
    ).toEqual([]);
    const twice = matchEvent(
      SET,
      ev("ssm.amazonaws.com", "GetParameters", {
        requestParameters: { names: ["/prod/db/password", "prod/db/password", PARAM] },
      }),
    );
    expect(twice).toHaveLength(1);
  });

  it("never throws on hostile input, and bounds the values one event can make it hash", () => {
    const hostile: unknown[] = [
      null,
      42,
      "text",
      [],
      { requestParameters: null },
      ev("ssm.amazonaws.com", "GetParameters", { requestParameters: { names: [1, null, {}, "x".repeat(10_000)] } }),
      ev("secretsmanager.amazonaws.com", "GetSecretValue", {
        requestParameters: { secretId: { toString: () => SECRET } },
      }),
      ev("sts.amazonaws.com", "AssumeRole", { requestParameters: JSON.parse('{"__proto__": {"roleArn": "x"}}') }),
      ev("sts.amazonaws.com", "AssumeRole", { awsRegion: "../../etc", recipientAccountId: 7, resources: "nope" }),
    ];
    for (const e of hostile) expect(matchEvent(SET, e)).toEqual([]);
    // The ember beyond the per-event bound is not reached: the cost of one event is fixed.
    const flood = Array.from({ length: 5_000 }, (_, i) => `/noise/${i}`);
    const late = matchEvent(
      SET,
      ev("ssm.amazonaws.com", "GetParameters", { requestParameters: { names: [...flood, "/prod/db/password"] } }),
    );
    expect(late).toEqual([]);
  });
});

// (W08): the run's watch, built once per run from the signed set and the Secret's text. The run never parses the Secret
// itself: it hands the text over and gets back hashes, counts and a mismatch, never an identifier.
describe("emberWatch", () => {
  const text = (set: readonly SecretEmber[]): string => JSON.stringify({ v: 1, embers: set });
  const reg = { ...signed(SECRET_SET), embers: signed(SECRET_SET).embers.map((e) => ({ ...e })) };

  it("watches the signed set and matches a touch of a decoy key, with no mismatch when the Secret agrees", () => {
    const w = emberWatch(reg, text(SECRET_SET));
    expect(w.registered).toBe(true);
    expect(w.mismatch).toBeNull();
    expect(w.keys).toBe(true);
    const hits = matchEvent(
      w.set as EmberMatchSet,
      ev("s3.amazonaws.com", "ListBuckets", { userIdentity: { accessKeyId: KEY } }),
    );
    expect(hits).toContainEqual({
      kind: "access_key",
      h: h({ kind: "access_key", id: KEY }),
      field: "caller_key",
      via: "caller",
    });
  });

  it("reports EMBER_SET_MISMATCH by counts when the Secret is missing one ember, and still watches it from the signed set", () => {
    const w = emberWatch(reg, text(SECRET_SET.slice(1)));
    expect(w.mismatch).toEqual({ extra: 0, missing: 1 });
    expect(w.set?.canonical.has(`access_key:${h({ kind: "access_key", id: KEY })}`)).toBe(true);
  });

  it("counts an injected extra, and a Secret it cannot read as a mismatch too", () => {
    const extra: SecretEmber = { kind: "access_key", id: "AKIAEMBERKEY00000009" };
    expect(emberWatch(reg, text([...SECRET_SET, extra])).mismatch).toEqual({ extra: 1, missing: 0 });
    expect(emberWatch(reg, null).mismatch).toEqual({ extra: 0, missing: SECRET_SET.length });
    expect(emberWatch(reg, "{not json").mismatch).toEqual({ extra: 0, missing: SECRET_SET.length });
  });

  it("watches nothing when nothing is registered, whatever the Secret holds", () => {
    // the watch also carries the keyed state join, empty here.
    expect(emberWatch(null, text(SECRET_SET))).toEqual({
      registered: false,
      set: null,
      keys: false,
      mismatch: null,
      keyed: new Map(),
    });
  });

  it("returns no identifier", () => {
    const w = emberWatch(reg, text(SECRET_SET.slice(1)));
    const flat = JSON.stringify({ ...w, set: w.set === null ? null : [...w.set.canonical, ...w.set.aliases.keys()] });
    for (const id of IDS) expect(flat).not.toContain(id);
  });
});

// (wiring audit 2, A13): the watched access-key and role embers' wholesale state, joined by the install's keyed hash of
// their identifier against the run's evidence. Complete only when every watched key and role was found.
describe("the embers' wholesale state", () => {
  const keyedOf = (v: string) => createHash("sha256").update(`k\0${v}`).digest("hex").slice(0, 32);
  const w = emberWatch(signed(SECRET_SET), JSON.stringify({ v: 1, embers: SECRET_SET }), keyedOf);
  const rec = (kind: string, eid: string, material: Record<string, unknown>, volatile: Record<string, unknown> = {}) =>
    ({ eid, kind, source: { account: ACCOUNT }, material, volatile }) as unknown as EvidenceRecord;
  const key = (date: string | undefined, status = "Active") =>
    rec(
      "iam.access_key",
      "e/key0000001",
      { AccessKeyId_h: keyedOf(KEY), Status: status, AccessKeyLastUsedRead: true },
      date === undefined ? {} : { AccessKeyLastUsed: { LastUsedDate: date } },
    );
  const role = (date: string) =>
    rec(
      "iam.role",
      "e/role0000001",
      { Arn_h: keyedOf(ROLE), RoleLastUsedRead: true },
      { RoleLastUsed: { LastUsedDate: date } },
    );
  const changed = (eid: string, path: string) =>
    new Map([
      [eid, { eid, kind: "CHANGED", changed_paths: [{ path, from_hash: "0".repeat(64), to_hash: "1".repeat(64) }] }],
    ]) as never;

  it("keys only the watched access keys and roles, by the keyed form the evidence carries, never the identifier", () => {
    expect([...w.keyed.values()].map((e) => e.kind).sort()).toEqual(["access_key", "role"]);
    expect(w.keyed.get(keyedOf(KEY))).toEqual({ kind: "access_key", h: h(SECRET_SET[0] as SecretEmber) });
    expect(JSON.stringify([...w.keyed])).not.toContain(KEY);
    expect(emberWatch(signed(SECRET_SET), JSON.stringify({ v: 1, embers: SECRET_SET })).keyed.size).toBe(0);
  });

  it("says a key's last use moved against the previous run's record, and unknown without one", () => {
    const now = key("2026-10-22T05:00:00Z");
    const first = emberStates(w, [now, role("2026-10-01T00:00:00Z")], new Map(), new Map());
    expect(first.gaps).toEqual([]);
    expect(first.state.find((s) => s.kind === "access_key")).toMatchObject({
      found: true,
      inactive: false,
      last_used_moved: "unknown",
    });
    const before = new Map([[now.eid, key("2026-10-21T05:00:00Z")]]);
    expect(emberStates(w, [now], before, new Map()).state[0]?.last_used_moved).toBe(true);
    expect(emberStates(w, [now], new Map([[now.eid, now]]), new Map()).state[0]?.last_used_moved).toBe(false);
  });

  it("says a key made inactive, and a role whose trust changed or that something was attached to", () => {
    const off = emberStates(w, [key(undefined, "Inactive")], new Map(), new Map());
    expect(off.state[0]?.inactive).toBe(true);
    const r = role("2026-10-01T00:00:00Z");
    const trust = emberStates(w, [r], new Map(), changed(r.eid, "material.AssumeRolePolicyDocument.Statement[0]"));
    expect(trust.state[0]).toMatchObject({ kind: "role", trust_changed: true, attached: false });
    const attach = emberStates(w, [r], new Map(), changed(r.eid, "material.AttachedManagedPolicies[0].PolicyArn_h"));
    expect(attach.state[0]).toMatchObject({ trust_changed: false, attached: true });
  });

  // Completeness is judged per ember, not for the whole set. An ember the run did not find
  // is a gap for that ember alone unless its account was read whole; then it is missing, citing the account's
  // credential report. Replaces "is incomplete when a watched key or role was not found".
  const report = rec("iam.credential_report", "e/report000001", {});
  const iamOk = { complete: new Set([ACCOUNT]), read: new Set([ACCOUNT]) };
  const iamPartial = { complete: new Set<string>(), read: new Set([ACCOUNT]) };
  const hRole = h(SECRET_SET[1] as SecretEmber);
  const hKey = h(SECRET_SET[0] as SecretEmber);

  it("keeps a gap for the unfound ember alone when its account was not read whole, and judges the rest", () => {
    const out = emberStates(w, [key("2026-10-22T05:00:00Z"), report], new Map(), new Map(), iamPartial);
    expect(out.state.map((s) => [s.kind, s.found])).toEqual([["access_key", true]]);
    expect(out.gaps).toEqual([{ kind: "role", h: hRole, account: ACCOUNT }]);
    expect(
      emberStates(w, [], new Map(), new Map())
        .gaps.map((g) => g.kind)
        .sort(),
    ).toEqual(["access_key", "role"]);
    const none = emberWatch(null, null, keyedOf);
    expect(emberStates(none, [], new Map(), new Map())).toEqual({ state: [], gaps: [] });
  });

  it("says a role missing when its own account was read whole, citing that account's credential report", () => {
    const out = emberStates(w, [key("2026-10-22T05:00:00Z"), report], new Map(), new Map(), iamOk);
    expect(out.gaps).toEqual([]);
    expect(out.state.find((s) => s.kind === "role")).toEqual({
      kind: "role",
      h: hRole,
      account: ACCOUNT,
      eid: report.eid,
      found: false,
    });
  });

  it("says a key missing in the account the previous run held it in, and only when that account was read whole", () => {
    const before = new Map([[key(undefined).eid, key(undefined)]]);
    const out = emberStates(w, [role("2026-10-01T00:00:00Z"), report], before, new Map(), iamOk);
    expect(out.state.find((s) => s.kind === "access_key")).toMatchObject({ h: hKey, found: false, eid: report.eid });
    const held = emberStates(w, [role("2026-10-01T00:00:00Z"), report], before, new Map(), iamPartial);
    expect(held.gaps).toEqual([{ kind: "access_key", h: hKey, account: ACCOUNT }]);
    // No credential report to cite: a gap, never a judgement without its record.
    expect(emberStates(w, [role("2026-10-01T00:00:00Z")], before, new Map(), iamOk).gaps).toHaveLength(1);
  });
});
