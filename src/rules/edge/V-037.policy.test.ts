import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import { type EvidenceRecord, Exposure, type Finding, type JsonValue, sevRank } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence, normalisePolicyDocument } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { copyFor } from "../../render/templates.js";
import { ACCOUNT, NOW, OTHER_ACCOUNT, RUN_ID } from "../__fixtures__/estate.js";
import { EXTERNAL_ACCOUNT, EXTERNAL_ACCOUNT2 } from "../__fixtures__/V-009.js";
import {
  bucketRecord,
  cdnStatement,
  h,
  roleArn,
  rootArn,
  SOURCE_ARN,
  sessionArn,
  userArn,
  v037Input,
  writeStatement,
} from "../__fixtures__/V-037.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V037, WRITE_ACTIONS } from "./V-037.js";

// Every policy here is written as AWS returns it and reaches the rule as the normaliser stores it: resources only as
// keyed entries and their stored shape, never as clear text.
type Statement = Record<string, JsonValue>;

function every(input: RuleCtxInput): Finding[] {
  const ctx = buildRuleCtx(RuleCtxInput.parse(input));
  const result = runEngine([V037], ctx, "detect");
  expect(result.errors).toEqual([]);
  expect(result.rejected).toEqual([]);
  return calibrateAll(result.findings, new Map(), ctx.run.packs).findings;
}
const run = (input: RuleCtxInput) => every(input).filter((f) => f.facts.check === "origin_writable");

const origins = (statements: Statement[]) =>
  run(v037Input([bucketRecord("site", { statements: [cdnStatement(), ...statements] })]));

describe("a policy open to everyone behind RestrictPublicBuckets", () => {
  const open: Statement = {
    Effect: "Allow",
    Principal: "*",
    Action: ["s3:PutObject"],
    Resource: ["arn:aws:s3:::site/*"],
  };
  const bucket = bucketRecord("site", { statements: [cdnStatement(), open] });
  const block = (on: boolean) => ({ PublicAccessBlockConfiguration: { RestrictPublicBuckets: on } });
  const accountBlock = (on: boolean, of = ACCOUNT): EvidenceRecord => ({
    ...bucket,
    eid: `${bucket.eid.slice(0, -4)}aaaa` as EvidenceRecord["eid"],
    kind: "s3.account_pab",
    source: { ...bucket.source, account: of },
    material: block(on),
  });

  it("files nothing when the bucket or its account sets it", () => {
    expect(run(v037Input([{ ...bucket, material: { ...bucket.material, ...block(true) } }]))).toEqual([]);
    expect(run(v037Input([bucket, accountBlock(true)]))).toEqual([]);
  });

  it("files the write when neither does, and an outside account's in any case", () => {
    expect(run(v037Input([bucket]))).toMatchObject([{ severity: { floor: "critical" } }]);
    expect(run(v037Input([bucket, accountBlock(false)]))).toHaveLength(1);
    const named = bucketRecord("site", { statements: [cdnStatement(), writeStatement({ account: OTHER_ACCOUNT })] });
    expect(run(v037Input([named, accountBlock(true)]))).toHaveLength(1);
  });

  describe("a public read beside a write for a named outside account", () => {
    const read = (over = {}): Statement => ({ ...open, Action: ["s3:GetObject"], ...over });
    const scoped = cdnStatement([SOURCE_ARN]);
    const outside = writeStatement({ account: OTHER_ACCOUNT });
    const shared = (statements: Statement[], isPublic?: boolean): EvidenceRecord => {
      const r = bucketRecord("site", { statements: [scoped, ...statements], isPublic: isPublic === true });
      const { PolicyStatus: _status, ...unread } = r.material;
      return isPublic === undefined ? { ...r, material: unread } : r;
    };
    const facts = (r: EvidenceRecord, ...rest: EvidenceRecord[]) => every(v037Input([r, ...rest])).map((f) => f.facts);
    const written = expect.objectContaining({ check: "origin_writable", outside_account: true });

    it("files neither, for the setting stops the whole public policy", () => {
      const own = (r: EvidenceRecord) => ({ ...r, material: { ...r.material, ...block(true) } });
      const policy = shared([read(), outside], true);
      expect(facts(policy, accountBlock(true))).toEqual([]);
      expect(facts(own(policy))).toEqual([]);
      // The statements prove it where the policy's status was not read, and AWS's word does where they do not.
      expect(facts(shared([read(), outside]), accountBlock(true))).toEqual([]);
      const referer = read({ Condition: { StringLike: { "aws:Referer": "https://example.test/*" } } });
      expect(facts(shared([referer, outside], true), accountBlock(true))).toEqual([]);
    });

    it("files both without the setting, and the write where the policy is not public", () => {
      expect(facts(shared([read(), outside], true))).toEqual(
        expect.arrayContaining([expect.objectContaining({ check: "origin_public" }), written]),
      );
      expect(facts(shared([read(), outside], true), accountBlock(true, OTHER_ACCOUNT))).toContainEqual(written);
      for (const status of [false, undefined])
        expect(facts(shared([outside], status), accountBlock(true))).toEqual([written]);
      // A Deny can make AWS call the policy private, and then the setting stops nothing.
      const refused = { ...read(), Effect: "Deny" };
      expect(facts(shared([read(), refused, outside], false), accountBlock(true))).toEqual([written]);
    });

    // Behind a full block the status is not read, so the statements alone say whether the policy is public.
    const unread = (...statements: Statement[]) => facts(shared([...statements, outside]), accountBlock(true));
    const refuse = (over: Statement): Statement => ({ ...read(), Effect: "Deny", ...over });
    const all = [site, `${site}/*`];

    it.each<[string, Statement]>([
      ["the same read", {}],
      ["every read", { Action: ["s3:Get*"], Resource: all }],
      ["all but an excepted role", { Principal: undefined as never, NotPrincipal: { AWS: roleArn(ACCOUNT) } }],
      ["callers under a condition", { Condition: { StringNotEquals: { "aws:PrincipalOrgID": "o-example" } } }],
      ["part of it", { Resource: [`${site}/private/*`] }],
    ])("files the write where a Deny of %s may leave nothing public", (_name, over) => {
      const { Principal, ...rest } = refuse(over);
      expect(unread(read(), Principal === undefined ? rest : { ...rest, Principal })).toEqual([written]);
    });

    it("files the write where several Denies together take the public read back", () => {
      const both = read({ Action: ["s3:GetObject", "s3:GetObjectVersion"] });
      const denies = ["s3:GetObject", "s3:GetObjectVersion"].map((action) => refuse({ Action: [action] }));
      expect(unread(both, ...denies)).toEqual([written]);
      expect(unread(both, denies[0] as Statement)).toEqual([]);
    });

    it("takes a policy for public whatever action it opens, and whatever other action a Deny names", () => {
      for (const [action, on] of [
        ["s3:GetObjectVersionAcl", `${site}/*`],
        ["s3:RestoreObject", `${site}/*`],
        ["s3:GetBucketCORS", site],
        ["s3:NewerThanTheList", site],
      ] as const) {
        const opened = read({ Action: [action], Resource: [on] });
        expect(unread(opened), action).toEqual([]);
        expect(unread(opened, refuse({})), action).toEqual([]);
        expect(unread(opened, refuse({ Action: ["s3:PutObjectAcl", "s3:GetObject"] })), action).toEqual([]);
        expect(unread(opened, { ...opened, Effect: "Deny" }), action).toEqual([written]);
      }
    });

    it.each([
      ["s3:GetObjectAnnot*", `${site}/*`],
      ["s3:ListObjectVersionAnnot*", `${site}/*`],
      ["s3:UpdateObjectEnc*", `${site}/*`],
      ["s3:GetBucketAb*", site],
      ["s3:UpdateBucketMetadata*", site],
      ["s3:TagRes*", site],
    ])("knows the action a pattern open to everyone stands for: %s", (pattern, on) => {
      const opened = read({ Action: [pattern], Resource: [on] });
      expect(unread(opened)).toEqual([]);
      expect(unread(opened, refuse({}))).toEqual([]);
      expect(unread(opened, refuse({ Action: [pattern], Resource: [on] }))).toEqual([written]);
    });

    it("files the write where a Deny on the bucket takes back a bucket read allowed on everything", () => {
      for (const action of ["s3:GetBucketAb*", "s3:ListBucket", "s3:GetBucketPolicy", "s3:TagResource"])
        for (const on of ["*", site]) {
          const opened = read({ Action: [action], Resource: [on] });
          expect(unread(opened, refuse({ Action: [action], Resource: [site] })), `${action} ${on}`).toEqual([written]);
          // All but the bucket denied, or its objects alone, leaves it open.
          const { Resource: _all, ...spared } = refuse({ Action: [action] });
          expect(unread(opened, { ...spared, NotResource: [site] }), `${action} ${on}`).toEqual([]);
          expect(unread(opened, refuse({ Action: [action] })), `${action} ${on}`).toEqual([]);
        }
    });

    it.each<[string, Statement]>([
      ["plain HTTP", { Action: ["s3:*"], Resource: all, Condition: { Bool: { "aws:SecureTransport": "false" } } }],
      ["another action", { Action: ["s3:DeleteObject"] }],
      ["one named account", { Principal: { AWS: rootArn(EXTERNAL_ACCOUNT) } }],
      ["one object", { Resource: [`${site}/secret.txt`] }],
      ["the bucket itself", { Resource: [site], Action: ["s3:*"] }],
    ])("files nothing where a Deny of %s leaves the read public", (_name, over) => {
      expect(unread(read(), refuse(over))).toEqual([]);
    });
  });
});

const account = { account: OTHER_ACCOUNT };
const site = "arn:aws:s3:::site";
const resource = (action: string) => (action.endsWith("BucketPolicy") ? site : `${site}/index.html`);
const literal = (action: string): Statement => ({
  ...writeStatement(account),
  Action: [action],
  Resource: [resource(action)],
});
const grant = (principal: JsonValue, resources: string[], actions = ["s3:PutObject"]): Statement => ({
  Effect: "Allow",
  Principal: principal,
  Action: actions,
  Resource: resources,
});
const deny = (resources: string[], extra: Statement = {}): Statement => ({
  Effect: "Deny",
  Principal: "*",
  Action: ["s3:PutObject"],
  Resource: resources,
  ...extra,
});

it.each(WRITE_ACTIONS)(
  "checks every %s exposure flag against resources, actions, principals and conditions",
  (action) => {
    const allow = literal(action);
    const denied = { ...allow, Principal: "*", Effect: "Deny" };
    const variants: { name: string; deny?: Statement; verified: boolean }[] = [
      { name: "no Deny", deny: undefined, verified: true },
      { name: "exact Deny", deny: denied, verified: false },
      { name: "Deny on every resource", deny: { ...denied, Resource: ["*"] }, verified: false },
      { name: "Deny on a bucket-name pattern", deny: { ...denied, Resource: ["arn:aws:s3:::site*"] }, verified: false },
      { name: "Deny on another bucket", deny: { ...denied, Resource: ["arn:aws:s3:::other/*"] }, verified: true },
      { name: "wildcard Action", deny: { ...denied, Action: ["s3:*"] }, verified: false },
      {
        name: "disjoint principal",
        deny: { ...denied, Principal: writeStatement({ account: EXTERNAL_ACCOUNT }).Principal ?? {} },
        verified: true,
      },
      {
        name: "unproved condition",
        deny: { ...denied, Condition: { IpAddress: { "aws:SourceIp": ["unread"] } } },
        verified: false,
      },
      {
        name: "NotResource excludes the Allow",
        deny: { Effect: "Deny", Principal: "*", Action: [action], NotResource: [resource(action)] },
        verified: true,
      },
      {
        name: "NotResource includes the Allow",
        deny: { Effect: "Deny", Principal: "*", Action: [action], NotResource: ["arn:aws:s3:::other/*"] },
        verified: false,
      },
    ];
    for (const variant of variants) {
      const grants = [allow, ...(variant.deny ? [variant.deny] : [])];
      for (const principal of [allow.Principal, "*"]) {
        const [row] = origins(grants.map((s, i) => (i === 0 ? { ...s, Principal: principal ?? {} } : s)));
        const publicGrant = principal === "*";
        const verified = variant.verified && !(publicGrant && variant.name === "disjoint principal");
        for (const flag of Exposure.keyof().options) {
          expect(row?.exposure[flag], `${variant.name}: ${flag}`).toBe(
            verified && (flag !== "internet" || publicGrant),
          );
        }
        expect(row?.facts, variant.name).toMatchObject({
          everyone: publicGrant && verified,
          outside_account: !publicGrant && verified,
        });
        expect(row?.title === TITLES.ORIGIN_WRITABLE, variant.name).toBe(verified);
      }
    }
  },
);

describe("wildcard resources as the normaliser stores them", () => {
  it("proves a public write to every object of the bucket, collected and normalised end to end", () => {
    const keyed = keyedHasher();
    const document = { Statement: [cdnStatement(), grant("*", [`${site}/*`])] };
    const normalised = normaliseEvidence(
      "s3.bucket",
      { Name: "site", Arn: site, Policy: JSON.stringify(document), PolicyStatus: { IsPublic: true } },
      {
        run_id: RUN_ID,
        account: ACCOUNT,
        region: "global",
        observed_at: NOW,
        source: { api: "s3:ListBuckets", page: 1, response_sha256: "0".repeat(64) },
        keyed,
        handles: new HandleTable({ rng: seededRng(7) }),
      },
    );
    if (!normalised.ok) throw Error(normalised.detail);
    const stored = JSON.stringify(normalised.record.material);
    expect(stored).not.toContain("arn:aws:s3");
    expect(normalised.record.material.Policy).toMatchObject({
      Statement: [{}, { Resource: [`wild:${keyed(`${site}/*`)}`], ResourceShape: [{ s3_key: "all" }] }],
    });
    const [row] = run(v037Input([normalised.record]));
    expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
    expect(row?.exposure).toEqual({ internet: true, external_principal: true });
    expect(row?.facts).toMatchObject({ everyone: true });
    expect(row?.severity).toMatchObject({ floor: "critical", assigned: "critical" });
  });

  it.each([
    ["everyone", "*", "critical", true],
    ["an outside account", { AWS: rootArn(OTHER_ACCOUNT) }, "high", false],
    ["an outside role", { AWS: roleArn(OTHER_ACCOUNT) }, "high", false],
  ] as const)("proves a wildcard object write to %s with no covering Deny", (_, principal, floor, internet) => {
    for (const denies of [[], [deny([`${site}/admin.html`])], [deny([`${site}/admin.html`]), deny([`${site}/a.js`])]]) {
      const [row] = origins([grant(principal, [`${site}/*`]), ...denies]);
      expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
      expect(row?.exposure).toEqual({ internet, external_principal: true });
      expect(row?.severity).toMatchObject({ floor, assigned: "critical" });
    }
  });

  it("blocks a wildcard write only with a Deny that covers it", () => {
    for (const covering of [[`${site}/*`], ["*"], [`${site}/*`, `${site}/admin.html`]]) {
      const [row] = origins([grant("*", [`${site}/*`]), deny(covering)]);
      expect(row?.coverage_note).toBe("Every granted outside write is denied by the bucket policy.");
      expect(row?.exposure).toEqual({ internet: false, external_principal: false });
    }
    const [narrower] = origins([grant("*", [`${site}/*`]), deny([`${site}/assets/*`])]);
    expect(narrower?.title).toBe("CDN origin bucket could accept writes from outside the environment");
    const [together] = origins([
      grant("*", [`${site}/*`]),
      deny([`${site}/admin.html`]),
      { Effect: "Deny", Principal: "*", Action: ["s3:PutObject"], NotResource: [`${site}/admin.html`] },
    ]);
    expect(together?.exposure.internet).toBe(false);
  });

  it("never matches two different exact resources", () => {
    const [row] = origins([
      grant({ AWS: rootArn(OTHER_ACCOUNT) }, [`${site}/index.html`]),
      deny([`${site}/admin.html`]),
    ]);
    expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
    expect(row?.exposure.external_principal).toBe(true);
    expect(row?.severity).toMatchObject({ floor: "high", assigned: "critical" });
    const [same] = origins([
      grant({ AWS: rootArn(OTHER_ACCOUNT) }, [`${site}/index.html`]),
      deny([`${site}/index.html`]),
    ]);
    expect(same?.coverage_note).toBe("Every granted outside write is denied by the bucket policy.");
  });

  it("blocks an exact write under a wildcard Deny on the bucket's objects", () => {
    const [row] = origins([grant({ AWS: rootArn(OTHER_ACCOUNT) }, [`${site}/index.html`]), deny([`${site}/*`])]);
    expect(row?.exposure).toMatchObject({ internet: false, external_principal: false });
    expect(row?.coverage_note).toBe("Every granted outside write is denied by the bucket policy.");
    expect(row && copyFor(row).what).toContain("An explicit Deny takes precedence");
  });
});

// Each grantee proven, then the same grant left unresolved in each way the stored policy can leave it.
const unresolvedBy: Record<string, (allow: Statement) => Statement[]> = {
  "a condition on the Allow": (allow) => [{ ...allow, Condition: { IpAddress: { "aws:SourceIp": ["unread"] } } }],
  "a conditional Deny": (allow) => [allow, deny(["*"], { Condition: { IpAddress: { "aws:SourceIp": ["unread"] } } })],
  "a Deny on a narrower object pattern": (allow) => [allow, deny([`${site}/assets/*`])],
  "a Deny on a bucket-name pattern": (allow) => [allow, deny(["arn:aws:s3:::site*"])],
  "an Allow on a bucket-name pattern": (allow) => [{ ...allow, Resource: ["arn:aws:s3:::site*"] }],
};
const grantees: Record<string, JsonValue> = {
  everyone: "*",
  "an outside account": { AWS: rootArn(OTHER_ACCOUNT) },
  "an outside role": { AWS: roleArn(OTHER_ACCOUNT) },
  "an account whose membership is unread": { AWS: rootArn(EXTERNAL_ACCOUNT2) },
};

// AWS's NotPrincipal reference: a Deny excepts a principal when it names that principal's own ARN and its account's
// ARN; a role session ARN may appear but is never needed, and a session of another role excepts nothing. Notes count
// the principals a Deny leaves writing and never show a hash.
const O = OTHER_ACCOUNT;
const role = { AWS: [roleArn(O)] };
const provenBy: Record<string, { add: Statement[]; note: string }> = {
  "no Deny": { add: [], note: "" },
  "a Deny naming one role of the account": {
    add: [{ Effect: "Deny", Action: ["s3:*"], Resource: ["*"], Principal: role }],
    note: `Every principal account ${O} authorises can still write, except one principal the Deny names.`,
  },
  "two Denies naming two principals of the account": {
    add: [
      { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], Principal: role },
      { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], Principal: { AWS: [userArn(O)] } },
    ],
    note: `Every principal account ${O} authorises can still write, except 2 principals the Denies name.`,
  },
  "a Deny excepting a role and the account": {
    add: [{ Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: [rootArn(O), roleArn(O)] } }],
    note: `Only these 2 principals of account ${O} that the Deny excepts can still write; it covers every other principal. AWS still denies an excepted principal that has a permissions boundary.`,
  },
  "a Deny excepting a role, its session and the account": {
    add: [
      {
        Effect: "Deny",
        Action: ["s3:*"],
        Resource: ["*"],
        NotPrincipal: { AWS: [rootArn(O), roleArn(O), sessionArn(O)] },
      },
    ],
    note: `Only these 2 principals of account ${O} that the Deny excepts can still write; it covers every other principal. AWS still denies an excepted principal that has a permissions boundary.`,
  },
  "a role-naming Deny on another object": {
    add: [{ Effect: "Deny", Action: ["s3:*"], Resource: [`${site}/admin.html`], Principal: role }],
    note: "",
  },
  "a role-naming Deny on the bucket policy only": {
    add: [{ Effect: "Deny", Action: ["s3:PutBucketPolicy"], Resource: ["*"], Principal: role }],
    note: "",
  },
  "an exception on another object": {
    add: [
      {
        Effect: "Deny",
        Action: ["s3:*"],
        Resource: [`${site}/admin.html`],
        NotPrincipal: { AWS: [rootArn(O), roleArn(O)] },
      },
    ],
    note: "",
  },
};

it("leaves only the principals every NotPrincipal Deny excepts, the account's root user among them", () => {
  const [row] = origins([
    grant({ AWS: rootArn(O) }, [`${site}/*`]),
    { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: [rootArn(O), roleArn(O)] } },
    { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: [rootArn(O), userArn(O)] } },
  ]);
  expect(row?.exposure.external_principal).toBe(true);
  expect(row?.coverage_note).toBe(
    `Only the one principal of account ${O} that the Deny excepts can still write; it covers every other principal. AWS still denies an excepted principal that has a permissions boundary.`,
  );
});

it("leaves an account write possible when a NotPrincipal Deny names its principals without the account's ARN", () => {
  for (const named of [[roleArn(O)], [roleArn(O), sessionArn(O)], [userArn(O)]]) {
    const allow = grant({ AWS: rootArn(O) }, [`${site}/*`]);
    const [row] = origins([allow, { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: named } }]);
    expect(row?.title).toBe("CDN origin bucket could accept writes from outside the environment");
    expect(row?.exposure).toEqual({ internet: false, external_principal: false });
    expect(row?.coverage_note).toBe(
      `Write may be possible: a Deny excepts principals of account ${O} without naming the ARN of the account, so AWS may deny them too.`,
    );
    for (const { add } of Object.values(provenBy)) {
      const [proven] = origins([allow, ...add]);
      expect(sevRank(row?.severity.floor ?? "critical")).toBeLessThanOrEqual(sevRank(proven?.severity.floor ?? "info"));
      expect(sevRank(row?.severity.assigned ?? "critical")).toBeLessThanOrEqual(
        sevRank(proven?.severity.assigned ?? "info"),
      );
    }
  }
});

// A granted user or role is excepted by its own ARN and the account ARN; a granted role session by the account ARN,
// its role ARN and that session ARN (a session of another role, or another session of the role, is not it). The copy
// names exactly what is missing; a Deny naming none of them denies the write.
const POSSIBLE = "CDN origin bucket could accept writes from outside the environment";
const ACCT = "the ARN of the account";
const OWN = (word: string) => `the own ARN of the granted ${word}`;
it.each([
  ["user Bob", userArn(O), [userArn(O), rootArn(O)], "proven", []],
  ["user Bob", userArn(O), [userArn(O), O], "proven", []],
  ["user Bob", userArn(O), [userArn(O)], "possible", [ACCT]],
  ["user Bob", userArn(O), [rootArn(O)], "possible", [OWN("user")]],
  ["user Bob", userArn(O), [rootArn(EXTERNAL_ACCOUNT)], "denied", []],
  ["role A", roleArn(O, "a"), [roleArn(O, "a"), rootArn(O)], "proven", []],
  ["role A", roleArn(O, "a"), [roleArn(O, "a"), rootArn(O), sessionArn(O, "b")], "proven", []],
  ["role A", roleArn(O, "a"), [rootArn(O), sessionArn(O, "a")], "possible", [OWN("role")]],
  ["role A", roleArn(O, "a"), [rootArn(O), sessionArn(O, "b")], "possible", [OWN("role")]],
  ["role A", roleArn(O, "a"), [roleArn(O, "b"), rootArn(O)], "possible", [OWN("role")]],
  ["role A", roleArn(O, "a"), [roleArn(O, "a"), sessionArn(O, "a")], "possible", [ACCT]],
  ["a session of role A", sessionArn(O, "a"), [rootArn(O), roleArn(O, "a"), sessionArn(O, "a")], "proven", []],
  ["a session of role A", sessionArn(O, "a"), [rootArn(O), roleArn(O, "a")], "possible", ["the ARN of the session"]],
  ["a session of role A", sessionArn(O, "a"), [sessionArn(O, "a")], "possible", [ACCT, "the ARN of its role"]],
  [
    "a session of role A",
    sessionArn(O, "a"),
    [rootArn(O), roleArn(O, "b"), sessionArn(O, "a")],
    "possible",
    ["the ARN of its role"],
  ],
  [
    "a session of role A",
    sessionArn(O, "a"),
    [rootArn(O), roleArn(O, "a"), sessionArn(O, "b")],
    "possible",
    ["the ARN of the session"],
  ],
  ["a session of role A", sessionArn(O, "a"), [rootArn(EXTERNAL_ACCOUNT)], "denied", []],
] as const)(
  "grades a write granted to %s beside a NotPrincipal Deny naming %j",
  (_, granted, named, outcome, missing) => {
    const [row] = origins([
      grant({ AWS: granted }, [`${site}/*`]),
      { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: [...named] } },
    ]);
    if (outcome === "proven") {
      expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
      expect(row?.exposure.external_principal).toBe(true);
      expect(row?.severity).toMatchObject({ floor: "high", assigned: "critical" });
      expect(row?.coverage_note).toMatch(/AWS still denies an excepted principal that has a permissions boundary\.$/);
    } else if (outcome === "denied") {
      expect(row?.coverage_note).toBe("Every granted outside write is denied by the bucket policy.");
    } else {
      const word = granted.includes(":assumed-role/") ? "role session" : granted.includes(":user/") ? "user" : "role";
      expect(row?.title).toBe(POSSIBLE);
      expect(row?.exposure).toEqual({ internet: false, external_principal: false });
      const list = missing.length === 2 ? `${missing[0]} and ${missing[1]}` : missing[0];
      expect(row?.coverage_note).toBe(
        `Write may be possible: a Deny excepting the granted ${word} of account ${O} does not name ${list}, so AWS may deny it too.`,
      );
      expect(row?.coverage_note).not.toMatch(/[0-9a-f]{32}/);
    }
  },
);

it("denies a role session a Deny names by its role", () => {
  const [row] = origins([
    grant({ AWS: sessionArn(O, "a") }, [`${site}/*`]),
    { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], Principal: { AWS: [roleArn(O, "a")] } },
  ]);
  expect(row?.coverage_note).toBe("Every granted outside write is denied by the bucket policy.");
});

it("does not deny a role session by a role of the same name in another account", () => {
  const [row] = origins([
    grant({ AWS: sessionArn(O) }, [`${site}/*`]),
    { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], Principal: { AWS: [roleArn(EXTERNAL_ACCOUNT)] } },
  ]);
  expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
  expect(row?.exposure).toEqual({ internet: false, external_principal: true });
  expect(row?.severity).toMatchObject({ floor: "high", assigned: "critical" });
});

it("excepts a role session when the Deny names its role by a path ending in the role name", () => {
  const [row] = origins([
    grant({ AWS: sessionArn(O) }, [`${site}/*`]),
    {
      Effect: "Deny",
      Action: ["s3:*"],
      Resource: ["*"],
      NotPrincipal: { AWS: [rootArn(O), roleArn(O, "team/publisher"), sessionArn(O)] },
    },
  ]);
  expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
  expect(row?.exposure.external_principal).toBe(true);
  expect(row?.severity).toMatchObject({ floor: "high", assigned: "critical" });
  expect(row?.coverage_note).toMatch(/AWS still denies an excepted principal that has a permissions boundary\.$/);
});

it("counts an account named by its root ARN and by its bare ID as one principal", () => {
  const [row] = origins([
    grant({ AWS: rootArn(O) }, [`${site}/*`]),
    { Effect: "Deny", Action: ["s3:*"], Resource: ["*"], NotPrincipal: { AWS: [rootArn(O), O, roleArn(O)] } },
  ]);
  expect(row?.coverage_note).toBe(
    `Only these 2 principals of account ${O} that the Deny excepts can still write; it covers every other principal. AWS still denies an excepted principal that has a permissions boundary.`,
  );
});

// One exact object never covers a wildcard grant, whatever its shape.
it.each(
  [`${site}/uploads/*`, `${site}/*`, "*", `${site}/a?.js`].flatMap((granted) =>
    [`${site}/admin.html`, `${site}/uploads/x.js`].map((denied) => [granted, denied] as const),
  ),
)("proves a public write on %s beside an exact Deny on %s", (granted, denied) => {
  const [row] = origins([grant("*", [granted]), deny([denied])]);
  expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
  expect(row?.exposure).toEqual({ internet: true, external_principal: true });
  expect(row?.severity).toMatchObject({ floor: "critical", assigned: "critical" });
});

// A NotResource Deny applies outside the resources it names.
it.each([
  ["a wildcard grant beside a Deny outside site/assets/*", [`${site}/*`], [`${site}/assets/*`], "proven"],
  ["a grant inside the resources the Deny excludes", [`${site}/assets/*`], [`${site}/*`], "proven"],
  ["an exact grant outside the one object the Deny excludes", [`${site}/b.js`], [`${site}/a.js`], "denied"],
  ["an exact grant the excluded pattern may hold", [`${site}/index.html`], [`${site}/assets/*`], "possible"],
] as const)("evaluates a NotResource Deny for %s", (_, granted, excluded, outcome) => {
  const [row] = origins([
    grant("*", [...granted]),
    { Effect: "Deny", Principal: "*", Action: ["s3:PutObject"], NotResource: [...excluded] },
  ]);
  expect(row?.exposure.internet).toBe(outcome === "proven");
  expect(row?.coverage_note === "Every granted outside write is denied by the bucket policy.").toBe(
    outcome === "denied",
  );
  expect(row?.title === "CDN origin bucket could accept writes from outside the environment").toBe(
    outcome === "possible",
  );
});

it.each(Object.keys(provenBy))("proves an outside account write with %s", (how) => {
  const { add, note } = provenBy[how] ?? { add: [], note: "" };
  const [row] = origins([grant(grantees["an outside account"] ?? "*", [`${site}/*`]), ...add]);
  expect(row?.title).toBe(TITLES.ORIGIN_WRITABLE);
  expect(row?.exposure).toEqual({ internet: false, external_principal: true });
  expect(row?.facts).toMatchObject({ outside_account: true });
  expect(row?.severity).toMatchObject({ floor: "high", assigned: "critical" });
  expect(row?.coverage_note ?? "").toBe(note);
  expect(row?.coverage_note ?? "").not.toMatch(/[0-9a-f]{32}/);
});

it.each(Object.keys(grantees).flatMap((g) => Object.keys(unresolvedBy).map((u) => [g, u] as const)))(
  "grades %s unresolved by %s no higher than proven",
  (grantee, how) => {
    const allow = grant(grantees[grantee] ?? "*", [`${site}/*`]);
    const proven = [
      ...origins([allow]),
      ...(grantee === "an outside account"
        ? Object.values(provenBy).flatMap(({ add }) => origins([allow, ...add]))
        : []),
    ];
    const unresolved = origins((unresolvedBy[how] ?? (() => []))(allow));
    expect(proven.length).toBeGreaterThan(0);
    expect(unresolved.length).toBeGreaterThan(0);
    for (const row of unresolved) {
      for (const p of proven) {
        expect(sevRank(row.severity.floor)).toBeLessThanOrEqual(sevRank(p.severity.floor));
        expect(sevRank(row.severity.assigned)).toBeLessThanOrEqual(sevRank(p.severity.assigned));
      }
      expect(row.exposure).toEqual({ internet: false, external_principal: false });
      expect(copyFor(row).fix).not.toMatch(/grantee account/);
    }
  },
);

it("names every unresolved grantee, including separate principals in one statement", () => {
  const accounts = [OTHER_ACCOUNT, EXTERNAL_ACCOUNT, EXTERNAL_ACCOUNT2];
  const statement = writeStatement(account, [{ op: "IpAddress", key: "aws:SourceIp", values: ["unread"] }]);
  const rows = origins([{ ...statement, Principal: { AWS: accounts.map(rootArn) } }]);
  expect(new Set(rows.map((f) => f.fingerprint)).size).toBe(accounts.length);
  for (const id of accounts) {
    const row = rows.find((f) => f.coverage_note?.includes(id));
    expect(row?.coverage_note).toContain(
      `${id} (${h(rootArn(id))}), s3:PutObject, s3:DeleteObject. Keys: aws:SourceIp.`,
    );
    expect(row?.exposure).toMatchObject({ internet: false, external_principal: false });
    expect(row?.evidence[0]?.fields).toContain("material.Policy.Statement[1].Condition");
  }
});

it("does not infer bucket-policy access from an object grant when all object writes are denied", () => {
  const allow = { ...literal("s3:PutObject"), Action: ["s3:PutObject", "s3:PutBucketPolicy"] };
  const [row] = origins([allow, deny([`${site}/*`])]);
  expect(row?.exposure.external_principal).toBe(false);
  expect(row?.coverage_note).toBe("Every granted outside write is denied by the bucket policy.");
});

describe("a Deny the store could not keep whole", () => {
  const write = literal("s3:PutObject");
  const everyObject = `${site}/*`;
  const judged = (statements: Statement[], kept: boolean) => {
    const policy = normalisePolicyDocument({ Statement: [cdnStatement(), ...statements] }, "material.Policy", h);
    if (policy === null) throw new Error("policy expected");
    expect(policy.dropped.length === 0).toBe(kept);
    const record = bucketRecord("site", { statements: [] });
    return run(v037Input([{ ...record, material: { ...record.material, Policy: policy.policy as JsonValue } }]));
  };
  // An IAM tag key may hold a space, which a stored condition key may not.
  const tagged = { StringNotEquals: { "aws:PrincipalTag/cost center": "web" } };
  const partial: [string, Statement][] = [
    ["a condition", deny([everyObject], { Condition: tagged })],
    [
      "one condition of two",
      deny([everyObject], { Condition: { ...tagged, StringEquals: { "aws:PrincipalTag/a b": "c" } } }),
    ],
    [
      "an excepted principal",
      { ...deny([everyObject]), Principal: undefined, NotPrincipal: { AWS: ["", rootArn(EXTERNAL_ACCOUNT)] } } as never,
    ],
    [
      "an excepted action",
      { ...deny([everyObject]), Action: undefined, NotAction: ["s3:GetObject", "s3 Put"] } as never,
    ],
    ["an excepted resource", { ...deny([]), Resource: undefined, NotResource: ["arn:aws:s3:::other/*", ""] } as never],
  ].map(([name, s]) => [name as string, JSON.parse(JSON.stringify(s)) as Statement]);

  it.each(partial)("is not proof that the write is denied when it lost %s", (_name, lost) => {
    for (const principal of ["*", write.Principal as JsonValue]) {
      const [row] = judged([{ ...write, Principal: principal }, lost], false);
      expect(row?.title).toBe(POSSIBLE);
      expect(row?.facts).toMatchObject({ everyone: false, outside_account: false });
      expect(row?.coverage_note).toMatch(/^Write may be possible/);
    }
  });

  it.each(partial)("still files a grantee whose account is unknown when it lost %s", (_name, lost) => {
    const [row] = judged([{ ...write, Principal: { AWS: "AIDAEXAMPLEUSERID0001" } }, lost], false);
    expect(row?.facts).toMatchObject({ org_membership_observed: false });
  });

  it("is not proof when it names no resource at all", () => {
    const { Resource: _resource, ...unscoped } = deny([everyObject]);
    for (const principal of ["*", write.Principal as JsonValue]) {
      const [row] = judged([{ ...write, Principal: principal }, unscoped as Statement], true);
      expect(row?.title).toBe(POSSIBLE);
      expect(row?.coverage_note).toMatch(/^Write may be possible/);
    }
  });

  it("is not proof on a stored record that was never marked", () => {
    const r = bucketRecord("site", { statements: [cdnStatement(), write, deny([everyObject])] });
    const policy = structuredClone(r.material.Policy) as { Statement: Record<string, unknown>[] };
    for (const s of policy.Statement)
      if (s.Effect === "Deny") for (const k of ["Resource", "ResourceShape"]) delete s[k];
    const [row] = run(v037Input([{ ...r, material: { ...r.material, Policy: policy as unknown as JsonValue } }]));
    expect(row?.title).toBe(POSSIBLE);
  });

  it("is still proof when it was kept whole", () => {
    const whole = deny([everyObject]);
    expect(judged([{ ...write, Principal: { AWS: "AIDAEXAMPLEUSERID0001" } }, whole], true)).toEqual([]);
  });
});
