import { beforeAll, describe, expect, it } from "vitest";
import { rollAggregates } from "../../diff/aggregates.js";
import {
  type BehavioralAggregates,
  EVENT_FAMILIES,
  type EventRecord,
  type EvidenceRecord,
  type Finding,
} from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { roleRecord } from "../__fixtures__/deployment.js";
import { ACCOUNT, baseInput, NOW, REGION, receipt } from "../__fixtures__/estate.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { recordSyncObservations, secretSyncContext } from "./secret-sync.js";
import { V018 } from "./V-018.js";

// External Secrets on EKS, in the shape CloudTrail records it: a web-identity mint, then one GetSecretValue per secret
// each minute, the secret in the request and no `resources` list. Two full scans commit the profile; the third day is
// judged against it.

const MIN = 60_000;
const DAY = 24 * 60 * MIN;
const NOW_MS = Date.parse(NOW);
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/external-secrets`;
const ROLE_ID = "AROAFIXTURESYNCPAST01";
const PROVIDER = `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/0123456789ABCDE`;
const COUNT = 12;
const keyed = keyedHasher();
const secret = (n: number): string => `prod/service-${n}`;
const own = Array.from({ length: COUNT }, (_, i) => secret(i));

interface Shape {
  ids?: readonly unknown[];
  source?: string;
  agent?: string;
  // More request fields of every read.
  params?: Record<string, unknown>;
  listed?: boolean;
}
let serial = 0;
const id = (): string => `e47bf1e6-c1f9-4a56-8cc5-${(++serial).toString(16).padStart(12, "0")}`;

function minute(at: number, o: Shape = {}): Record<string, unknown>[] {
  const session = `eso-${++serial}`;
  const sessionArn = `arn:aws:sts::${ACCOUNT}:assumed-role/external-secrets/${session}`;
  const accessKeyId = `ASIAFIXTURE${String(serial).padStart(12, "0")}`;
  const base = {
    eventVersion: "1.09",
    awsRegion: REGION,
    recipientAccountId: ACCOUNT,
    readOnly: true,
    sourceIPAddress: o.source ?? "198.51.100.20",
    userAgent: o.agent ?? "aws-sdk-go-v2/1.31 external-secrets",
  };
  const mint = {
    ...base,
    eventID: id(),
    eventTime: new Date(at - 3_000).toISOString(),
    eventName: "AssumeRoleWithWebIdentity",
    eventSource: "sts.amazonaws.com",
    tlsDetails: { clientProvidedHostHeader: `sts.${REGION}.amazonaws.com` },
    userIdentity: { type: "WebIdentityUser", identityProvider: PROVIDER },
    requestParameters: { roleArn: ROLE_ARN },
    responseElements: {
      credentials: { accessKeyId, expiration: new Date(at + 60 * MIN).toISOString() },
      assumedRoleUser: { arn: sessionArn, assumedRoleId: `${ROLE_ID}:${session}` },
      provider: PROVIDER,
      audience: "sts.amazonaws.com",
      subjectFromWebIdentityToken: "system:serviceaccount:external-secrets:external-secrets",
    },
  };
  return [
    mint,
    ...(o.ids ?? own).map((secretId, i) => ({
      ...base,
      eventID: id(),
      eventTime: new Date(at + i * 200).toISOString(),
      eventName: "GetSecretValue",
      eventSource: "secretsmanager.amazonaws.com",
      userIdentity: {
        type: "AssumedRole",
        arn: sessionArn,
        principalId: `${ROLE_ID}:${session}`,
        accountId: ACCOUNT,
        accessKeyId,
        sessionContext: {
          sessionIssuer: { type: "Role", arn: ROLE_ARN, principalId: ROLE_ID, accountId: ACCOUNT },
          webIdFederationData: { federatedProvider: PROVIDER },
        },
      },
      requestParameters: { ...(secretId === undefined ? {} : { secretId }), ...o.params },
      responseElements: null,
      ...(o.listed ? { resources: [{ accountId: ACCOUNT, type: "AWS::SecretsManager::Secret", ARN: secretId }] } : {}),
    })),
  ];
}
const minutes = (from: number, n: number, o?: Shape) =>
  Array.from({ length: n }, (_, i) => minute(from + i * MIN, o)).flat();

const ectx = {
  keyed,
  handles: new HandleTable({ rng: seededRng(37) }),
  ipClass: new IpClassifier(["198.51.100.0/24"]),
  orgAccounts: new Set([ACCOUNT]),
  deployerPrincipals: [],
};
const normalise = (raws: readonly Record<string, unknown>[]): EventRecord[] =>
  raws.map((raw) => {
    const r = normaliseCloudTrailRecord(raw, ectx);
    if (!r.ok) throw new Error(JSON.stringify(r));
    return r.record;
  });

const plain = roleRecord(keyed(ROLE_ARN), 40);
const role: EvidenceRecord = { ...plain, resource: { ...plain.resource, stable_id_h: keyed(ROLE_ID) } };
const windowOf = (end: number) => ({
  account: ACCOUNT,
  region: REGION,
  from: new Date(end - 25 * 60 * MIN).toISOString(),
  to: new Date(end).toISOString(),
  normalized_names: ["GetSecretValue", "BatchGetSecretValue", "AssumeRoleWithWebIdentity"],
});

// Two days, each closed by a full scan that saw the sync refresh every minute.
function committed(o: Shape = {}): BehavioralAggregates {
  let kept: BehavioralAggregates | null = null;
  for (const ago of [2, 1]) {
    const now = NOW_MS - ago * DAY;
    const date = new Date(now).toISOString().slice(0, 10);
    const events = normalise(minutes(now - 30 * MIN, 5, o));
    const receipts = [receipt("cloudtrail-events")];
    const window = windowOf(now);
    kept = rollAggregates({
      previous: kept,
      date,
      events,
      receipts,
      fingerprintKeyId: "0123456789abcdef",
      scopes: [
        {
          account: ACCOUNT,
          region: REGION,
          from: window.from,
          to: window.to,
          families: [
            {
              family: "ember_probe",
              status: "OK",
              names: EVENT_FAMILIES.ember_probe.map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
            },
          ],
        },
      ],
      teach: () => "none",
    }).aggregates;
    recordSyncObservations(
      { events, windows: [window], receipts, identityReceipts: [receipt("iam")], roles: [role] },
      kept,
      date,
      now,
      () => false,
    );
  }
  return kept as BehavioralAggregates;
}

let history: BehavioralAggregates;
beforeAll(() => {
  history = committed();
});

interface Judged {
  events: EventRecord[];
  routine: number;
  differs: number;
  findings: Finding[];
}
function judge(raws: readonly Record<string, unknown>[], sync = history): Judged {
  const events = normalise(raws);
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(
      baseInput({
        events,
        evidence: [role],
        sync_history: sync,
        run: {
          ...baseInput().run,
          event_windows: [windowOf(NOW_MS)],
          watching_since: new Date(NOW_MS - 3 * DAY).toISOString(),
        },
      }),
    ),
  );
  const out = runEngine([V018], ctx, "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  const { routine, differs } = secretSyncContext(ctx);
  return { events, routine: routine.size, differs: differs.size, findings: out.findings };
}
const at = NOW_MS - 30 * MIN;
const loud = (j: Judged) =>
  j.findings.map((f) => `${f.facts.code} ${f.severity.assigned} ${f.facts.sync_context}`).sort();

describe("a sync whose reads name the secret only in the request", () => {
  it("commits one profile a day and raises nothing once two days agree", () => {
    const profiles = Object.values(history.daily).map((d) =>
      Object.keys(d.role_secret_pairs).filter((k) => k.includes("|sync:")),
    );
    expect(profiles.map((p) => p.length)).toEqual([1, 1]);
    expect(profiles[0]).toEqual(profiles[1]);
    const today = judge(minutes(at, 5));
    expect(today).toMatchObject({ routine: 5 * COUNT, differs: 0, findings: [] });
  });

  it("the same role, address and client reading as many other secrets is never routine", () => {
    const others = own.map((_, i) => secret(100 + i));
    const theft = judge(minutes(at, 5, { ids: others }));
    expect(theft).toMatchObject({ routine: 0, differs: 5 * COUNT });
    expect(loud(theft)).toEqual(["SECRET_BURST high differs", "SECRET_SWEEP_NEW high differs"]);
    for (const f of theft.findings) expect(f.facts.distinct).toBe(COUNT);
  });

  it.each<[string, Shape]>([
    ["one more secret", { ids: [...own, secret(100)] }],
    ["one secret swapped for another", { ids: [...own.slice(1), secret(100)] }],
    [
      "one secret by another spelling",
      { ids: [...own.slice(1), `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:prod/service-0`] },
    ],
    ["another address", { source: "198.51.100.21" }],
    ["another client", { agent: "aws-cli/2.17" }],
  ])("%s is another profile, judged at full weight", (_what, shape) => {
    const out = judge(minutes(at, 5, shape));
    expect(out.routine).toBe(0);
    expect(out.differs).toBe(5 * (shape.ids ?? own).length);
    expect(loud(out)).toContain("SECRET_BURST high differs");
  });

  it.each([
    ["an earlier version", { params: { versionStage: "AWSPREVIOUS" } }],
    ["a version by id", { params: { versionId: "a1b2c3d4-0000-4000-8000-000000000001" } }],
  ])("%s is never routine", (_what, shape) => {
    const out = judge(minutes(at, 5, shape));
    expect(out.routine).toBe(0);
    expect(out.findings.map((f) => f.facts.code)).toContain("SECRET_BURST");
  });

  it("a theft beside the sync is judged alone, and the sync's own minutes stay routine", () => {
    const theft = minutes(at + 10 * MIN, 1, { ids: Array.from({ length: COUNT }, (_, i) => secret(200 + i)) });
    const out = judge([...minutes(at, 5), ...theft]);
    expect(out).toMatchObject({ routine: 5 * COUNT, differs: COUNT });
    expect(out.findings.find((f) => f.facts.code === "SECRET_SWEEP_NEW")?.facts.distinct).toBe(COUNT);
  });

  it("a read that names no secret gives its minute no profile: it is not routine and commits nothing", () => {
    // What a profile without the secret would let through: every such minute looks like every other.
    const nameless = { ids: own.map(() => undefined) };
    const empty = committed(nameless);
    expect(Object.values(empty.daily).flatMap((d) => Object.keys(d.role_secret_pairs))).toEqual([]);
    expect(judge(minutes(at, 5, nameless))).toMatchObject({ routine: 0, differs: 0 });
    expect(judge(minutes(at, 5, nameless), empty)).toMatchObject({ routine: 0, differs: 0 });
  });

  it("a trail that lists the secrets is read as before", () => {
    const ids = own.map((n) => `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:${n}-AbCdEf`);
    const listed = committed({ ids, listed: true });
    expect(judge(minutes(at, 5, { ids, listed: true }), listed)).toMatchObject({ routine: 5 * COUNT, findings: [] });
  });
});
