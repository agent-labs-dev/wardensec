import { describe, expect, it } from "vitest";
import { DemoScenario } from "../console/__fixtures__/scenarios.js";
import { stubToken, stubVerifier } from "../console/__fixtures__/signing.js";
import { IntentSigner } from "../console/intent.js";
import { type LiveSnapshot, readSnapshot, say, sentenceText } from "../console/model/cases.js";
import { HOST, loadedConfig, manifestStub, OPERATORS, ROSTER, VIEWER } from "../console/pages/__fixtures__/console.js";
import { LIVE_ROUTES } from "../console/routes/live.js";
import { NOW_ROUTES } from "../console/routes/now.js";
import { READ_ROUTES } from "../console/routes/read.js";
import { handleConsoleRequest } from "../console/server.js";
import type { ConsoleStore } from "../console/store.js";
import { rowSentence } from "../console/words/row.js";
import { buildMatchSet } from "../embers/match.js";
import { emberHash, reconcileEmbers } from "../embers/registry.js";
import { buildCase, type Case, type CaseInput } from "../intel/casefile.js";
import { buildCaseSeeds, type CaseSeed } from "../intel/cases.js";
import { buildEvidenceStore } from "../intel/store.js";
import { createObsLogger } from "../log.js";
import { EMBER_TYPE_LABELS } from "../model/config.js";
import type { EventRecord, EvidenceRecord, Finding } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { DASH_RUN_ID, dashboardInput } from "../render/__fixtures__/dashboard.js";
import { CHECK_COPY } from "../render/check-copy.js";
import { sweepDashboardInput } from "../render/dashboard.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { ACCOUNT, accessKeyRecord, baseInput, RUN_ID } from "../rules/__fixtures__/estate.js";
import { roleRecord } from "../rules/__fixtures__/V-009.js";
import { CODES, V045 } from "../rules/core/V-045.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { RULES } from "../rules/index.js";
import { dashboardFinding, whatSegments } from "./digest.js";
import { consoleCaseOf } from "./live-snapshot.js";
import type { CaseRecord } from "./steps/common.js";

// A decoy works only while nobody can tell which thing it is. A finding about one names its caller and never the decoy:
// not on a page, not in a download, not in the brief for an agent, and not in a mail. Every name here is made up.

const SALT = "5a".repeat(32);
const KEY = "AKIAEXAMPLEDECOY7XKD";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/legacy/break-glass`;
const SECRET = `arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:prod/root-db-Xy12Zq`;
const PARAMETER = `arn:aws:ssm:us-east-1:${ACCOUNT}:parameter/prod/deploy/token`;
const KMS_KEY = `arn:aws:kms:us-east-1:${ACCOUNT}:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`;
const DECOYS = [
  { kind: "access_key", id: KEY },
  { kind: "role", id: ROLE },
  { kind: "secret", id: SECRET },
  { kind: "parameter", id: PARAMETER },
  { kind: "kms_key", id: KMS_KEY },
] as const;
/** What would tell which things are the decoys: names, the user who holds the key, and the end of the key's ID. */
const HIDDEN = [KEY, "7XKD", "svc-legacy", "break-glass", "root-db", "prod/deploy", "0f1e2d3c"];

const keyed = keyedHasher();
const hash = (kind: (typeof DECOYS)[number]["kind"], id: string) => emberHash(SALT, kind, id);
const handles = new HandleTable({ rng: seededRng(45) });
const registry = {
  salt: SALT,
  embers: DECOYS.map(({ kind, id }) => ({ kind, h: hash(kind, id), type_label: EMBER_TYPE_LABELS[kind] })),
  count: DECOYS.length,
};
const ctx: EventContext = {
  keyed,
  handles,
  ipClass: new IpClassifier(["198.51.100.0/24"]),
  orgAccounts: new Set([ACCOUNT]),
  embers: buildMatchSet(SALT, reconcileEmbers(registry, DECOYS).watch, DECOYS),
};

const CALLER = {
  type: "IAMUser",
  principalId: "AIDACALLER0000000001",
  arn: `arn:aws:iam::${ACCOUNT}:user/ci-deploy`,
  accountId: ACCOUNT,
  accessKeyId: "AKIACALLER0000000001",
  userName: "ci-deploy",
};
/** Whoever found the decoy's key calls as the user it was planted for. */
const WITH_THE_KEY = {
  ...CALLER,
  principalId: "AIDADECOY00000000001",
  arn: `arn:aws:iam::${ACCOUNT}:user/svc-legacy`,
  accessKeyId: KEY,
  userName: "svc-legacy",
};
const WITH_THE_ROLE = {
  type: "AssumedRole",
  principalId: "AROADECOY00000000001:shell",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/break-glass/shell`,
  accountId: ACCOUNT,
  accessKeyId: "ASIADECOY00000000001",
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      principalId: "AROADECOY00000000001",
      arn: ROLE,
      accountId: ACCOUNT,
      userName: "break-glass",
    },
    attributes: { mfaAuthenticated: "false", creationDate: "2026-09-08T05:00:00Z" },
  },
};

let seq = 0;
function call(service: string, name: string, params: Record<string, unknown> | null, who: object = CALLER, more = {}) {
  seq += 1;
  const read = normaliseCloudTrailRecord(
    {
      eventVersion: "1.09",
      eventID: `${seq.toString(16).padStart(8, "a")}-1234-4abc-8def-0123456789ab`,
      eventTime: `2026-09-08T05:${String(10 + seq)}:07Z`,
      eventName: name,
      eventSource: `${service}.amazonaws.com`,
      awsRegion: "us-east-1",
      readOnly: true,
      sourceIPAddress: "203.0.113.9",
      userAgent: "aws-cli/2.17.0",
      recipientAccountId: ACCOUNT,
      userIdentity: who,
      requestParameters: params,
      responseElements: null,
      ...more,
    },
    ctx,
  );
  if (!read.ok) throw new Error(read.detail);
  return read.record;
}
const write = { readOnly: false };
const events: EventRecord[] = [
  call("secretsmanager", "GetSecretValue", { secretId: SECRET }),
  call("ssm", "GetParameter", { name: "/prod/deploy/token" }),
  call("kms", "Decrypt", { keyId: KMS_KEY }, CALLER, {
    resources: [{ ARN: KMS_KEY, accountId: ACCOUNT, type: "AWS::KMS::Key" }],
  }),
  call("sts", "AssumeRole", { roleArn: ROLE, roleSessionName: "s" }, CALLER, {
    resources: [{ ARN: ROLE, accountId: ACCOUNT, type: "AWS::IAM::Role" }],
  }),
  call("iam", "UpdateAssumeRolePolicy", { roleName: "break-glass", policyDocument: "{}" }, CALLER, write),
  call("iam", "DeleteAccessKey", { userName: "svc-legacy", accessKeyId: KEY }, CALLER, write),
  call("secretsmanager", "DescribeSecret", { secretId: SECRET }),
  call("iam", "ListRoles", null, WITH_THE_KEY),
  call("iam", "ListUsers", null, WITH_THE_ROLE),
];

/** The scan's own record of a decoy, by its real name. */
const named = (r: EvidenceRecord, name: string): EvidenceRecord => ({
  ...r,
  collector_run_id: DASH_RUN_ID as EvidenceRecord["collector_run_id"],
  resource: { ...r.resource, handle: handles.resource(name) as EvidenceRecord["resource"]["handle"] },
});
const records = [named(accessKeyRecord(KEY, keyed(KEY), "Inactive"), KEY), named(roleRecord("break-glass", []), ROLE)];
const [keyRecord, roleOf] = records as [EvidenceRecord, EvidenceRecord];
const moved = { account: ACCOUNT, found: true, last_used_moved: true } as const;

function findingsOf(rules: Parameters<typeof runEngine>[0], made: readonly EventRecord[] = events): Finding[] {
  const input = baseInput({
    run: { run_id: RUN_ID, hub_account: ACCOUNT, self_principals_h: [] },
    evidence: records,
    events: [...made],
    embers: {
      key_coverage: [],
      state: [
        { kind: "access_key", h: hash("access_key", KEY), eid: keyRecord.eid, inactive: true, ...moved },
        { kind: "role", h: hash("role", ROLE), eid: roleOf.eid, trust_changed: true, ...moved },
      ],
    },
  });
  const out = runEngine(rules, buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  // V-011a judges an organization, and this small estate has none.
  expect(out.errors.filter((e) => e.rule_id !== "V-011a")).toEqual([]);
  return out.findings;
}
const findings = findingsOf([V045]);

const drawn = (f: Finding) =>
  dashboardFinding(f, {
    handles,
    verdicts: null,
    suppressions: [],
    accounts: [{ id: ACCOUNT, alias: "hub" }],
    coverage: { ...manifestStub().coverage, receipts: [] } as never,
    evidence: new Map(records.map((r) => [r.eid as string, r])),
  });

const base = dashboardInput();
const board = sweepDashboardInput(
  DashboardInput.parse({
    ...base,
    run: { ...base.run, started: "2026-09-08T00:00:00Z", finished: "2026-09-08T23:00:00Z" },
    findings: findings.map(drawn),
  }),
);

const identity = stubVerifier("alb-cognito");
const intents = new IntentSigner(Buffer.alloc(32, 9));
/** What the scan saved beside its board, where a test needs other calls than the usual ones. */
interface Saved {
  readonly findings?: readonly Finding[];
  readonly events?: readonly EventRecord[] | null;
  readonly live?: LiveSnapshot;
}
/** One page or download, through the console's own routes, from the board and the records of this scan. */
async function get(url: string, shown: DashboardInput = board, over: Saved = {}): Promise<string> {
  const saved = { findings, events, ...over };
  const none = () => Promise.resolve(null);
  const state = {
    withProfile: () => ({ getDashboardCurrent: none, getFindings: none, getSnapshot: none, getEvidence: none }),
    getDashboardHistory: () => Promise.resolve(shown.history),
    listRuns: () => Promise.resolve([]),
    listRunsPartial: () => Promise.resolve({ runs: [] }),
    listRunRequests: () => Promise.resolve({ ids: [], truncated: false }),
    getRunRequest: none,
    getRunRequestRecord: none,
    getRunStart: none,
    getPost: none,
    getDecisionHead: none,
    getManifest: () => Promise.resolve(manifestStub()),
    getFindings: () => Promise.resolve({ run_id: DASH_RUN_ID, findings: saved.findings }),
    getSnapshot: () =>
      saved.events === null
        ? Promise.reject(new Error("the saved calls cannot be read"))
        : Promise.resolve({
            run_id: DASH_RUN_ID,
            instance_id: loadedConfig().config.instance_id,
            events: saved.events,
            evidence: [],
          }),
    getEvidence: (_run: string, ref: string) => Promise.resolve(records.find((r) => r.eid === ref) ?? null),
  };
  const store = {
    dashboard: () => Promise.resolve(shown),
    runInput: none,
    latestManifest: () => Promise.resolve(manifestStub()),
    invalidate: () => undefined,
    state,
  } as unknown as ConsoleStore;
  const answer = await handleConsoleRequest(
    { method: "GET", url, body: "", headers: { host: HOST, [identity.header]: stubToken(VIEWER) } },
    {
      config: loadedConfig(),
      operators: OPERATORS,
      people: ROSTER,
      store,
      identity,
      intents,
      log: createObsLogger({ level: "silent" }),
      clock: () => new Date("2026-09-08T23:10:00Z"),
      ...(saved.live === undefined
        ? {}
        : { live: { version: async () => "v1", snapshot: async () => structuredClone(saved.live) } }),
      newDecisionId: () => "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
      newEnrolmentId: () => "E-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
    } as never,
    [...NOW_ROUTES, ...READ_ROUTES, ...LIVE_ROUTES],
  );
  expect(answer.status, url).toBe(200);
  return String(answer.body);
}

/** The case that these calls and findings open, as the run records it. */
function storeOf(events: readonly EventRecord[], findings: readonly Finding[]) {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: "2026-09-08T06:00:00Z",
    horizon: "2026-09-08T05:00:00Z",
    evidence: [],
    events: [...events],
    findings: [...findings],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: { receipts: [], controls: [], regions_by_account: { [ACCOUNT]: ["eu-west-1"] }, clusters: [] },
  });
}

function recordOf(store: ReturnType<typeof storeOf>, severity: Case["severity"], rule: string): CaseRecord {
  const seed = buildCaseSeeds(store, []).cases[0] as CaseSeed;
  const input: CaseInput = {
    seed,
    statements: [],
    decided: {
      status: "suspected",
      severity,
      severity_because: { id: "severity.finding", slots: { rule } },
      confidence: {
        level: "partial",
        basis: { statements_confirmed: 1, claim_kinds: 1, evidence_records: 1, independent_sources: 1, undecidable: 0 },
      },
    },
    prior: [],
    holds: [],
    coverage: { tick_ms: 300_000, verified: true, source_dark: false },
  };
  const c = buildCase(input, store);
  return {
    case: c,
    case_sha256: "0".repeat(64),
    status: {},
    phase: { phase: "live", dark: [], gaps: [] },
    plan_request: null,
    active_since: null,
  } as unknown as CaseRecord;
}

const caseOf = (f: Finding) => {
  const store = storeOf(
    events.filter(({ tid }) => f.evidence.some(({ ref }) => ref === tid)),
    [f],
  );
  return consoleCaseOf(recordOf(store, "critical", "V-045"), {
    store,
    handles,
    defend_on: false,
    plan: null,
    narrative: null,
    narrative_off: say`none`,
    dark_since: null,
  });
};

const says = (text: string, where: string) => {
  for (const name of HIDDEN) expect(text, `${where} names ${name}`).not.toContain(name);
};
const plain = (html: string) => html.replace(/<[^>]+>/g, "").replace(/\s+/g, " ");

describe("a finding about a decoy", () => {
  it("is made here for every check of the rule", () => {
    expect([...new Set(findings.map((f) => f.facts.check))].sort()).toEqual(Object.values(CODES).sort());
    // The estate holds the names, so a page that would write one could.
    for (const name of [ROLE, KEY]) expect(String(handles.expand(handles.resource(name))?.text)).toBe(name);
  });

  it("names its caller, and never the decoy, on Home, Findings, its own page, the downloads and in the brief", async () => {
    for (const url of ["/", "/overview", "/findings", "/findings?sev=critical", "/findings.csv", "/live.json"])
      says(await get(url), url);
    for (const f of findings) {
      const url = `/${f.finding_id}`;
      const page = await get(url);
      says(page, url);
      says(await get(`${url}?format=json`), `${url}?format=json`);
      const row = sentenceText(rowSentence(board.findings.find((b) => b.fid === f.finding_id) as never));
      const byDecoy = f.mode === "state" || f.resources.length === 0;
      expect(row).toMatch(byDecoy ? /^One of your decoys: a decoy / : /^‹ci-deploy›: a decoy /);
      // Who, when and where: what the owner needs to stop the caller.
      if (f.mode === "log")
        expect(plain(page)).toMatch(/ in us-east-1, event at 8 Sep 2026, 05:\d\d:07 UTC · account 123456789012 /);
      // The call on a decoy says that it was one, in the place of the thing's name.
      if (!byDecoy) expect(plain(page)).toContain("ci-deploy");
      if (!byDecoy) expect(plain(page)).toMatch(/Resource\s*one of your decoys/);
      expect(page).not.toMatch(/href="https:\/\/[^"]*console\.aws\.amazon\.com[^"]*(?:7XKD|break-glass|root-db)/);
    }
  });

  // The heading of a case stands on Home, in the list of cases and on the case page.
  it("opens a case whose heading names the caller, and never the decoy", () => {
    for (const f of findings.filter(({ mode }) => mode === "log")) {
      const { headline } = caseOf(f);
      const heading = sentenceText(headline);
      says(heading, `the case of ${f.title}`);
      expect(heading).toMatch(f.resources.length === 0 ? /: someone with one of your decoys$/ : /ci-deploy/);
    }
  });

  it("opens a case that holds the decoy's name nowhere: not in a line, an actor, a record or the reach", () => {
    for (const f of findings.filter(({ mode }) => mode === "log")) {
      const view = caseOf(f);
      const lines = view.timeline.map((t) => sentenceText(t.sentence)).join(" ");
      says(JSON.stringify(view), `the case of ${f.title}`);
      expect(lines, f.title).toContain("one of your decoys");
      expect(view.actors.length, f.title).toBeGreaterThan(0);
      // Whoever used a decoy has no other name to show. Anyone else is the person to stop, and stays named.
      const actors = view.actors.map((a) => a.value.estate).join(" ");
      if (f.resources.length === 0) expect(actors, f.title).toContain("someone with one of your decoys");
      else expect(actors, f.title).toContain("ci-deploy");
    }
  });

  it("is told in the daily report without the decoy", () => {
    const decoys = new Set([ROLE, SECRET, PARAMETER, KMS_KEY, KEY].map((id) => String(handles.resource(id))));
    for (const f of findings)
      for (const part of whatSegments(f)) if (part.kind === "handle") expect(decoys).not.toContain(part.handle);
  });

  it("that an older release wrote with the decoy's name is drawn without it", () => {
    const old = (title: string, type: string, name: string) =>
      sentenceText(
        rowSentence({
          rule_id: "V-045",
          title,
          account: { id: ACCOUNT },
          resources: [{ type, handle: "res-1", name }],
        }),
      );
    expect(old("Decoy no longer as registered", "AWS::IAM::AccessKey", "Access key ending in 7XKD")).toBe(
      "One of your decoys: a decoy is no longer as it was registered.",
    );
    expect(old("Decoy no longer as registered", "AWS::IAM::Role", ROLE)).not.toContain("break-glass");
  });

  it("that an older release stored with the decoy among its resources is drawn without it on every page and in the download", async () => {
    // The older release listed the decoy itself first, by its real name.
    const decoy = { type: "AWS::IAM::Role", handle: String(handles.resource(ROLE)), name: ROLE };
    const old = {
      ...board,
      findings: board.findings.map((f) => ({ ...f, resources: [decoy, ...f.resources] })),
    } as typeof board;
    const pages = ["/", "/overview", "/findings", "/findings.csv", "/live.json"];
    for (const url of [...pages, ...old.findings.map((f) => `/${f.fid}`)]) {
      const page = await get(url, old);
      expect(page.length, url).toBeGreaterThan(20);
      says(page, `${url} of an old record`);
    }
  });
});

// The release before this one named the caller of every such call. Where the call was made with a decoy's own key or
// role, that caller is the decoy, and the record stays as it is until a new scan replaces it.
const madeWith = findings.filter((f) => f.mode === "log" && f.resources.length === 0);
const nameOfCaller = (f: Finding): string => {
  const made = events.find(({ tid }) => f.evidence.some(({ ref }) => ref === tid)) as EventRecord;
  return String(handles.expand(made.principal.handle)?.text);
};
const FIELDS = ["event_name", "principal"];
const oldFinding = (f: Finding, from: readonly EventRecord[] = events): Finding => {
  const made = from.find(({ tid }) => f.evidence.some(({ ref }) => ref === tid)) as EventRecord;
  return {
    ...f,
    evidence: f.evidence.map((c) => ({ ...c, fields: FIELDS })),
    resources: [{ handle: made.principal.handle, type: `principal:${made.principal.type}`, asset_class: "identity" }],
  } as Finding;
};
const oldRow = (f: Finding) => {
  const [{ handle, type }] = oldFinding(f).resources as [Finding["resources"][number]];
  const name = nameOfCaller(f);
  const row = board.findings.find((b) => b.fid === f.finding_id) as (typeof board.findings)[number];
  return {
    ...row,
    resources: [{ type, handle, name }],
    resources_total: 1,
    cited: (row.cited ?? []).map((c) => ({ ...c, fields: FIELDS })),
    observed: `${f.title}: ${name}`,
    agent: `Investigate this finding about ‹${name}› in us-east-1.`,
  };
};

describe("a call made with a decoy that an older release stored under the decoy's own name", () => {
  const old = { ...board, findings: board.findings.map((row) => row) } as typeof board;
  for (const f of madeWith) {
    const at = old.findings.findIndex(({ fid }) => fid === f.finding_id);
    old.findings[at] = oldRow(f);
  }

  it("has that name in the stored record, so a page could print it", () => {
    expect(madeWith.map((f) => f.title).sort()).toEqual(["Decoy access key used", "Decoy role assumed"]);
    expect(JSON.stringify(old)).toContain("svc-legacy");
    expect(JSON.stringify(old)).toContain("break-glass");
  });

  it("is drawn without it on every page, in the downloads and in the brief", async () => {
    const pages = ["/", "/overview", "/findings", "/findings?sev=critical", "/findings.csv", "/live.json"];
    for (const url of [...pages, ...madeWith.flatMap((f) => [`/${f.finding_id}`, `/${f.finding_id}?format=json`])])
      says(await get(url, old), `${url} of an old record`);
    for (const row of old.findings.filter(({ fid }) => madeWith.some((f) => f.finding_id === fid)))
      expect(sentenceText(rowSentence(row))).toMatch(/^One of your decoys: a decoy /);
  });

  it("is carried to the next board and to the daily report without it", () => {
    for (const f of madeWith.map((f) => oldFinding(f))) {
      says(JSON.stringify(drawn(f)), `the next board for ${f.title}`);
      expect(whatSegments(f).filter(({ kind }) => kind === "handle")).toEqual([]);
    }
  });

  it("keeps the caller of a call that was made on a decoy", async () => {
    const on = findings.filter((f) => f.mode === "log" && f.resources.length > 0);
    expect(on.length).toBeGreaterThan(0);
    for (const f of on) expect(plain(await get(`/${f.finding_id}`, old)), f.title).toContain("ci-deploy");
  });

  it("is read without it from a case that was stored too", async () => {
    const base = await new DemoScenario("quiet", { wall: () => Date.parse("2026-09-08T06:00:00Z") }).snapshot();
    for (const f of madeWith) {
      const name = nameOfCaller(f).includes("assumed-role") ? "break-glass/shell" : "svc-legacy";
      const masked = "someone with one of your decoys";
      // The old words: the name as a part of its own wherever this release says who it was.
      const older = (v: unknown): unknown => {
        if (Array.isArray(v))
          return v.flatMap((x) => {
            if (typeof x !== "string" || !x.toLowerCase().includes(masked)) return [older(x)];
            const [before, ...after] = x.split(new RegExp(masked, "i"));
            return [before, { estate: name }, ...after].filter((part) => part !== "");
          });
        if (v === null || typeof v !== "object") return v;
        return Object.fromEntries(
          Object.entries(v).map(([k, x]) => [k, k === "estate" && x === masked ? name : older(x)]),
        );
      };
      const stored = older(caseOf(f)) as LiveSnapshot["cases"][number];
      expect(JSON.stringify(stored), f.title).toContain(name);
      expect(JSON.stringify(stored), f.title).not.toContain(masked);
      const read = readSnapshot({ ...base, cases: [stored] });
      if (!read.ok) throw new Error(read.path);
      says(JSON.stringify(read.value), `the stored case of ${f.title}`);
      expect(sentenceText(read.value.cases[0]?.headline ?? [])).toContain("one of your decoys");
    }
  });
});

// One call can be made with a decoy and on another. The older release stored two findings of it, both under the name of
// the caller, and either of them could give the case its heading.
describe("the calls of an older release, told apart by what each one touched", () => {
  const both = (who: object) => call("secretsmanager", "GetSecretValue", { secretId: SECRET }, who);
  const KEY_TITLE = "Decoy access key used";
  const ROLE_TITLE = "Decoy role assumed";
  const SECRET_TITLE = "Decoy secret read";
  const assume = () =>
    call("sts", "AssumeRole", { roleArn: ROLE, roleSessionName: "s" }, CALLER, {
      resources: [{ ARN: ROLE, accountId: ACCOUNT, type: "AWS::IAM::Role" }],
    });

  /** What the older release left of these calls: its findings, their rows in this order, and a case with this heading. */
  async function stored(made: readonly EventRecord[], titles: readonly string[], name: string) {
    const found = findingsOf([V045], made).filter((f) => f.mode === "log");
    const old = titles.map((title) => {
      const [f, ...more] = found.filter((x) => x.title === title);
      if (f === undefined || more.length > 0) throw new Error(`${title}: ${found.map((x) => x.title).join(", ")}`);
      return oldFinding(f, made);
    });
    const rows = old.map((f) => {
      const row = drawn(f);
      const [{ handle, type }] = f.resources as [Finding["resources"][number]];
      return {
        ...row,
        resources: [{ type, handle, name }],
        resources_total: 1,
        cited: f.evidence.map(({ ref }) => ({ ref, fields: FIELDS })),
        observed: `${f.title}: ${name}`,
        agent: `Investigate this finding about ‹${name}› in us-east-1.`,
      };
    });
    const shown = { ...board, findings: rows } as typeof board;
    const base = await new DemoScenario("quiet", { wall: () => Date.parse("2026-09-08T23:09:00Z") }).snapshot();
    const like = caseOf(madeWith[0] as Finding);
    const theCase = {
      ...like,
      findings: old.map((f) => f.finding_id),
      headline: [`${titles[0]}: `, { estate: name }, ""],
      timeline: like.timeline.map((t) => ({ ...t, sentence: [{ estate: name }, " made a call"] })),
      actors: like.actors.map((a) => ({ ...a, value: { ...a.value, estate: name } })),
    } as unknown as LiveSnapshot["cases"][number];
    return { shown, old, live: { ...base, cases: [theCase], plans: [], needs_you: [] } as LiveSnapshot };
  }
  const urls = (old: readonly Finding[]) => [
    ...["/", "/overview", "/findings", "/findings?sev=critical", "/findings.csv", "/live.json"],
    ...old.flatMap((f) => [`/${f.finding_id}`, `/${f.finding_id}?format=json`]),
  ];
  const part = (html: string, id: string) => html.split(`id="${id}"`)[1]?.split(/<\/(?:template|textarea|pre)>/)[0];

  it.each([
    ["a decoy key", "svc-legacy", [KEY_TITLE, SECRET_TITLE], WITH_THE_KEY],
    ["a decoy key", "svc-legacy", [SECRET_TITLE, KEY_TITLE], WITH_THE_KEY],
    ["a decoy role", "break-glass/shell", [ROLE_TITLE, SECRET_TITLE], WITH_THE_ROLE],
    ["a decoy role", "break-glass/shell", [SECRET_TITLE, ROLE_TITLE], WITH_THE_ROLE],
  ] as const)("never names %s (%s) that read a decoy secret, with the findings as %j", async (_, name, titles, who) => {
    const made = [both(who)];
    const { shown, old, live } = await stored(made, titles, name);
    expect(JSON.stringify([shown.findings, live.cases])).toContain(name);
    for (const url of urls(old)) says(await get(url, shown, { findings: old, events: made, live }), url);
    for (const f of old) {
      const page = await get(`/${f.finding_id}`, shown, { findings: old, events: made, live });
      for (const id of ["finding-ticket", "agent-prompt"]) {
        expect(part(page, id)?.length, `${f.title} ${id}`).toBeGreaterThan(20);
        says(part(page, id) ?? "", `${f.title} ${id}`);
      }
    }
    const told = JSON.parse(await get("/live.json", shown, { findings: old, events: made, live }));
    expect(JSON.stringify(told.cases)).toContain("one of your decoys");
    // The record alone, as the lane and the daily report read it, says no more.
    const read = readSnapshot(live);
    if (!read.ok) throw new Error(read.path);
    says(JSON.stringify(read.value), "the stored record");
  });

  it("keeps the caller who only called on a decoy, beside a call that was made with one", async () => {
    const on = assume();
    const withKey = call("iam", "ListRoles", null, WITH_THE_KEY);
    const caller = await stored([on], [ROLE_TITLE], "ci-deploy");
    const decoy = await stored([withKey], [KEY_TITLE], "svc-legacy");
    const shown = { ...board, findings: [...caller.shown.findings, ...decoy.shown.findings] } as typeof board;
    const old = [...caller.old, ...decoy.old];
    const saved = { findings: old, events: [on, withKey], live: caller.live };
    const [id] = caller.old.map((f) => f.finding_id);
    for (const url of ["/", "/findings", "/findings.csv", "/live.json", `/${id}`]) {
      const page = await get(url, shown, saved);
      expect(page, url).toContain("ci-deploy");
      if (url !== `/${id}`) says(page, url);
    }
    const page = await get(`/${id}`, shown, saved);
    for (const at of ["finding-ticket", "agent-prompt"]) expect(part(page, at), at).toContain("ci-deploy");
    for (const url of urls(decoy.old)) says(await get(url, shown, saved), url);
  });

  it("names nobody where the saved calls cannot be read, are gone, were changed, or are fewer than were counted", async () => {
    const on = assume();
    const { shown, old, live } = await stored([on], [ROLE_TITLE], "ci-deploy");
    const [f] = old as [Finding];
    const saves: Readonly<Record<string, Saved>> = {
      unread: { findings: old, events: null },
      gone: { findings: old, events: [] },
      changed: { findings: old, events: [{ ...on, ember: [] } as EventRecord] },
      fewer: { findings: [{ ...f, facts: { ...f.facts, events: 2 } } as Finding], events: [on] },
    };
    for (const [why, saved] of Object.entries(saves)) {
      const fresh = structuredClone(shown);
      for (const url of urls(old))
        expect(await get(url, fresh, { ...saved, live }), `${why} ${url}`).not.toContain("ci-deploy");
      expect(await get("/live.json", fresh, { ...saved, live }), why).toContain(
        "someone who touched one of your decoys",
      );
    }
  });
});

describe("every rule", () => {
  it("either names a thing or says that it is a decoy, never both", () => {
    // Only two rules have words about decoys: the decoy rule, and the one about Warden itself, which names no AWS thing.
    for (const [check, copy] of Object.entries(CHECK_COPY))
      if (/decoy/i.test(`${copy.label} ${copy.what}`)) expect(check).toMatch(/^V-0[42]5::/);
    // Any other rule may list the same thing by its name, as it lists its neighbours. It must not say that it is one.
    const decoys = new Set([ROLE, KEY].map((id) => String(handles.resource(id))));
    const namedBy = new Set<string>();
    for (const f of findingsOf(RULES)) {
      const text = JSON.stringify(drawn(f));
      if (/decoy/i.test(text)) says(text, `${f.rule_id} ${f.title}`);
      if (f.resources.some((r) => decoys.has(r.handle))) namedBy.add(f.rule_id);
    }
    expect([...namedBy].length).toBeGreaterThan(0);
    expect(namedBy).not.toContain("V-045");
  });
});
