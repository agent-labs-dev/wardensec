import { createHash } from "node:crypto";
import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LOOKUP_SECONDS_DEFAULT } from "../../model/config.js";
import { GLOBAL_REGION, type KeyedHash } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { capExemptRolesH } from "../../run/collect.js";
import { lookupRow } from "./__fixtures__/assume-role-event.js";
import { FakeClock } from "./__fixtures__/clock.js";
import { ACCOUNT, makeCtx, offlineClients } from "./__fixtures__/context.js";
import {
  collectCloudTrailEvents,
  DEFAULT_PAGES_PER_EVENT_NAME,
  EXEMPT_PAGES_PER_NAME,
  LOOKUP_PAGE_SIZE,
  PRINCIPAL_PAGES_PER_NAME,
  RECON_PAGES_PER_NAME,
} from "./cloudtrail-events.js";
import type { TrailEvent } from "./trail-event.js";

// A quiet account's day is mostly the install's own calls: its sessions assume its roles every few minutes, list IAM
// on every scan and read its own parameters. Those rows, and the ones AWS makes itself, are read whole but do not spend
// a name's page cap, so the day reads whole at the image's default budget. A name past its cap reads on while the
// scope's seconds last; a person's flood past them still stops at the cap's count, and the install's own rows past
// their own allowance, both saying so.

const ct = mockClient(CloudTrailClient);
const NOW = "2026-09-08T06:00:00.000Z";
const REGION = GLOBAL_REGION;
const keyed = (v: string): KeyedHash => createHash("md5").update(`k:${v}`).digest("hex");

const HUB_ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Hub-ReadOnly`;
const SPOKE_ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Spoke-ReadOnly`;
const READER_ROLE = `arn:aws:iam::${ACCOUNT}:role/wardensec-secrets-reader`;
const OWN_H = [HUB_ROLE, SPOKE_ROLE, READER_ROLE].map(keyed);

type Who = (i: number) => Partial<TrailEvent>;
const session =
  (role: string): Who =>
  (i) => ({
    readOnly: true,
    userIdentity: {
      type: "AssumedRole",
      accountId: ACCOUNT,
      arn: `${role.replace(":iam::", ":sts::").replace(":role/", ":assumed-role/")}/s${i % 7}`,
      sessionContext: { sessionIssuer: { type: "Role", arn: role, accountId: ACCOUNT } },
    },
  });
// One session of the role, every row: the way one long-lived session of the install's reads calls all day.
const oneSession = (role: string, name: string): { who: Who; arn: string } => {
  const arn = `${role.replace(":iam::", ":sts::").replace(":role/", ":assumed-role/")}/${name}`;
  return {
    arn,
    who: () => ({
      readOnly: true,
      userIdentity: {
        type: "AssumedRole",
        accountId: ACCOUNT,
        arn,
        sessionContext: { sessionIssuer: { type: "Role", arn: role, accountId: ACCOUNT } },
      },
    }),
  };
};
const person: Who = () => ({
  readOnly: true,
  userIdentity: { type: "IAMUser", accountId: ACCOUNT, arn: `arn:aws:iam::${ACCOUNT}:user/alice` },
});
const lambdaService: Who = () => ({
  readOnly: true,
  userIdentity: { type: "AWSService", invokedBy: "lambda.amazonaws.com" },
});
const linkedRole: Who = (i) =>
  session(`arn:aws:iam::${ACCOUNT}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig`)(i);

// `count` rows of one name across the day, newest first, each by `who(i)`.
interface Stream {
  count: number;
  who: Who;
}

// A name's rows, made as they are paged, so a flood of any size costs only the pages read.
type Row = ReturnType<typeof lookupRow>;
interface Rows {
  length: number;
  slice(from: number, to: number): Row[];
}

let nextId = 0;
function day(streams: Record<string, Stream[]>): Map<string, Rows> {
  const out = new Map<string, Rows>();
  const end = Date.parse(NOW) - 20 * 60_000;
  for (const [key, list] of Object.entries(streams)) {
    const total = list.reduce((n, s) => n + s.count, 0);
    const step = (24 * 3_600_000) / Math.max(total, 1);
    const whos: Who[] = [];
    // Interleaved: the streams' rows alternate through the day the way their callers do.
    const left = list.map((s) => s.count);
    while (whos.length < total) {
      for (const [k, s] of list.entries()) {
        if ((left[k] ?? 0) === 0) continue;
        left[k] = (left[k] ?? 0) - 1;
        whos.push(s.who);
      }
    }
    const name = key.startsWith("EventName=") ? key.slice("EventName=".length) : "PutEvaluations";
    const first = nextId;
    nextId += total;
    out.set(key, {
      length: total,
      slice: (from, to) =>
        whos.slice(from, to).map((who, k) => {
          const i = from + k;
          const id = `${String(first + i + 1).padStart(8, "0")}-0000-4000-8000-000000000000`;
          return lookupRow(id, name, new Date(end - Math.floor(i * step)).toISOString(), who(i));
        }),
    });
  }
  return out;
}

function answer(rows: Map<string, Rows>) {
  return (input: LookupEventsCommandInput) => {
    const a = input.LookupAttributes?.[0];
    const all = rows.get(`${a?.AttributeKey}=${a?.AttributeValue}`);
    if (all === undefined) return { Events: [] };
    const page = Number(input.NextToken ?? "0");
    const next = (page + 1) * LOOKUP_PAGE_SIZE < all.length;
    return {
      Events: all.slice(page * LOOKUP_PAGE_SIZE, (page + 1) * LOOKUP_PAGE_SIZE),
      ...(next ? { NextToken: String(page + 1) } : {}),
    };
  };
}

function read(
  rows: Map<string, Rows>,
  own?: readonly KeyedHash[],
  seconds?: number,
  ctxOptions: Parameters<typeof makeCtx>[0] = {},
) {
  ct.on(LookupEventsCommand).callsFake(answer(rows));
  const { ctx, sink } = makeCtx({ region: REGION, ...ctxOptions });
  return collectCloudTrailEvents(ctx, { clients: offlineClients(), keyed }, sink, {
    lookup_seconds_per_scope: seconds ?? LOOKUP_SECONDS_DEFAULT,
    now: NOW,
    ...(own === undefined ? {} : { own_roles_h: own }),
  });
}

// More rows than the scope's seconds read at two calls a second.
const FLOOD = 100_000;

const nameOf = (r: Awaited<ReturnType<typeof read>>, name: string) =>
  r.families.flatMap((f) => f.coverage.names).find((n) => n.name === name);

// The live shape: the install's sessions assume its roles all day, list IAM on every scan and read their own
// parameters; Lambda assumes its execution roles; an AWS Config recorder writes its evaluations; a person does a little.
const QUIET_DAY = {
  "EventName=AssumeRole": [
    { count: 1450, who: session(HUB_ROLE) },
    { count: 300, who: lambdaService },
    { count: 40, who: person },
  ],
  "EventName=ListAttachedRolePolicies": [
    { count: 1200, who: session(SPOKE_ROLE) },
    { count: 5, who: person },
  ],
  "EventName=ListRoles": [{ count: 700, who: session(SPOKE_ROLE) }],
  "EventName=GetParameter": [
    { count: 900, who: session(READER_ROLE) },
    { count: 3, who: person },
  ],
  "ReadOnly=false": [
    { count: 6000, who: linkedRole },
    { count: 50, who: person },
  ],
};

describe("cloudtrail-events: the install's own rows do not spend a name's page cap", () => {
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  it("a quiet account's day, mostly the install's own, reads whole at the image default", async () => {
    const r = await read(day(QUIET_DAY), OWN_H);
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
    expect(r.receipt.reason).toBeUndefined();
    expect(r.pressure.flooded).toEqual([]);
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: true, rows: 1790 });
    expect(nameOf(r, "ListAttachedRolePolicies")).toMatchObject({ exhausted: true, rows: 1205 });
    expect(nameOf(r, "GetParameter")).toMatchObject({ exhausted: true, rows: 903 });
    expect(r.families.find((f) => f.family === "write_sample")?.exhausted).toBe(true);
    expect(r.write_count_25h).toBe(6050);
    expect(CollectorReceipt.safeParse(r.receipt).success).toBe(true);
  }, 60_000);

  it("without the install's own roles the same day reads whole too, reading on past the caps", async () => {
    const r = await read(day(QUIET_DAY));
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: true, rows: 1790 });
    expect(nameOf(r, "ListAttachedRolePolicies")).toMatchObject({ exhausted: true, rows: 1205 });
    expect(r.pressure.flooded).toEqual([]);
  }, 60_000);

  it("rows AWS makes itself (a service, a service-linked role) do not spend the cap either", async () => {
    const r = await read(
      day({
        "EventName=AssumeRole": [
          { count: 900, who: lambdaService },
          { count: 900, who: linkedRole },
        ],
      }),
      [],
    );
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: true, rows: 1800 });
    expect(r.receipt.status).toBe("OK");
  }, 60_000);

  it("a person flooding a name past the scope's seconds stops at its cap there and is named", async () => {
    const r = await read(
      day({
        "EventName=AssumeRole": [
          { count: 1450, who: session(HUB_ROLE) },
          { count: FLOOD, who: person },
        ],
      }),
      OWN_H,
    );
    const name = nameOf(r, "AssumeRole");
    expect(name).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(name?.pages).toBeGreaterThan(2 * DEFAULT_PAGES_PER_EVENT_NAME);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
    // The cap counts the person's rows alone: its first share ends once they fill DEFAULT_PAGES_PER_EVENT_NAME pages.
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({
        subject: "ember_probe",
        top_name: "AssumeRole",
        top_principal_h: keyed(`arn:aws:iam::${ACCOUNT}:user/alice`),
        top_principal_rows: DEFAULT_PAGES_PER_EVENT_NAME * LOOKUP_PAGE_SIZE,
      }),
    ]);
  }, 60_000);

  it("the install's own rows past their allowance read on, and past the scope's seconds stop at the cap and say so", async () => {
    const own = (DEFAULT_PAGES_PER_EVENT_NAME + EXEMPT_PAGES_PER_NAME + 5) * LOOKUP_PAGE_SIZE;
    const r = await read(day({ "EventName=AssumeRole": [{ count: own, who: session(HUB_ROLE) }] }), OWN_H);
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: true, rows: own });
    const r2 = await read(day({ "EventName=AssumeRole": [{ count: FLOOD, who: session(HUB_ROLE) }] }), OWN_H);
    expect(nameOf(r2, "AssumeRole")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(nameOf(r2, "AssumeRole")?.pages).toBeGreaterThan(DEFAULT_PAGES_PER_EVENT_NAME + EXEMPT_PAGES_PER_NAME);
    expect(r2.receipt.status).toBe("PARTIAL");
  }, 60_000);

  it("the identity-listing read keeps its own cap for every other caller", async () => {
    const r = await read(
      day({
        "EventName=ListAttachedRolePolicies": [
          { count: 1200, who: session(SPOKE_ROLE) },
          { count: FLOOD, who: person },
        ],
      }),
      OWN_H,
    );
    expect(nameOf(r, "ListAttachedRolePolicies")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({ subject: "iam_recon", top_principal_rows: RECON_PAGES_PER_NAME * LOOKUP_PAGE_SIZE }),
    ]);
  }, 60_000);

  it("a flooded write stream still stops at the budget and says so", async () => {
    const r = await read(day({ "ReadOnly=false": [{ count: 40_000, who: person }] }), OWN_H);
    const write = r.families.find((f) => f.family === "write_sample");
    expect(write).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
  }, 60_000);

  it("the image floor cannot read a quiet day's writes whole: the default is what sizes it", async () => {
    const r = await read(day(QUIET_DAY), OWN_H, 120);
    expect(r.families.find((f) => f.family === "write_sample")).toMatchObject({ exhausted: false });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
  }, 60_000);

  it("a flood mixed with more of the install's own rows names the caller who filled the cap, not the install", async () => {
    const own = oneSession(HUB_ROLE, "scan");
    const r = await read(
      day({
        // Two of the install's rows for every one of the person's: the install outnumbers the person on every page.
        "EventName=AssumeRole": [
          { count: FLOOD, who: own.who },
          { count: FLOOD, who: own.who },
          { count: FLOOD / 2, who: person },
        ],
      }),
      OWN_H,
    );
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({
        subject: "ember_probe",
        top_name: "AssumeRole",
        top_principal_h: keyed(`arn:aws:iam::${ACCOUNT}:user/alice`),
        top_principal_rows: DEFAULT_PAGES_PER_EVENT_NAME * LOOKUP_PAGE_SIZE,
      }),
    ]);
  }, 60_000);

  it("the install's own rows past their allowance name the install as the flood's caller", async () => {
    const own = oneSession(HUB_ROLE, "scan");
    const r = await read(day({ "EventName=AssumeRole": [{ count: FLOOD, who: own.who }] }), OWN_H);
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({ subject: "ember_probe", top_name: "AssumeRole", top_principal_h: keyed(own.arn) }),
    ]);
  }, 60_000);

  // The roles the run exempts (run/collect.ts capExemptRolesH), for an install whose hub is this account.
  const WIRED = capExemptRolesH(
    {
      partition: "aws",
      hub_account: ACCOUNT,
      accounts: [ACCOUNT],
      state_bucket: "wardensec-state-123456789012",
      spoke_role_name: "Wardensec-Spoke-ReadOnly",
      deployRoleGeneration: "1",
    },
    keyed,
  );

  it("the run exempts the install's workload roles and its secret reader, never the setup roles a person signs in to", () => {
    for (const role of [HUB_ROLE, SPOKE_ROLE, READER_ROLE]) expect(WIRED).toContain(keyed(role));
    for (const role of ["Wardensec-Installer", "Wardensec-Deploy"])
      expect(WIRED).not.toContain(keyed(`arn:aws:iam::${ACCOUNT}:role/${role}`));
  });

  it("a person on the installer role flooding a name stops at its cap and is named", async () => {
    const installer = oneSession(`arn:aws:iam::${ACCOUNT}:role/Wardensec-Installer`, "alice");
    const r = await read(day({ "EventName=AssumeRole": [{ count: FLOOD, who: installer.who }] }), WIRED);
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    // Every row spends the cap: its first share ends at DEFAULT_PAGES_PER_EVENT_NAME pages.
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({
        subject: "ember_probe",
        top_name: "AssumeRole",
        top_principal_h: keyed(installer.arn),
        top_principal_rows: DEFAULT_PAGES_PER_EVENT_NAME * LOOKUP_PAGE_SIZE,
      }),
    ]);
  }, 60_000);

  it("another account's service-linked role spends the cap like any other caller", async () => {
    const r = await read(
      day({
        "EventName=AssumeRole": [
          {
            count: FLOOD,
            who: session(
              "arn:aws:iam::999999999999:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig",
            ),
          },
        ],
      }),
      OWN_H,
    );
    expect(nameOf(r, "AssumeRole")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    // Its rows filled the cap: the first share ended at DEFAULT_PAGES_PER_EVENT_NAME pages, not at the exempt bound.
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({ top_name_rows: DEFAULT_PAGES_PER_EVENT_NAME * LOOKUP_PAGE_SIZE }),
    ]);
  }, 60_000);

  it("the principal-creation read, outside every deadline, keeps its own cap whoever the caller", async () => {
    const r = await read(day({ "EventName=CreateRole": [{ count: FLOOD, who: session(HUB_ROLE) }] }), OWN_H);
    expect(nameOf(r, "CreateRole")).toMatchObject({ exhausted: false, stop: "PageBudget" });
    // The install's own rows spend this cap too: its first share ended at PRINCIPAL_PAGES_PER_NAME pages.
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({
        subject: "identity",
        top_name: "CreateRole",
        top_name_rows: PRINCIPAL_PAGES_PER_NAME * LOOKUP_PAGE_SIZE,
      }),
    ]);
  }, 60_000);

  it("the install's own rows that run a slice out of its seconds are filed as the slice's flood, naming the install", async () => {
    const reader = oneSession(READER_ROLE, "external-secrets");
    const heavy = { count: (EXEMPT_PAGES_PER_NAME + 3) * LOOKUP_PAGE_SIZE, who: reader.who };
    // At the image floor the ember_probe slice holds far fewer pages than these four names' exempt rows.
    const r = await read(
      day({
        "EventName=GetSecretValue": [heavy],
        "EventName=BatchGetSecretValue": [heavy],
        "EventName=GetParameter": [heavy],
        "EventName=GetParameters": [heavy],
      }),
      OWN_H,
      120,
    );
    const probe = r.families.find((f) => f.family === "ember_probe");
    expect(probe).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({ subject: "ember_probe", top_principal_h: keyed(reader.arn) }),
    ]);
  }, 60_000);

  it("a person's capped flood beside the install's own rows that run the slice out of its seconds still names the person", async () => {
    const reader = oneSession(READER_ROLE, "external-secrets");
    const heavy = { count: 2150, who: reader.who };
    // The person fills GetSecretValue's and BatchGetSecretValue's caps; the install's reader reads its parameters past
    // their caps, far more rows than the person's, and the ember_probe slice runs out of its seconds at the floor.
    const r = await read(
      day({
        "EventName=GetSecretValue": [{ count: 1000, who: person }],
        "EventName=BatchGetSecretValue": [{ count: 1000, who: person }],
        "EventName=GetParameter": [heavy],
        "EventName=GetParameters": [heavy],
      }),
      OWN_H,
      120,
    );
    const probe = r.families.find((f) => f.family === "ember_probe");
    expect(probe).toMatchObject({ exhausted: false, stop: "SecondsBudget" });
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({
        subject: "ember_probe",
        top_principal_h: keyed(`arn:aws:iam::${ACCOUNT}:user/alice`),
        top_principal_rows: 2 * DEFAULT_PAGES_PER_EVENT_NAME * LOOKUP_PAGE_SIZE,
      }),
    ]);
  }, 60_000);

  it("the install's own identity listings that run that read out of its seconds are filed as its flood, naming the install", async () => {
    const spoke = oneSession(SPOKE_ROLE, "scan");
    const heavy = { count: (EXEMPT_PAGES_PER_NAME + 3) * LOOKUP_PAGE_SIZE, who: spoke.who };
    // Each name reads its exempt rows to their own bound; three of them hold more pages than the read's seconds.
    const r = await read(
      day({
        "EventName=ListUsers": [heavy],
        "EventName=ListRoles": [heavy],
        "EventName=ListPolicies": [heavy],
        "EventName=ListAttachedRolePolicies": [heavy],
      }),
      OWN_H,
    );
    const recon = r.families.find((f) => f.family === "iam_recon");
    expect(recon?.coverage.names.some((n) => n.stop === "SecondsBudget")).toBe(true);
    expect(r.pressure.flooded).toEqual([
      expect.objectContaining({ subject: "iam_recon", top_principal_h: keyed(spoke.arn) }),
    ]);
  }, 60_000);

  it("at the default budget the scope returns by the collect stage's deadline when the first wave left it half the wall", async () => {
    const clock = new FakeClock();
    // collect_aws's wall is ten minutes; the first wave took five.
    const deadline = clock.now() + 300_000;
    const flood = (n: number) => [{ count: n, who: person }];
    const r = await read(
      day({
        ...QUIET_DAY,
        "EventName=StopLogging": flood(5000),
        "EventName=DeleteTrail": flood(5000),
        "EventName=GetSecretValue": flood(5000),
        "ReadOnly=false": flood(40_000),
      }),
      OWN_H,
      LOOKUP_SECONDS_DEFAULT,
      { clock, budget: { deadline_ms: deadline } },
    );
    // Returned, so nothing is in flight; the last call started before the deadline and took at most one call's wait.
    expect(clock.now()).toBeLessThanOrEqual(deadline + 1_000);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
    expect(r.families.some((f) => f.stop === "SecondsBudget")).toBe(true);
  }, 60_000);
});
